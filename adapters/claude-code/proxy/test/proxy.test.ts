import { describe, it, expect, vi } from "vitest";
import { createProxyHandler } from "../server";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Redactor } from "../../../shared/src/redactor";

const fakeCore = {
  redact: (t: string, _p: string, prior: string) => {
    const vault: Record<string, string> = JSON.parse(prior || "{}");
    vault["[EMAIL_1]"] = "a@b.com";
    vault["[EMAIL_2]"] = "c@d.com";
    return JSON.stringify({
      redacted_text: t.replaceAll("a@b.com", "[EMAIL_1]").replaceAll("c@d.com", "[EMAIL_2]"),
      vault_json: JSON.stringify(vault),
      stats_json: "{}",
    });
  },
  restore: (t: string, v: string) => {
    const m = JSON.parse(v);
    let o = t;
    for (const k in m) o = o.split(k).join(m[k]);
    return o;
  },
};

function createRedactor(core: any = fakeCore) {
  const dir = mkdtempSync(join(tmpdir(), "px-"));
  return new Redactor(core, dir);
}

describe("proxy", () => {
  it("redacts request text blocks and restores response text", async () => {
    const redactor = createRedactor();
    let seenUpstream = "";
    const upstream = async (body: any) => {
      seenUpstream = JSON.stringify(body);
      return { content: [{ type: "text", text: "Your email [EMAIL_1] is noted" }] };
    };
    const handler = createProxyHandler(redactor, upstream);
    const reqBody = { metadata: { user_id: "u1" }, messages: [{ role: "user", content: [{ type: "text", text: "my email a@b.com" }] }] };

    const resp = await handler(reqBody);

    expect(seenUpstream).toContain("[EMAIL_1]");
    expect(seenUpstream).not.toContain("a@b.com");
    expect(resp.content[0].text).toBe("Your email a@b.com is noted");
  });

  it("redacts tool_result string content before forwarding upstream", async () => {
    const redactor = createRedactor();
    let seenUpstream = "";
    const upstream = async (body: any) => {
      seenUpstream = JSON.stringify(body);
      return { content: [] };
    };
    const handler = createProxyHandler(redactor, upstream);
    const reqBody = {
      metadata: { user_id: "u1" },
      messages: [{ role: "user", content: [{ type: "tool_result", content: "tool returned a@b.com" }] }],
    };

    await handler(reqBody);

    expect(seenUpstream).toContain("[EMAIL_1]");
    expect(seenUpstream).not.toContain("a@b.com");
  });

  it("redacts string content and restores multiple non-streaming response text blocks", async () => {
    const redactor = createRedactor();
    let seenUpstream = "";
    const upstream = async (body: any) => {
      seenUpstream = JSON.stringify(body);
      return {
        content: [
          { type: "text", text: "first [EMAIL_1]" },
          { type: "tool_use", input: "[EMAIL_1] remains adapter-opaque" },
          { type: "text", text: "second [EMAIL_2]" },
        ],
      };
    };
    const handler = createProxyHandler(redactor, upstream);
    const reqBody = { metadata: { user_id: "u1" }, messages: [{ role: "user", content: "my email a@b.com and c@d.com" }] };

    const resp = await handler(reqBody);

    expect(seenUpstream).toContain("[EMAIL_1]");
    expect(seenUpstream).toContain("[EMAIL_2]");
    expect(seenUpstream).not.toContain("a@b.com");
    expect(seenUpstream).not.toContain("c@d.com");
    expect(resp.content[0].text).toBe("first a@b.com");
    expect(resp.content[1].input).toBe("[EMAIL_1] remains adapter-opaque");
    expect(resp.content[2].text).toBe("second c@d.com");
  });

  it("fails closed and does not call upstream when redaction throws", async () => {
    const throwingCore = {
      redact: () => {
        throw new Error("redaction exploded");
      },
      restore: (t: string) => t,
    };
    const redactor = createRedactor(throwingCore);
    const upstream = vi.fn(async () => ({ content: [] }));
    const handler = createProxyHandler(redactor, upstream);
    const reqBody = { metadata: { user_id: "u1" }, messages: [{ role: "user", content: "raw a@b.com" }] };

    await expect(handler(reqBody)).rejects.toThrow("redaction exploded");
    expect(upstream).not.toHaveBeenCalled();
  });
});
