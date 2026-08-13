import { describe, it, expect } from "vitest";
import { createProxyHandler } from "../server";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { Redactor } from "../../../shared/src/redactor";

const fakeCore = {
  redact: (t: string, _p: string, prior: string) => {
    const vault: Record<string, string> = JSON.parse(prior || "{}");
    vault["[EMAIL_1]"] = "a@b.com";
    return JSON.stringify({ redacted_text: t.replace("a@b.com", "[EMAIL_1]"), vault_json: JSON.stringify(vault), stats_json: "{}" });
  },
  restore: (t: string, v: string) => { const m = JSON.parse(v); let o = t; for (const k in m) o = o.split(k).join(m[k]); return o; },
};

describe("proxy", () => {
  it("redacts request user text and restores response text", async () => {
    const dir = mkdtempSync(join(tmpdir(), "px-"));
    const redactor = new Redactor(fakeCore as any, dir);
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
});
