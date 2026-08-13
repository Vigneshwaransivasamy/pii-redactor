import { describe, it, expect, vi } from "vitest";
import createExtension from "../index";

function harness() {
  const handlers: Record<string, Function> = {};
  const pi = { on: (name: string, fn: Function) => { handlers[name] = fn; } };
  createExtension(pi as any);
  return { handlers };
}

describe("pi extension", () => {
  it("transforms input (redacts) and restores assistant message", async () => {
    const { handlers } = harness();
    const ctx = { sessionManager: { getSessionId: () => "s1" }, ui: { notify: vi.fn() } };
    await handlers["session_start"]({ sessionId: "s1" }, ctx);
    const t = await handlers["input"]({ text: "mail a@b.com", source: "interactive" }, ctx);
    expect(t.action).toBe("transform");
    expect(t.text).toContain("[EMAIL_1]");
    const r = await handlers["message_end"]({ message: { role: "assistant", content: t.text } }, ctx);
    expect(JSON.stringify(r.message)).toContain("a@b.com");
  });
  it("restores assistant text blocks in structured message content", async () => {
    const { handlers } = harness();
    const ctx = { sessionManager: { getSessionId: () => "s-array" }, ui: { notify: vi.fn() } };
    await handlers["session_start"]({ sessionId: "s-array" }, ctx);
    const t = await handlers["input"]({ text: "mail a@b.com", source: "interactive" }, ctx);
    expect(t.text).toContain("[EMAIL_1]");

    const r = await handlers["message_end"]({ message: { role: "assistant", content: [{ type: "text", text: "reply [EMAIL_1]" }] } }, ctx);

    expect(Array.isArray(r.message.content)).toBe(true);
    expect(r.message.content[0].text).toContain("a@b.com");
    expect(r.message.content[0].text).not.toContain("[EMAIL_1]");
  });
  it("fail-closed: input handler does not leak raw text on core error", async () => {
    // covered by injecting a throwing core in implementation via env flag PII_TEST_FAIL=1
    process.env.PII_TEST_FAIL = "1";
    const { handlers } = harness();
    const ctx = { sessionManager: { getSessionId: () => "s2" }, ui: { notify: vi.fn() } };
    await handlers["session_start"]({ sessionId: "s2" }, ctx);
    const t = await handlers["input"]({ text: "mail a@b.com", source: "interactive" }, ctx);
    expect(t.action).toBe("handled"); // blocked, not sent
    delete process.env.PII_TEST_FAIL;
  });
});
