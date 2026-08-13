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
    const ctx = { sessionId: "s1", ui: { notify: vi.fn() } };
    await handlers["session_start"]({ sessionId: "s1" }, ctx);
    const t = await handlers["input"]({ text: "mail a@b.com", source: "interactive" }, ctx);
    expect(t.action).toBe("transform");
    expect(t.text).toContain("[EMAIL_1]");
    const r = await handlers["message_end"]({ message: { role: "assistant", content: t.text } }, ctx);
    expect(JSON.stringify(r.message)).toContain("a@b.com");
  });
  it("fail-closed: input handler does not leak raw text on core error", async () => {
    // covered by injecting a throwing core in implementation via env flag PII_TEST_FAIL=1
    process.env.PII_TEST_FAIL = "1";
    const { handlers } = harness();
    const ctx = { sessionId: "s2", ui: { notify: vi.fn() } };
    await handlers["session_start"]({ sessionId: "s2" }, ctx);
    const t = await handlers["input"]({ text: "mail a@b.com", source: "interactive" }, ctx);
    expect(t.action).toBe("handled"); // blocked, not sent
    delete process.env.PII_TEST_FAIL;
  });
});
