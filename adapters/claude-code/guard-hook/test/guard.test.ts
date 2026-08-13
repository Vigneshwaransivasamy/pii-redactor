import { describe, it, expect } from "vitest";
import { evaluate } from "../guard";
const core = { redact: (t: string, _p: string, _prior: string) => JSON.stringify({ redacted_text: t.replace("a@b.com","[EMAIL_1]"), vault_json: "{}", stats_json: t.includes("a@b.com") ? JSON.stringify({email:1}) : "{}" }), restore: (t: string) => t };

describe("guard", () => {
  it("blocks when PII present, with redacted preview", () => {
    const r = evaluate(core as any, JSON.stringify({ prompt: "mail a@b.com" }));
    expect(r.block).toBe(true); expect(r.redacted).toContain("[EMAIL_1]");
  });
  it("passes clean prompt", () => {
    const r = evaluate(core as any, JSON.stringify({ prompt: "hello world" }));
    expect(r.block).toBe(false);
  });
});
