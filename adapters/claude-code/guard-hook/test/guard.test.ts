import { describe, it, expect } from "vitest";
import { evaluate, runGuard } from "../guard";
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
  it("runGuard fails closed for malformed JSON", () => {
    const r = runGuard("{", core as any);
    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe("PII guard error — blocking prompt (fail-closed)");
  });
  it("runGuard fails closed when core throws", () => {
    const r = runGuard(JSON.stringify({ prompt: "mail a@b.com" }), { redact: () => { throw new Error("boom"); } } as any);
    expect(r.exitCode).toBe(2);
    expect(r.stderr).toBe("PII guard error — blocking prompt (fail-closed)");
  });
  it("runGuard exits zero for clean prompts", () => {
    const r = runGuard(JSON.stringify({ prompt: "hello world" }), core as any);
    expect(r.exitCode).toBe(0);
    expect(r.stderr).toBeUndefined();
  });
  it("runGuard blocks PII with a redacted preview and no raw PII", () => {
    const r = runGuard(JSON.stringify({ prompt: "mail a@b.com" }), core as any);
    expect(r.exitCode).toBe(2);
    expect(r.stderr).toContain("[EMAIL_1]");
    expect(r.stderr).not.toContain("a@b.com");
  });
});
