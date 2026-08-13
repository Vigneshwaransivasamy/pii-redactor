import { describe, it, expect } from "vitest";
import { Redactor } from "../src/redactor";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";

// fakeCore mimics the 3-arg core: it SEEDS from priorVaultJson so repeated values
// keep their token and new values continue numbering (session stability).
const fakeCore = {
  redact: (t: string, _p: string, prior: string) => {
    const vault: Record<string, string> = JSON.parse(prior || "{}");
    const rev: Record<string, string> = {}; for (const k in vault) rev[vault[k]] = k;
    let n = Object.keys(vault).length;
    let text = t;
    for (const m of t.match(/\S+@\S+\.\S+/g) ?? []) {
      const tok = rev[m] ?? `[EMAIL_${++n}]`;
      vault[tok] = m; rev[m] = tok; text = text.split(m).join(tok);
    }
    return JSON.stringify({ redacted_text: text, vault_json: JSON.stringify(vault), stats_json: "{}" });
  },
  restore: (t: string, v: string) => { const m = JSON.parse(v); let o = t; for (const k in m) o = o.split(k).join(m[k]); return o; },
};

describe("Redactor", () => {
  it("redacts inbound and restores outbound via session vault", () => {
    const dir = mkdtempSync(join(tmpdir(), "r-"));
    const r = new Redactor(fakeCore as any, dir);
    const { text } = r.redactInbound("s1", "hi a@b.com", "{}");
    expect(text).toBe("hi [EMAIL_1]");
    expect(r.restoreOutbound("s1", "reply [EMAIL_1]")).toBe("reply a@b.com");
  });
  it("tokens stay stable across prompts in a session (no collision)", () => {
    const dir = mkdtempSync(join(tmpdir(), "r-"));
    const r = new Redactor(fakeCore as any, dir);
    r.redactInbound("s1", "first a@b.com", "{}");
    const { text } = r.redactInbound("s1", "again a@b.com plus c@d.com", "{}");
    expect(text).toContain("[EMAIL_1]");   // a@b.com kept its token
    expect(text).toContain("[EMAIL_2]");   // c@d.com is new, no collision
    expect(r.restoreOutbound("s1", "[EMAIL_1] & [EMAIL_2]")).toBe("a@b.com & c@d.com");
  });
  it("fail-closed: throws when core.redact throws", () => {
    const dir = mkdtempSync(join(tmpdir(), "r-"));
    const bad = { redact: () => { throw new Error("boom"); }, restore: () => "" };
    const r = new Redactor(bad as any, dir);
    expect(() => r.redactInbound("s2", "x", "{}")).toThrow();
  });
});
