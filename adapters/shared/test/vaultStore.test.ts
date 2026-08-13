import { describe, it, expect, beforeEach } from "vitest";
import { statSync, rmSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os"; import { join } from "node:path";
import { VaultStore } from "../src/vaultStore";

let dir: string;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "vault-")); });

describe("VaultStore", () => {
  it("saves with 0600 perms and reloads", () => {
    const s = new VaultStore(dir);
    s.save("sess1", JSON.stringify({ "[EMAIL_1]": "a@b.com" }));
    const mode = statSync(join(dir, "sess1.json")).mode & 0o777;
    expect(mode).toBe(0o600);
    expect(JSON.parse(s.load("sess1"))["[EMAIL_1]"]).toBe("a@b.com");
  });
  it("load returns \"{}\" for an unknown session", () => {
    const s = new VaultStore(dir);
    expect(s.load("never-saved")).toBe("{}");
  });
  it("save replaces prior contents", () => {
    const s = new VaultStore(dir);
    s.save("s", JSON.stringify({ "[EMAIL_1]": "a@b.com" }));
    s.save("s", JSON.stringify({ "[EMAIL_1]": "a@b.com", "[EMAIL_2]": "c@d.com" }));
    expect(JSON.parse(s.load("s"))["[EMAIL_2]"]).toBe("c@d.com");
  });
  it("delete removes file", () => {
    const s = new VaultStore(dir); s.save("s", "{}"); s.delete("s");
    expect(() => statSync(join(dir, "s.json"))).toThrow();
  });
});
