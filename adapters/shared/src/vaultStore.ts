import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export class VaultStore {
  constructor(private base: string) {
    mkdirSync(base, { recursive: true, mode: 0o700 });
    chmodSync(base, 0o700);
  }

  private path(id: string) {
    const safe = createHash("sha256").update(id).digest("hex");
    return join(this.base, `${safe}.json`);
  }

  load(id: string): string {
    try {
      return readFileSync(this.path(id), "utf8");
    } catch {
      return "{}";
    }
  }

  save(id: string, vaultJson: string): void {
    const path = this.path(id);
    writeFileSync(path, vaultJson, { mode: 0o600 });
    chmodSync(path, 0o600);
  }

  delete(id: string): void {
    try {
      rmSync(this.path(id));
    } catch {}
  }

  sweep(maxAgeMs: number): void {
    const now = Date.now();
    for (const f of readdirSync(this.base)) {
      const p = join(this.base, f);
      try {
        if (now - statSync(p).mtimeMs > maxAgeMs) rmSync(p);
      } catch {}
    }
  }
}
