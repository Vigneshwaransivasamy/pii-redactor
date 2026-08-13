import { VaultStore } from "./vaultStore";

type Core = {
  redact: (t: string, p: string, prior: string) => string;
  restore: (t: string, v: string) => string;
};

export class Redactor {
  private store: VaultStore;

  constructor(private core: Core, baseDir: string) {
    this.store = new VaultStore(baseDir);
  }

  redactInbound(sessionId: string, text: string, policyJson: string): { text: string; stats: Record<string, number> } {
    const prior = this.store.load(sessionId);
    const out = JSON.parse(this.core.redact(text, policyJson, prior));
    this.store.save(sessionId, out.vault_json);
    return { text: out.redacted_text, stats: JSON.parse(out.stats_json) };
  }

  restoreOutbound(sessionId: string, text: string): string {
    try {
      return this.core.restore(text, this.store.load(sessionId));
    } catch {
      return text;
    }
  }

  endSession(sessionId: string): void {
    this.store.delete(sessionId);
  }

  sweep(maxAgeMs = 24 * 3600 * 1000): void {
    this.store.sweep(maxAgeMs);
  }
}
