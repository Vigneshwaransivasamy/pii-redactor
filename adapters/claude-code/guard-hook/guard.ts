import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { loadCore } from "../../shared/src/core";

const POLICY = process.env.PII_POLICY ?? JSON.stringify({ enabled: ["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"] });

type Core = { redact: (t: string, p: string, prior: string) => string };

export function evaluate(core: Core, stdinJson: string): { block: boolean; message?: string; redacted?: string } {
  const { prompt } = JSON.parse(stdinJson);
  // Guard only detects (no restore), so it never carries session state: prior vault = "{}".
  const out = JSON.parse(core.redact(prompt, POLICY, "{}"));
  const stats = JSON.parse(out.stats_json);
  const count = Object.values(stats).reduce((a: number, b: any) => a + (b as number), 0);
  if (count > 0) return { block: true, redacted: out.redacted_text, message: `Prompt contains PII (${count}). Redacted version:\n${out.redacted_text}` };
  return { block: false };
}

export function main(): void {
  const input = readFileSync(0, "utf8");
  const r = evaluate(loadCore(), input);
  if (r.block) {
    process.stderr.write(r.message ?? "");
    process.exit(2);
  }
  process.exit(0);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
