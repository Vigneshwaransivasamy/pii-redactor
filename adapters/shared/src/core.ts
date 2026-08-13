import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

export function loadCore() {
  const wasm = require("../../../pkg/pii_core.js");
  return {
    redact: (t: string, p: string, prior: string) => wasm.redact(t, p, prior),
    restore: (t: string, v: string) => wasm.restore(t, v),
  };
}
