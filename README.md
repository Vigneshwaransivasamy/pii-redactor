# PII Redactor

On-device PII redaction for Pi and Claude Code. The project redacts sensitive values before model submission and restores reversible tokens in assistant output when a session vault is available. It does not use a SaaS service, does not add telemetry, and makes no network calls except the user's own Anthropic upstream traffic when the local Claude Code proxy is used.

## What is included

- `core/`: Rust crate `pii-core`, built to WebAssembly with `wasm-pack` into `pkg/`.
  - Exports `redact(text, policyJson, priorVaultJson)` and `restore(text, vaultJson)`.
  - Detects Tier-1 PII: `credit_card` (Luhn), `ssn`, `email`, `phone`, `ipv4`, `ipv6`, `secret` (API keys/JWT/PEM), `iban` (mod-97), and `mac`.
  - Produces reversible indexed tokens such as `[EMAIL_1]` and uses the prior vault so tokens remain stable within a session.
- `adapters/shared/`: shared Node adapter code.
  - `VaultStore` stores session vaults under `~/.pii-redactor/vaults/<session>.json` with directory mode `0700`, file mode `0600`, and a 24-hour sweep.
  - `Redactor` loads prior vaults for inbound redaction, saves the returned full vault, fails closed on redaction errors, and never throws on outbound restore.
  - `loadCore` loads the WASM package.
- `adapters/pi/`: Pi extension for seamless redact-in input transforms and restore-out on `message_end`. It fails closed by blocking a prompt if redaction fails.
- `adapters/claude-code/proxy/`: local Claude Code redacting proxy. It binds to `127.0.0.1`, redacts requests, restores responses including SSE streaming, and fails closed with a `500` before raw forwarding if redaction fails.
- `adapters/claude-code/guard-hook/`: Claude Code `UserPromptSubmit` guard fallback. It detects PII, blocks the prompt, and prints a redacted preview when the proxy is not used.

## Default policy

The default policy is in `config/policy.default.json`:

```json
{"enabled":["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"],"token_style":"indexed","entropy_threshold":3.5}
```

## Install

Run the installer from the repository root:

```bash
chmod +x install.sh
./install.sh
```

The installer is idempotent for repeated local setup. It:

1. builds the Rust/WASM core with `wasm-pack build --target nodejs --out-dir pkg`,
2. installs adapter dependencies,
3. copies the Pi extension to `~/.pi/agent/extensions/pii-redactor/`, and
4. prints Claude Code proxy and guard-hook setup guidance.

## Claude Code usage

For seamless redaction/restoration, run the local proxy and point Claude Code at it:

```bash
node adapters/claude-code/proxy/server.ts   # starts the local proxy on 127.0.0.1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8788
```

If you are not using the proxy, add the guard fallback from `config/claude-settings.snippet.json` to your Claude Code settings. The snippet wires a `hooks.UserPromptSubmit` command that invokes the guard hook. Replace the snippet's `<PII_REDACTOR_DIR>` placeholder with the absolute path to your pii-redactor checkout before using the guard-hook fallback.

## Development checks

```bash
bash test/install.test.sh
bash -n install.sh
```
