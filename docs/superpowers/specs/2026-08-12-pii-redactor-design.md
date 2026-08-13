# PII Redactor — Design Spec

**Date:** 2026-08-12
**Status:** Approved (design), pending implementation
**Owner:** orchestrator (spec + review), implementation by subagents

---

## 1. Problem & Goals

Protect user data by **detecting and redacting structured PII on-device** before any prompt
reaches an LLM, and **restoring** the real values in the model's response before the user sees it.
Integrates with **Claude Code** and **Pi** agents. Fully local — **no SaaS, no network, no telemetry**.

### Goals
- One high-quality, portable detection/redaction engine (Rust → WASM).
- Reversible, indexed tokenization with an on-device vault (Option C).
- Seamless bidirectional experience in Pi (native events) and Claude Code (local proxy).
- Deterministic, checksum-validated Tier-1 detection with near-perfect precision.

### Non-Goals (YAGNI — explicit)
- No SaaS / policy server / cloud.
- No Tier-2 NER (person names, addresses, orgs) — architected for later, not built now.
- No telemetry or analytics.
- No multi-user / auth.

---

## 2. Scope — Tier-1 PII (structured)

| Type | Detection | Validation (false-positive guard) |
|---|---|---|
| Credit card | digit-group regex | **Luhn** + length 13–19 |
| SSN (US) | `\d{3}-\d{2}-\d{4}` + spaced | reject area `000/666/9xx`, group `00`, serial `0000` |
| Email | RFC-pragmatic regex | domain has valid TLD |
| Phone | E.164 + common US/intl | digit-count bounds 7–15 |
| IPv4 | dotted quad | each octet ≤ 255 |
| IPv6 | hextet regex | valid hextet structure |
| API keys / secrets | prefix patterns: `sk-`, `AKIA`, `ghp_`, `xox[baprs]-`, JWT `eyJ…`, PEM `-----BEGIN … KEY-----` | Shannon entropy threshold |
| IBAN | country+digits regex | **mod-97** checksum |
| MAC address | `xx:xx:…` / `xx-xx-…` | hex-pair structure |

---

## 3. Architecture

Monorepo, three units. **All detection logic lives only in the Rust core.** Adapters contain
zero detection logic (loading, I/O, session/vault wiring only).

```
pii-redactor/
├── core/                     # Rust crate → WASM (single source of truth)
│   ├── src/
│   │   ├── lib.rs            # wasm-bindgen exports: redact(), restore()
│   │   ├── detectors/       # one module per PII type
│   │   ├── validation.rs    # Luhn, mod-97, octet/entropy checks
│   │   ├── vault.rs         # token<->value map + reverse index
│   │   ├── policy.rs        # enabled types, token style
│   │   └── resolve.rs       # overlap/span resolution
│   └── tests/               # unit + golden + property
├── pkg/                      # wasm-pack output (generated, gitignored except types)
├── adapters/
│   ├── shared/               # TS: WASM loader + vault session persistence
│   ├── pi/                   # Pi extension (native events)
│   └── claude-code/
│       ├── proxy/            # local redacting Anthropic proxy (primary)
│       └── guard-hook/       # UserPromptSubmit fail-closed guard (fallback)
├── docs/superpowers/specs/
├── install.sh
└── README.md
```

### Core boundary contract (only two exported functions)

```
redact(text: string, policy_json: string, prior_vault_json: string)
    -> { redacted_text: string, vault_json: string, stats_json: string }
    // seeds from prior_vault_json (session vault) and continues minting;
    // vault_json is the FULL updated session vault (superset of prior).

restore(text: string, vault_json: string)
    -> restored_text: string
```

Session-stable tokens: because `redact` is seeded with the prior session vault
(`prior_vault_json`, `"{}"` on first call), a repeated value keeps its token and
new values continue numbering — no cross-prompt collisions. The adapter stores the
returned `vault_json` as the new session vault (replace, not merge).

The core is a **pure library**: no I/O, no network, no ambient clock. Everything agent-specific
lives in adapters. Consequence: the engine is testable with zero agent runtime, and a third
agent is just a new adapter.

---

## 4. Data Flow & Vault Lifecycle

**Inbound (user → model):** `text → redact(text, policy, priorVault) → {redacted_text, vault, stats}`;
store returned vault as the new session vault (replace); model receives only tokens
(`[EMAIL_1]`, `[SSN_1]`, …).

**Outbound (model → user):** `response → restore(response, vault) → real values shown to user`.

**Vault**
- JSON map `token → value` + reverse index (same value → same token within a session).
- **Scope:** one agent session. File: `~/.pii-redactor/vaults/<session_id>.json`, perms `0600`.
- **Consistency:** stable token per value across all prompts in a session.
- **Cleanup:** deleted on session end; TTL sweeper removes vault files older than 24h.
- **Never logged:** raw values never hit logs/stdout — only tokens + counts. Vault file is the
  sole at-rest copy (local, `0600`).

**Failure stance — fail-closed for privacy**
- `redact()` error → adapter **blocks** the prompt (never forwards raw text).
- `restore()` error → user sees tokenized text (safe) rather than a crash.

---

## 5. Detection Engine Design

### 5.1 Detector trait
```rust
pub struct Match { pub kind: PiiKind, pub start: usize, pub end: usize, pub value: String }

pub trait Detector {
    fn kind(&self) -> PiiKind;
    fn find(&self, text: &str) -> Vec<Match>;   // byte spans (UTF-8 safe)
    fn validate(&self, candidate: &str) -> bool; // checksum/structural gate
}
```

### 5.2 Pipeline (single pass, deterministic)
1. Run all enabled detectors → collect candidate `Match`es.
2. `validate()` each; drop failures.
3. **Overlap resolution** (`resolve.rs`): sort by `start`; on overlap keep higher-priority kind
   (e.g. credit_card > phone on shared digits); drop the rest. No nested/overlapping spans survive.
4. Assign tokens via vault (reuse token for repeated value); build `redacted_text` by splicing
   non-overlapping spans back-to-front to preserve byte offsets.
5. Emit `stats` (per-kind counts only).

### 5.3 Quality mechanisms
- Checksums/validators over greedy regex → precision without losing recall.
- UTF-8-safe byte spans; never slice mid-codepoint.
- Deterministic: same input + policy → identical output (bit-for-bit).
- Regexes compiled once (`once_cell`/`lazy_static`); no allocation in the hot splice loop.

### 5.4 Policy (`policy.json`, local)
```json
{
  "enabled": ["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"],
  "token_style": "indexed",           // indexed -> [EMAIL_1]
  "entropy_threshold": 3.5
}
```
Loaded by adapters, passed into `redact()`. Ships with a sensible default; user overrides locally.

---

## 6. Integration Design

### 6.1 Pi adapter (seamless, native)
- `session_start` → load/create vault for `session_id`.
- `input` event → `return { action: "transform", text: redact(text).redacted_text }` (redact inbound).
- `message_end` (assistant) → `return { message: restore(message, vault) }` (restore outbound).
- `session_shutdown` → delete vault file.
- Fail-closed: if `redact` throws, return `{ action: "handled" }` with a user notice (prompt not sent).

### 6.2 Claude Code — proxy (primary, seamless)
Claude Code's `UserPromptSubmit` hook **cannot rewrite prompt text** (confirmed: Anthropic issues
#27365/#34390/#53330 — hooks may only read/block/append). Therefore transparent redaction is done
at the API layer:
- Local Node proxy; user sets `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>`.
- On request: walk message content, `redact()` each user text block, persist vault keyed by a
  stable session id (from request/conversation id).
- On response (incl. streaming): `restore()` assistant text before returning to Claude Code.
- Fail-closed: redact error → proxy returns an error rather than forwarding raw text upstream.

### 6.3 Claude Code — guard hook (fallback)
- `UserPromptSubmit` hook runs the WASM detector; if PII found, **block** (exit 2) and print the
  redacted version for the user to paste back. Protects fully; not seamless. Zero infra.

---

## 7. Program Design — Implementation Blueprint

Ordered, isolated work units. Each unit lists deliverable, interface, and done-criteria so a
subagent can execute it independently and the orchestrator can review against a fixed contract.

### WU-1 — Rust core scaffolding
- Deliverable: `core/` cargo crate, `wasm-bindgen`, module skeleton, `PiiKind` enum, `Match`,
  `Detector` trait, empty `redact`/`restore` returning typed shapes.
- Done: `cargo build` + `wasm-pack build` succeed; two exports callable from a Node smoke test.

### WU-2 — Validators (`validation.rs`)
- Deliverable: `luhn()`, `iban_mod97()`, `ipv4_octets()`, `shannon_entropy()`, SSN range checks.
- Done: unit tests incl. negative cases; 100% of validator branches covered.

### WU-3 — Detectors (`detectors/*`)
- Deliverable: one module per Tier-1 type implementing `Detector`, using WU-2 validators.
- Interface: `find(&str) -> Vec<Match>` (byte spans), `validate(&str) -> bool`.
- Done: per-detector positive + near-miss negative tests pass.

### WU-4 — Vault + policy + resolver
- Deliverable: `vault.rs` (map + reverse index + token minting), `policy.rs` (parse/apply),
  `resolve.rs` (overlap resolution with priority table).
- Done: property test `restore(redact(x).text, vault) == x`; overlap unit tests.

### WU-5 — `redact` / `restore` wiring (`lib.rs`)
- Deliverable: full pipeline (§5.2) behind the two exports; JSON (de)serialization via `serde`.
- Done: golden-corpus test (realistic prompts) diffs clean; deterministic across runs.

### WU-6 — Shared TS adapter (`adapters/shared`)
- Deliverable: WASM loader; vault session persistence (`~/.pii-redactor/vaults/<id>.json`, `0600`,
  TTL sweep); fail-closed helpers.
- Done: unit tests with a mocked core; file perms asserted.

### WU-7 — Pi extension (`adapters/pi`)
- Deliverable: extension wiring §6.1.
- Done: tests over mocked Pi events assert redact-in / restore-out and fail-closed.

### WU-8 — Claude Code proxy (`adapters/claude-code/proxy`)
- Deliverable: local proxy §6.2 incl. streaming restore.
- Done: tests over mocked Anthropic request/response (unary + streamed) assert redact/restore +
  fail-closed.

### WU-9 — Claude Code guard hook (`adapters/claude-code/guard-hook`)
- Deliverable: `UserPromptSubmit` script §6.3.
- Done: test asserts block-on-PII (exit 2) and pass-through when clean.

### WU-10 — Packaging (`install.sh`, `README.md`, settings snippets)
- Deliverable: build + install both wirings; documented `ANTHROPIC_BASE_URL` + hook/settings.
- Done: fresh-machine dry-run documented; `install.sh` idempotent.

**Dependency order:** WU-1 → WU-2 → WU-3 → WU-4 → WU-5 (core complete) →
WU-6 → {WU-7, WU-8, WU-9 in parallel} → WU-10.

---

## 8. Testing Strategy
- **Rust unit** per detector: positive, near-miss negative, boundary.
- **Property:** `restore(redact(x).text, vault) == x` (round-trip identity).
- **Golden corpus:** committed realistic prompts → expected outputs; CI diff.
- **Overlap/UTF-8 fuzz:** random multi-PII + multibyte strings.
- **Adapter (TS):** mocked Pi events + mocked proxy req/resp; assert fail-closed on core error.

## 9. Performance Targets
- Redaction < 2 ms for a typical prompt (single pass, compiled regex, no hot-loop allocs).
- WASM binary < 500 KB (Tier-1, no ML).
- Pi path in-process (no IPC); proxy adds one loopback hop (~sub-ms).

## 10. Security & Privacy
- 100% on-device; no network egress from core or adapters.
- Vault files `0600`, session-scoped, TTL-swept; raw PII never logged.
- Fail-closed everywhere raw PII could leak.

## 11. Risks & Mitigations
| Risk | Mitigation |
|---|---|
| Regex false positives | checksum/entropy validators + overlap priority |
| Streaming restore splits a token across chunks | proxy buffers partial-token tail until resolvable |
| Vault id mismatch (proxy vs conversation) | derive stable id from conversation/request id; fallback per-process id |
| Claude Code hook cannot rewrite prompt | proxy is primary; guard hook is fail-closed fallback |

## 12. Roles
- **Orchestrator:** owns this spec, reviews/evaluates every subagent deliverable against WU
  done-criteria; writes no product code.
- **Subagents (`worker`, `openai-codex/gpt-5.1-codex`):** implement WUs.
- **Reviewer subagent (`reviewer`):** independent fresh-context review before orchestrator gate.
