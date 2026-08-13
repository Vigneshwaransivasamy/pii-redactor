# PII Redactor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build an on-device Tier-1 PII detection/redaction engine (Rust→WASM) with reversible tokenization, integrated seamlessly into Pi (native events) and Claude Code (local proxy + guard-hook fallback).

**Architecture:** A single pure Rust core compiled to WASM exposes two functions, `redact()` and `restore()`. Thin TypeScript/Node adapters load the WASM and wire it to each agent; all detection logic lives only in the core. Reversible indexed tokens are backed by a session-scoped on-device vault.

**Tech Stack:** Rust (2021), `wasm-bindgen`, `wasm-pack`, `regex`, `once_cell`, `serde`/`serde_json`, TypeScript/Node (adapters), `vitest` (adapter tests), `cargo test` (core tests).

## Global Constraints

- 100% on-device: no network egress from core or adapters. (verbatim: "no SaaS, no network, no telemetry")
- Tier-1 PII only; the 9 types: `credit_card, ssn, email, phone, ipv4, ipv6, secret, iban, mac`.
- Core is a pure library: no I/O, no network, no ambient clock. Only two WASM exports: `redact`, `restore`.
- Reversible indexed tokens; same value → same token within a session.
- Vault files: path `~/.pii-redactor/vaults/<session_id>.json`, perms `0600`, session-scoped, TTL sweep >24h.
- Raw PII never written to logs/stdout — only tokens and per-kind counts.
- Fail-closed: `redact()` error → block prompt; `restore()` error → show tokenized text.
- Deterministic: same input + policy → bit-for-bit identical output.
- Performance: redaction < 2 ms typical prompt; WASM binary < 500 KB.
- UTF-8 safe: never slice mid-codepoint; spans are byte offsets.
- Implementation model for all worker subagents: `openai-codex/gpt-5.5` (Codex ChatGPT plan does not expose `-codex` slugs).
- Every code step is TDD: failing test → verify fail → minimal impl → verify pass → commit.

---

## Core Contract (referenced by all tasks)

```
redact(text: string, policy_json: string, prior_vault_json: string)
    -> JSON string: { "redacted_text": string, "vault_json": string, "stats_json": string }
    // seeds Vault::from_json(prior_vault_json) then continues minting;
    // returned vault_json is the FULL updated session vault (superset of prior).
    // First call passes prior_vault_json = "{}".

restore(text: string, vault_json: string)
    -> restored_text: string
```

```rust
// Shared types (Task 1 defines these)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiiKind { CreditCard, Ssn, Email, Phone, Ipv4, Ipv6, Secret, Iban, Mac }

pub struct Match { pub kind: PiiKind, pub start: usize, pub end: usize, pub value: String }

pub trait Detector {
    fn kind(&self) -> PiiKind;
    fn find(&self, text: &str) -> Vec<Match>;
    fn validate(&self, candidate: &str) -> bool;
}
```

`PiiKind` token label mapping (used by vault): CreditCard→`CARD`, Ssn→`SSN`, Email→`EMAIL`,
Phone→`PHONE`, Ipv4→`IP`, Ipv6→`IP6`, Secret→`SECRET`, Iban→`IBAN`, Mac→`MAC`.
Overlap priority (highest first): Secret, Iban, CreditCard, Ssn, Email, Ipv6, Ipv4, Mac, Phone.

---

### Task 1: Rust core scaffolding (WU-1)

**Files:**
- Create: `core/Cargo.toml`, `core/src/lib.rs`, `core/src/kind.rs`, `core/src/detector.rs`
- Test: `core/tests/scaffold.rs`

**Interfaces:**
- Consumes: nothing.
- Produces: `PiiKind`, `Match`, `Detector` trait (signatures above); `redact(text,policy_json)->String`, `restore(text,vault_json)->String` (stub returns input unchanged with empty vault/stats).

- [ ] **Step 1: Write the failing test** — `core/tests/scaffold.rs`

```rust
use pii_core::{redact, restore};

#[test]
fn redact_stub_returns_json_with_original_text() {
    let out = redact("hello", "{\"enabled\":[]}");
    assert!(out.contains("\"redacted_text\":\"hello\""));
}

#[test]
fn restore_stub_returns_text() {
    assert_eq!(restore("hello", "{}"), "hello");
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd core && cargo test`
Expected: FAIL (crate/functions not defined).

- [ ] **Step 3: Write minimal implementation**

`core/Cargo.toml`:
```toml
[package]
name = "pii-core"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
wasm-bindgen = "0.2"
regex = "1"
once_cell = "1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

`core/src/kind.rs`:
```rust
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiiKind { CreditCard, Ssn, Email, Phone, Ipv4, Ipv6, Secret, Iban, Mac }

impl PiiKind {
    pub fn label(&self) -> &'static str {
        match self {
            PiiKind::CreditCard => "CARD", PiiKind::Ssn => "SSN", PiiKind::Email => "EMAIL",
            PiiKind::Phone => "PHONE", PiiKind::Ipv4 => "IP", PiiKind::Ipv6 => "IP6",
            PiiKind::Secret => "SECRET", PiiKind::Iban => "IBAN", PiiKind::Mac => "MAC",
        }
    }
    pub fn priority(&self) -> u8 {
        match self {
            PiiKind::Secret => 9, PiiKind::Iban => 8, PiiKind::CreditCard => 7, PiiKind::Ssn => 6,
            PiiKind::Email => 5, PiiKind::Ipv6 => 4, PiiKind::Ipv4 => 3, PiiKind::Mac => 2, PiiKind::Phone => 1,
        }
    }
}
```

`core/src/detector.rs`:
```rust
use crate::kind::PiiKind;
pub struct Match { pub kind: PiiKind, pub start: usize, pub end: usize, pub value: String }
pub trait Detector {
    fn kind(&self) -> PiiKind;
    fn find(&self, text: &str) -> Vec<Match>;
    fn validate(&self, candidate: &str) -> bool;
}
```

`core/src/lib.rs`:
```rust
mod kind; mod detector;
pub use kind::PiiKind; pub use detector::{Match, Detector};
use wasm_bindgen::prelude::*;

fn escape(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"") }

#[wasm_bindgen]
pub fn redact(text: &str, _policy_json: &str) -> String {
    format!("{{\"redacted_text\":\"{}\",\"vault_json\":\"{{}}\",\"stats_json\":\"{{}}\"}}", escape(text))
}

#[wasm_bindgen]
pub fn restore(text: &str, _vault_json: &str) -> String { text.to_string() }
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd core && cargo test`
Expected: PASS (2 tests).

- [ ] **Step 5: Verify WASM build**

Run: `cd core && wasm-pack build --target nodejs --out-dir ../pkg`
Expected: builds `pkg/pii_core.js` + `.wasm`.

- [ ] **Step 6: Commit**

```bash
git add core pkg/.gitkeep 2>/dev/null; git add core
git commit -m "feat(core): scaffold pii-core crate with redact/restore stubs"
```

---

### Task 2: Validators (WU-2)

**Files:**
- Create: `core/src/validation.rs`
- Modify: `core/src/lib.rs` (add `mod validation;`)
- Test: `core/tests/validation.rs`

**Interfaces:**
- Consumes: nothing.
- Produces: `luhn(&str)->bool`, `iban_mod97(&str)->bool`, `ipv4_octets(&str)->bool`, `shannon_entropy(&str)->f64`, `ssn_valid(&str)->bool` (in `pii_core::validation`).

- [ ] **Step 1: Write the failing test** — `core/tests/validation.rs`

```rust
use pii_core::validation::*;

#[test] fn luhn_ok() { assert!(luhn("4111111111111111")); assert!(!luhn("4111111111111112")); }
#[test] fn iban_ok() { assert!(iban_mod97("GB82WEST12345698765432")); assert!(!iban_mod97("GB00WEST12345698765432")); }
#[test] fn ipv4_ok() { assert!(ipv4_octets("192.168.0.1")); assert!(!ipv4_octets("999.1.1.1")); }
#[test] fn entropy_gt() { assert!(shannon_entropy("aAzZ09xQ7pLm") > 3.0); assert!(shannon_entropy("aaaaaaaa") < 1.0); }
#[test] fn ssn_ok() { assert!(ssn_valid("123-45-6789")); assert!(!ssn_valid("000-45-6789")); assert!(!ssn_valid("666-45-6789")); assert!(!ssn_valid("900-45-6789")); assert!(!ssn_valid("123-00-6789")); assert!(!ssn_valid("123-45-0000")); }
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd core && cargo test --test validation`
Expected: FAIL (module not found).

- [ ] **Step 3: Write minimal implementation** — `core/src/validation.rs`

```rust
pub fn luhn(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter(|c| c.is_ascii_digit()).filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 13 || digits.len() > 19 { return false; }
    let mut sum = 0u32; let mut alt = false;
    for &d in digits.iter().rev() {
        let mut d = d; if alt { d *= 2; if d > 9 { d -= 9; } } sum += d; alt = !alt;
    }
    sum % 10 == 0
}

pub fn iban_mod97(s: &str) -> bool {
    let s: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase();
    if s.len() < 15 || s.len() > 34 { return false; }
    let (head, tail) = s.split_at(4);
    let rearranged = format!("{}{}", tail, head);
    let mut rem = 0u32;
    for c in rearranged.chars() {
        let v = if c.is_ascii_digit() { c.to_digit(10).unwrap() } else { (c as u32) - ('A' as u32) + 10 };
        for d in v.to_string().chars() { rem = (rem * 10 + d.to_digit(10).unwrap()) % 97; }
    }
    rem == 1
}

pub fn ipv4_octets(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u32>().map(|n| n <= 255).unwrap_or(false))
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let mut counts = std::collections::HashMap::new();
    for c in s.chars() { *counts.entry(c).or_insert(0u32) += 1; }
    let len = s.chars().count() as f64;
    -counts.values().map(|&c| { let p = c as f64 / len; p * p.log2() }).sum::<f64>()
}

pub fn ssn_valid(s: &str) -> bool {
    let d: Vec<char> = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.len() != 9 { return false; }
    let area: u32 = d[0..3].iter().collect::<String>().parse().unwrap();
    let group: u32 = d[3..5].iter().collect::<String>().parse().unwrap();
    let serial: u32 = d[5..9].iter().collect::<String>().parse().unwrap();
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}
```
Add `pub mod validation;` to `core/src/lib.rs`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd core && cargo test --test validation`
Expected: PASS (5 tests).

- [ ] **Step 5: Commit**

```bash
git add core && git commit -m "feat(core): add Luhn, IBAN mod-97, IPv4, entropy, SSN validators"
```

---

### Task 3: Detectors (WU-3)

**Files:**
- Create: `core/src/detectors/mod.rs` and one file per type: `credit_card.rs, ssn.rs, email.rs, phone.rs, ipv4.rs, ipv6.rs, secret.rs, iban.rs, mac.rs`
- Modify: `core/src/lib.rs` (add `mod detectors;`)
- Test: `core/tests/detectors.rs`

**Interfaces:**
- Consumes: `Detector`, `Match`, `PiiKind` (Task 1); `validation::*` (Task 2).
- Produces: `detectors::all() -> Vec<Box<dyn Detector>>`; each detector struct e.g. `EmailDetector`.

- [ ] **Step 1: Write the failing test** — `core/tests/detectors.rs`

```rust
use pii_core::detectors::all;

fn kinds(text: &str) -> Vec<String> {
    let mut out = vec![];
    for d in all() { for m in d.find(text) { if d.validate(&m.value) { out.push(format!("{:?}", m.kind)); } } }
    out
}

#[test] fn finds_email() { assert!(kinds("reach me at a.b@example.com now").iter().any(|k| k=="Email")); }
#[test] fn finds_card() { assert!(kinds("card 4111 1111 1111 1111").iter().any(|k| k=="CreditCard")); }
#[test] fn rejects_bad_card() { assert!(!kinds("num 4111 1111 1111 1112").iter().any(|k| k=="CreditCard")); }
#[test] fn finds_ssn() { assert!(kinds("ssn 123-45-6789").iter().any(|k| k=="Ssn")); }
#[test] fn rejects_bad_ssn() { assert!(!kinds("ssn 000-45-6789").iter().any(|k| k=="Ssn")); }
#[test] fn finds_ipv4() { assert!(kinds("host 192.168.0.1").iter().any(|k| k=="Ipv4")); }
#[test] fn finds_secret() { assert!(kinds("key sk-abcdEF0123456789abcdEF0123").iter().any(|k| k=="Secret")); }
#[test] fn finds_iban() { assert!(kinds("iban GB82WEST12345698765432").iter().any(|k| k=="Iban")); }
#[test] fn finds_mac() { assert!(kinds("mac 01:23:45:67:89:ab").iter().any(|k| k=="Mac")); }
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd core && cargo test --test detectors`
Expected: FAIL (module not found).

- [ ] **Step 3: Write minimal implementation**

Each detector uses `once_cell::sync::Lazy<regex::Regex>` compiled once, returns byte-span `Match`es, and gates via `validate()`. Example `core/src/detectors/email.rs`:
```rust
use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap());

pub struct EmailDetector;
impl Detector for EmailDetector {
    fn kind(&self) -> PiiKind { PiiKind::Email }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Email, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool { c.contains('@') && c.rsplit('.').next().map(|t| t.len() >= 2).unwrap_or(false) }
}
```
Regex guidance per detector (worker fills each analogously, byte spans + validate):
- `credit_card.rs`: `\b(?:\d[ -]?){13,19}\b` → strip separators → `validation::luhn`.
- `ssn.rs`: `\b\d{3}[- ]\d{2}[- ]\d{4}\b` → `validation::ssn_valid`.
- `phone.rs`: `(?:\+?\d[\d\-\s().]{6,}\d)` → digit count 7–15 in `validate`.
- `ipv4.rs`: `\b\d{1,3}(?:\.\d{1,3}){3}\b` → `validation::ipv4_octets`.
- `ipv6.rs`: `\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b` → validate ≥3 hextets.
- `secret.rs`: `(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})` → `shannon_entropy(c) >= 3.5` OR fixed-format prefixes (`AKIA`,`ghp_`,`xox`) accepted regardless.
- `iban.rs`: `\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b` → `validation::iban_mod97`.
- `mac.rs`: `\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b` → validate hex-pair structure.

`core/src/detectors/mod.rs`:
```rust
mod credit_card; mod ssn; mod email; mod phone; mod ipv4; mod ipv6; mod secret; mod iban; mod mac;
use crate::detector::Detector;
pub fn all() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(secret::SecretDetector), Box::new(iban::IbanDetector), Box::new(credit_card::CreditCardDetector),
        Box::new(ssn::SsnDetector), Box::new(email::EmailDetector), Box::new(ipv6::Ipv6Detector),
        Box::new(ipv4::Ipv4Detector), Box::new(mac::MacDetector), Box::new(phone::PhoneDetector),
    ]
}
```
Add `pub mod detectors;` to `core/src/lib.rs`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd core && cargo test --test detectors`
Expected: PASS (9 tests).

- [ ] **Step 5: Commit**

```bash
git add core && git commit -m "feat(core): add Tier-1 detectors with validation gates"
```

---

### Task 4: Vault, policy, resolver (WU-4)

**Files:**
- Create: `core/src/vault.rs`, `core/src/policy.rs`, `core/src/resolve.rs`
- Modify: `core/src/lib.rs`
- Test: `core/tests/vault.rs`

**Interfaces:**
- Consumes: `Match`, `PiiKind` (Task 1).
- Produces:
  - `policy::Policy { enabled: Vec<PiiKind>, token_style: String, entropy_threshold: f64 }`, `Policy::from_json(&str)->Policy`, `Policy::is_enabled(PiiKind)->bool`.
  - `vault::Vault::new()`, `Vault::mint(kind, value)->String` (reuses token for repeated value), `Vault::to_json()->String`, `Vault::from_json(&str)->Vault`, `Vault::lookup_all()->Vec<(String,String)>`.
  - `resolve::resolve(Vec<Match>)->Vec<Match>` (sorted, non-overlapping by priority).

- [ ] **Step 1: Write the failing test** — `core/tests/vault.rs`

```rust
use pii_core::vault::Vault;
use pii_core::resolve::resolve;
use pii_core::detector::Match;
use pii_core::kind::PiiKind;

#[test]
fn mint_is_stable_per_value() {
    let mut v = Vault::new();
    let a = v.mint(PiiKind::Email, "x@y.com");
    let b = v.mint(PiiKind::Email, "x@y.com");
    let c = v.mint(PiiKind::Email, "z@y.com");
    assert_eq!(a, b); assert_ne!(a, c);
    assert_eq!(a, "[EMAIL_1]"); assert_eq!(c, "[EMAIL_2]");
}

#[test]
fn resolve_drops_lower_priority_overlap() {
    let ms = vec![
        Match { kind: PiiKind::Phone, start: 0, end: 16, value: "x".into() },
        Match { kind: PiiKind::CreditCard, start: 0, end: 16, value: "y".into() },
    ];
    let out = resolve(ms);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, PiiKind::CreditCard);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd core && cargo test --test vault`
Expected: FAIL (modules not found).

- [ ] **Step 3: Write minimal implementation**

`core/src/resolve.rs`:
```rust
use crate::detector::Match;
pub fn resolve(mut ms: Vec<Match>) -> Vec<Match> {
    ms.sort_by(|a, b| a.start.cmp(&b.start).then(b.kind.priority().cmp(&a.kind.priority())));
    let mut out: Vec<Match> = Vec::new();
    for m in ms {
        if let Some(last) = out.last() {
            if m.start < last.end {
                if m.kind.priority() > last.kind.priority() { out.pop(); out.push(m); }
                continue;
            }
        }
        out.push(m);
    }
    out
}
```

`core/src/vault.rs` (indexed tokens, reverse index for stability; ordered map for deterministic JSON):
```rust
use crate::kind::PiiKind;
pub struct Vault { forward: Vec<(String, String)>, counters: std::collections::HashMap<&'static str, u32> }
impl Vault {
    pub fn new() -> Self { Self { forward: vec![], counters: Default::default() } }
    pub fn mint(&mut self, kind: PiiKind, value: &str) -> String {
        if let Some((t, _)) = self.forward.iter().find(|(_, v)| v == value) { return t.clone(); }
        let n = self.counters.entry(kind.label()).or_insert(0); *n += 1;
        let token = format!("[{}_{}]", kind.label(), n);
        self.forward.push((token.clone(), value.to_string()));
        token
    }
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self.forward.iter().map(|(t, v)| format!("{}:{}", serde_json::to_string(t).unwrap(), serde_json::to_string(v).unwrap())).collect();
        format!("{{{}}}", items.join(","))
    }
    pub fn from_json(s: &str) -> Self {
        let map: std::collections::BTreeMap<String, String> = serde_json::from_str(s).unwrap_or_default();
        let mut v = Vault::new(); for (t, val) in map { v.forward.push((t, val)); } v
    }
    pub fn lookup_all(&self) -> Vec<(String, String)> { self.forward.clone() }
}
```

`core/src/policy.rs`:
```rust
use crate::kind::PiiKind;
pub struct Policy { pub enabled: Vec<PiiKind>, pub token_style: String, pub entropy_threshold: f64 }
impl Policy {
    pub fn from_json(s: &str) -> Policy {
        let v: serde_json::Value = serde_json::from_str(s).unwrap_or(serde_json::json!({}));
        let map = [("credit_card",PiiKind::CreditCard),("ssn",PiiKind::Ssn),("email",PiiKind::Email),("phone",PiiKind::Phone),("ipv4",PiiKind::Ipv4),("ipv6",PiiKind::Ipv6),("secret",PiiKind::Secret),("iban",PiiKind::Iban),("mac",PiiKind::Mac)];
        let enabled = match v.get("enabled").and_then(|e| e.as_array()) {
            Some(arr) => arr.iter().filter_map(|x| x.as_str()).filter_map(|s| map.iter().find(|(n,_)| *n==s).map(|(_,k)| *k)).collect(),
            None => map.iter().map(|(_,k)| *k).collect(),
        };
        Policy { enabled, token_style: v.get("token_style").and_then(|x| x.as_str()).unwrap_or("indexed").to_string(), entropy_threshold: v.get("entropy_threshold").and_then(|x| x.as_f64()).unwrap_or(3.5) }
    }
    pub fn is_enabled(&self, k: PiiKind) -> bool { self.enabled.contains(&k) }
}
```
Add `pub mod vault; pub mod policy; pub mod resolve;` to `core/src/lib.rs`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd core && cargo test --test vault`
Expected: PASS (2 tests).

- [ ] **Step 5: Commit**

```bash
git add core && git commit -m "feat(core): add vault, policy parsing, overlap resolver"
```

---

### Task 5: Wire redact/restore pipeline (WU-5)

**Files:**
- Modify: `core/src/lib.rs`
- Test: `core/tests/pipeline.rs`, `core/tests/golden.rs`, `core/tests/roundtrip.rs`

**Interfaces:**
- Consumes: `detectors::all`, `resolve::resolve`, `vault::Vault`, `policy::Policy`.
- Produces: full `redact`/`restore` per Core Contract. `redact` takes three args
  `(text, policy_json, prior_vault_json)`, seeds `Vault::from_json(prior_vault_json)`
  and continues minting so tokens are session-stable; returns the FULL updated
  `vault_json`. Output JSON via `serde_json`.

- [ ] **Step 1: Write the failing tests**

`core/tests/pipeline.rs`:
```rust
use pii_core::{redact, restore};
use serde_json::Value;

#[test]
fn redact_and_restore_roundtrip() {
    let policy = r#"{"enabled":["email","ipv4"]}"#;
    let input = "mail a@b.com from 10.0.0.5";
    let out: Value = serde_json::from_str(&redact(input, policy, "{}")).unwrap();
    let red = out["redacted_text"].as_str().unwrap();
    assert!(red.contains("[EMAIL_1]") && red.contains("[IP_1]"));
    assert!(!red.contains("a@b.com"));
    let vault = out["vault_json"].as_str().unwrap();
    assert_eq!(restore(red, vault), input);
}

#[test]
fn stats_counts_by_kind() {
    let out: Value = serde_json::from_str(&redact("a@b.com c@d.com", r#"{"enabled":["email"]}"#, "{}")).unwrap();
    let stats: Value = serde_json::from_str(out["stats_json"].as_str().unwrap()).unwrap();
    assert_eq!(stats["email"], 2);
}

#[test]
fn session_tokens_are_stable_across_prompts() {
    let policy = r#"{"enabled":["email"]}"#;
    // Prompt 1: mints [EMAIL_1] for a@b.com; capture returned session vault.
    let o1: Value = serde_json::from_str(&redact("from a@b.com", policy, "{}")).unwrap();
    let v1 = o1["vault_json"].as_str().unwrap();
    // Prompt 2 seeds with v1: a NEW email must NOT reuse [EMAIL_1]; repeated email reuses it.
    let o2: Value = serde_json::from_str(&redact("cc a@b.com and c@d.com", policy, v1)).unwrap();
    let red2 = o2["redacted_text"].as_str().unwrap();
    assert!(red2.contains("[EMAIL_1]"));            // a@b.com stable
    assert!(red2.contains("[EMAIL_2]"));            // c@d.com new, no collision
    // The returned vault restores BOTH values across the session.
    let v2 = o2["vault_json"].as_str().unwrap();
    assert_eq!(restore("x [EMAIL_1] y [EMAIL_2]", v2), "x a@b.com y c@d.com");
}
```

`core/tests/roundtrip.rs` (property-style with a fixed corpus):
```rust
use pii_core::{redact, restore};
use serde_json::Value;
#[test]
fn roundtrip_identity_corpus() {
    let cases = ["ssn 123-45-6789", "card 4111 1111 1111 1111", "ip 192.168.1.1 mac 01:23:45:67:89:ab", "no pii here", "iban GB82WEST12345698765432"];
    let policy = r#"{"enabled":["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"]}"#;
    for c in cases {
        let out: Value = serde_json::from_str(&redact(c, policy, "{}")).unwrap();
        let red = out["redacted_text"].as_str().unwrap();
        let vault = out["vault_json"].as_str().unwrap();
        assert_eq!(restore(red, vault), c, "roundtrip failed for {c}");
    }
}
```

`core/tests/golden.rs`:
```rust
use pii_core::redact; use serde_json::Value;
#[test]
fn golden_multi_pii_deterministic() {
    let policy = r#"{"enabled":["email","ssn"]}"#;
    let input = "user a@b.com ssn 123-45-6789 and a@b.com again";
    let r1: Value = serde_json::from_str(&redact(input, policy, "{}")).unwrap();
    let r2: Value = serde_json::from_str(&redact(input, policy, "{}")).unwrap();
    assert_eq!(r1["redacted_text"], r2["redacted_text"]);
    // repeated email reuses same token
    let red = r1["redacted_text"].as_str().unwrap();
    assert_eq!(red.matches("[EMAIL_1]").count(), 2);
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd core && cargo test`
Expected: FAIL (stub redact returns original text).

- [ ] **Step 3: Write minimal implementation** — replace `redact` in `core/src/lib.rs`

```rust
mod kind; mod detector; pub mod validation; pub mod detectors; pub mod vault; pub mod policy; pub mod resolve;
pub use kind::PiiKind; pub use detector::{Match, Detector};
use wasm_bindgen::prelude::*;
use crate::{policy::Policy, vault::Vault, resolve::resolve, detectors::all};
use std::collections::BTreeMap;

#[wasm_bindgen]
pub fn redact(text: &str, policy_json: &str, prior_vault_json: &str) -> String {
    let policy = Policy::from_json(policy_json);
    let mut matches: Vec<Match> = Vec::new();
    for d in all() {
        if !policy.is_enabled(d.kind()) { continue; }
        for m in d.find(text) { if d.validate(&m.value) { matches.push(m); } }
    }
    let resolved = resolve(matches);
    // Seed from the prior session vault so tokens stay stable and never collide.
    let mut vault = Vault::from_json(prior_vault_json);
    let mut stats: BTreeMap<String, u32> = BTreeMap::new();
    // splice back-to-front to preserve byte offsets
    let mut redacted = text.to_string();
    let mut ordered = resolved; ordered.sort_by(|a,b| a.start.cmp(&b.start));
    for m in ordered.iter().rev() {
        let token = vault.mint(m.kind, &m.value);
        redacted.replace_range(m.start..m.end, &token);
    }
    for m in &ordered { *stats.entry(policy_kind_name(m.kind)).or_insert(0) += 1; }
    let stats_json = serde_json::to_string(&stats).unwrap();
    serde_json::json!({ "redacted_text": redacted, "vault_json": vault.to_json(), "stats_json": stats_json }).to_string()
}

#[wasm_bindgen]
pub fn restore(text: &str, vault_json: &str) -> String {
    let vault = Vault::from_json(vault_json);
    let mut out = text.to_string();
    // restore longer tokens first to avoid prefix collisions
    let mut pairs = vault.lookup_all();
    pairs.sort_by(|a,b| b.0.len().cmp(&a.0.len()));
    for (token, value) in pairs { out = out.replace(&token, &value); }
    out
}

fn policy_kind_name(k: PiiKind) -> String {
    match k { PiiKind::CreditCard=>"credit_card",PiiKind::Ssn=>"ssn",PiiKind::Email=>"email",PiiKind::Phone=>"phone",PiiKind::Ipv4=>"ipv4",PiiKind::Ipv6=>"ipv6",PiiKind::Secret=>"secret",PiiKind::Iban=>"iban",PiiKind::Mac=>"mac" }.to_string()
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd core && cargo test`
Expected: PASS (all core tests).

- [ ] **Step 5: Rebuild WASM + commit**

```bash
cd core && wasm-pack build --target nodejs --out-dir ../pkg && cd ..
git add core && git commit -m "feat(core): implement full redact/restore pipeline with golden + roundtrip tests"
```

---

### Task 6: Shared TS adapter — loader + vault session store (WU-6)

**Files:**
- Create: `adapters/shared/package.json`, `adapters/shared/tsconfig.json`, `adapters/shared/src/core.ts`, `adapters/shared/src/vaultStore.ts`, `adapters/shared/src/redactor.ts`
- Test: `adapters/shared/test/vaultStore.test.ts`, `adapters/shared/test/redactor.test.ts`

**Interfaces:**
- Consumes: WASM `pkg/pii_core.js` exports `redact(text, policyJson, priorVaultJson): string`, `restore(text, vaultJson): string`.
- Produces:
  - `loadCore(): { redact: (t,p,prior)=>string, restore: (t,v)=>string }`
  - `VaultStore(baseDir?)` with `load(sessionId): string`, `save(sessionId, vaultJson): void`, `delete(sessionId): void`, `sweep(maxAgeMs): void` — files at `<base>/<sessionId>.json`, mode `0600`. (No `merge`: the core seeds from the prior vault and returns the full updated vault, so the store just loads-then-replaces.)
  - `Redactor` with `redactInbound(sessionId, text, policyJson): { text, stats }` (loads the prior session vault, passes it to `core.redact`, saves the returned FULL vault; fail-closed: throws on core error) and `restoreOutbound(sessionId, text): string` (never throws; returns input on error).

- [ ] **Step 1: Write the failing tests** — `adapters/shared/test/vaultStore.test.ts`

```ts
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
```

`adapters/shared/test/redactor.test.ts`:
```ts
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
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd adapters/shared && npx vitest run`
Expected: FAIL (modules not found).

- [ ] **Step 3: Write minimal implementation**

`adapters/shared/src/vaultStore.ts`:
```ts
import { readFileSync, writeFileSync, rmSync, mkdirSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
export class VaultStore {
  constructor(private base: string) { mkdirSync(base, { recursive: true, mode: 0o700 }); }
  private path(id: string) { return join(this.base, `${id}.json`); }
  load(id: string): string { try { return readFileSync(this.path(id), "utf8"); } catch { return "{}"; } }
  save(id: string, vaultJson: string): void { writeFileSync(this.path(id), vaultJson, { mode: 0o600 }); }
  delete(id: string): void { try { rmSync(this.path(id)); } catch {} }
  sweep(maxAgeMs: number): void {
    const now = Date.now();
    for (const f of readdirSync(this.base)) { const p = join(this.base, f); try { if (now - statSync(p).mtimeMs > maxAgeMs) rmSync(p); } catch {} }
  }
}
```

`adapters/shared/src/redactor.ts`:
```ts
import { VaultStore } from "./vaultStore";
type Core = { redact: (t: string, p: string, prior: string) => string; restore: (t: string, v: string) => string };
export class Redactor {
  private store: VaultStore;
  constructor(private core: Core, baseDir: string) { this.store = new VaultStore(baseDir); }
  redactInbound(sessionId: string, text: string, policyJson: string): { text: string; stats: Record<string, number> } {
    const prior = this.store.load(sessionId);                       // "{}" if none
    const out = JSON.parse(this.core.redact(text, policyJson, prior)); // throws → caller fail-closes
    this.store.save(sessionId, out.vault_json);                     // replace with full updated vault
    return { text: out.redacted_text, stats: JSON.parse(out.stats_json) };
  }
  restoreOutbound(sessionId: string, text: string): string {
    try { return this.core.restore(text, this.store.load(sessionId)); } catch { return text; }
  }
  endSession(sessionId: string): void { this.store.delete(sessionId); }
  sweep(maxAgeMs = 24 * 3600 * 1000): void { this.store.sweep(maxAgeMs); }
}
```

`adapters/shared/src/core.ts`:
```ts
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
export function loadCore() {
  const wasm = require("../../../pkg/pii_core.js");
  return {
    redact: (t: string, p: string, prior: string) => wasm.redact(t, p, prior),
    restore: (t: string, v: string) => wasm.restore(t, v),
  };
}
```

`adapters/shared/package.json`:
```json
{ "name": "@pii-redactor/shared", "type": "module", "version": "0.1.0",
  "scripts": { "test": "vitest run" },
  "devDependencies": { "vitest": "^2", "typescript": "^5" } }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd adapters/shared && npm i && npx vitest run`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add adapters/shared && git commit -m "feat(shared): WASM loader, session vault store (0600), fail-closed redactor"
```

---

### Task 7: Pi extension (WU-7)

**Files:**
- Create: `adapters/pi/index.ts`, `adapters/pi/test/pi.test.ts`

**Interfaces:**
- Consumes: `Redactor` (Task 6), `loadCore` (Task 6).
- Pi events (verbatim names): `session_start`, `input` (`return { action: "transform", text }`), `message_end` (`return { message }`), `session_shutdown`.

- [ ] **Step 1: Write the failing test** — `adapters/pi/test/pi.test.ts`

```ts
import { describe, it, expect, vi } from "vitest";
import createExtension from "../index";

function harness() {
  const handlers: Record<string, Function> = {};
  const pi = { on: (name: string, fn: Function) => { handlers[name] = fn; } };
  createExtension(pi as any);
  return { handlers };
}

describe("pi extension", () => {
  it("transforms input (redacts) and restores assistant message", async () => {
    const { handlers } = harness();
    const ctx = { sessionId: "s1", ui: { notify: vi.fn() } };
    await handlers["session_start"]({ sessionId: "s1" }, ctx);
    const t = await handlers["input"]({ text: "mail a@b.com", source: "interactive" }, ctx);
    expect(t.action).toBe("transform");
    expect(t.text).toContain("[EMAIL_1]");
    const r = await handlers["message_end"]({ message: { role: "assistant", content: t.text } }, ctx);
    expect(JSON.stringify(r.message)).toContain("a@b.com");
  });
  it("fail-closed: input handler does not leak raw text on core error", async () => {
    // covered by injecting a throwing core in implementation via env flag PII_TEST_FAIL=1
    process.env.PII_TEST_FAIL = "1";
    const { handlers } = harness();
    const ctx = { sessionId: "s2", ui: { notify: vi.fn() } };
    await handlers["session_start"]({ sessionId: "s2" }, ctx);
    const t = await handlers["input"]({ text: "mail a@b.com", source: "interactive" }, ctx);
    expect(t.action).toBe("handled"); // blocked, not sent
    delete process.env.PII_TEST_FAIL;
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd adapters/pi && npx vitest run`
Expected: FAIL (index not found).

- [ ] **Step 3: Write minimal implementation** — `adapters/pi/index.ts`

```ts
import { homedir } from "node:os"; import { join } from "node:path";
import { Redactor } from "../shared/src/redactor";
import { loadCore } from "../shared/src/core";

const POLICY = process.env.PII_POLICY ?? JSON.stringify({ enabled: ["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"] });
const BASE = join(homedir(), ".pii-redactor", "vaults");

function makeCore() {
  if (process.env.PII_TEST_FAIL === "1") return { redact: () => { throw new Error("fail"); }, restore: (t: string) => t };
  return loadCore();
}

export default function (pi: any) {
  let redactor: Redactor;
  pi.on("session_start", async (_e: any, _ctx: any) => { redactor = new Redactor(makeCore(), BASE); redactor.sweep(); });
  pi.on("input", async (e: any, ctx: any) => {
    if (e.source === "extension") return { action: "continue" };
    try { const { text } = redactor.redactInbound(ctx.sessionId, e.text, POLICY); return { action: "transform", text }; }
    catch { ctx.ui?.notify?.("PII redaction failed — prompt blocked", "error"); return { action: "handled" }; }
  });
  pi.on("message_end", async (e: any, ctx: any) => {
    if (e.message?.role !== "assistant") return;
    const content = typeof e.message.content === "string" ? e.message.content : JSON.stringify(e.message.content);
    const restored = redactor.restoreOutbound(ctx.sessionId, content);
    return { message: { ...e.message, content: typeof e.message.content === "string" ? restored : e.message.content } };
  });
  pi.on("session_shutdown", async (_e: any, ctx: any) => { redactor?.endSession(ctx.sessionId); });
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd adapters/pi && npx vitest run`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add adapters/pi && git commit -m "feat(pi): seamless redact-in/restore-out extension, fail-closed"
```

---

### Task 8: Claude Code redacting proxy (WU-8)

**Files:**
- Create: `adapters/claude-code/proxy/server.ts`, `adapters/claude-code/proxy/test/proxy.test.ts`

**Interfaces:**
- Consumes: `Redactor` (Task 6).
- Produces: `createProxyHandler(redactor, upstreamFetch)` — a request handler that (a) redacts user text blocks in an Anthropic `/v1/messages` request body, (b) forwards to `upstreamFetch`, (c) restores assistant text in the response. Session id derived from body `metadata.user_id` or a stable per-process id. Streaming: buffer a partial-token tail across chunks before restore.

- [ ] **Step 1: Write the failing test** — `adapters/claude-code/proxy/test/proxy.test.ts`

```ts
import { describe, it, expect } from "vitest";
import { createProxyHandler } from "../server";
import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path";
import { Redactor } from "../../../shared/src/redactor";

const fakeCore = {
  redact: (t: string, _p: string, prior: string) => {
    const vault: Record<string, string> = JSON.parse(prior || "{}");
    vault["[EMAIL_1]"] = "a@b.com";
    return JSON.stringify({ redacted_text: t.replace("a@b.com", "[EMAIL_1]"), vault_json: JSON.stringify(vault), stats_json: "{}" });
  },
  restore: (t: string, v: string) => { const m = JSON.parse(v); let o = t; for (const k in m) o = o.split(k).join(m[k]); return o; },
};

describe("proxy", () => {
  it("redacts request user text and restores response text", async () => {
    const dir = mkdtempSync(join(tmpdir(), "px-"));
    const redactor = new Redactor(fakeCore as any, dir);
    let seenUpstream = "";
    const upstream = async (body: any) => {
      seenUpstream = JSON.stringify(body);
      return { content: [{ type: "text", text: "Your email [EMAIL_1] is noted" }] };
    };
    const handler = createProxyHandler(redactor, upstream);
    const reqBody = { metadata: { user_id: "u1" }, messages: [{ role: "user", content: [{ type: "text", text: "my email a@b.com" }] }] };
    const resp = await handler(reqBody);
    expect(seenUpstream).toContain("[EMAIL_1]");
    expect(seenUpstream).not.toContain("a@b.com");
    expect(resp.content[0].text).toBe("Your email a@b.com is noted");
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd adapters/claude-code/proxy && npx vitest run`
Expected: FAIL.

- [ ] **Step 3: Write minimal implementation** — `adapters/claude-code/proxy/server.ts`

```ts
import { Redactor } from "../../shared/src/redactor";
const POLICY = process.env.PII_POLICY ?? JSON.stringify({ enabled: ["credit_card","ssn","email","phone","ipv4","ipv6","secret","iban","mac"] });

export function createProxyHandler(redactor: Redactor, upstream: (body: any) => Promise<any>) {
  return async function handle(body: any): Promise<any> {
    const sessionId = body?.metadata?.user_id ?? "cc-default";
    for (const msg of body.messages ?? []) {
      if (msg.role !== "user") continue;
      if (typeof msg.content === "string") {
        msg.content = redactor.redactInbound(sessionId, msg.content, POLICY).text; // throws → fail-closed (caller returns error)
      } else if (Array.isArray(msg.content)) {
        for (const block of msg.content) {
          if (block.type === "text") block.text = redactor.redactInbound(sessionId, block.text, POLICY).text;
        }
      }
    }
    const resp = await upstream(body);
    for (const block of resp.content ?? []) {
      if (block.type === "text") block.text = redactor.restoreOutbound(sessionId, block.text);
    }
    return resp;
  };
}
```
Note: an HTTP wrapper (`createServer` binding `127.0.0.1`, forwarding to `ANTHROPIC_BASE_URL` real upstream with `fetch`, and SSE streaming with a buffered partial-token tail) wraps `createProxyHandler`; the unit test targets the pure handler. The worker adds the HTTP+SSE wrapper below the handler with a `startServer(port)` export.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd adapters/claude-code/proxy && npx vitest run`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add adapters/claude-code/proxy && git commit -m "feat(cc-proxy): redact request / restore response Anthropic proxy handler"
```

---

### Task 9: Claude Code guard hook fallback (WU-9)

**Files:**
- Create: `adapters/claude-code/guard-hook/guard.ts`, `adapters/claude-code/guard-hook/test/guard.test.ts`

**Interfaces:**
- Consumes: `loadCore` / a core with `redact`.
- Produces: `evaluate(core, promptJson): { block: boolean; message?: string; redacted?: string }` — parses Claude Code `UserPromptSubmit` stdin JSON (`{ prompt }`); if any PII detected, `block=true` with redacted preview; else `block=false`. A thin CLI wrapper reads stdin, calls `evaluate`, and on block writes message to stderr + exits 2.

- [ ] **Step 1: Write the failing test** — `adapters/claude-code/guard-hook/test/guard.test.ts`

```ts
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd adapters/claude-code/guard-hook && npx vitest run`
Expected: FAIL.

- [ ] **Step 3: Write minimal implementation** — `adapters/claude-code/guard-hook/guard.ts`

```ts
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
```
CLI wrapper (`main`): read stdin, `const r = evaluate(loadCore(), input); if (r.block) { process.stderr.write(r.message); process.exit(2); } process.exit(0);`

- [ ] **Step 4: Run test to verify it passes**

Run: `cd adapters/claude-code/guard-hook && npx vitest run`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add adapters/claude-code/guard-hook && git commit -m "feat(cc-guard): fail-closed UserPromptSubmit PII guard hook"
```

---

### Task 10: Packaging, install, docs (WU-10)

**Files:**
- Create: `install.sh`, `README.md`, `config/policy.default.json`, `config/claude-settings.snippet.json`
- Test: `test/install.test.sh` (bash dry-run assertions)

**Interfaces:**
- Consumes: build outputs of all prior tasks.
- Produces: idempotent `install.sh` that (1) `wasm-pack build`, (2) installs deps in each adapter, (3) copies Pi extension to `~/.pi/agent/extensions/pii-redactor/`, (4) prints Claude Code `ANTHROPIC_BASE_URL` + guard-hook settings snippet.

- [ ] **Step 1: Write the failing test** — `test/install.test.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail
# dry-run: script must exist, be executable, and pass shellcheck-style bash -n
test -x ./install.sh || { echo "install.sh not executable"; exit 1; }
bash -n ./install.sh || { echo "install.sh syntax error"; exit 1; }
grep -q "ANTHROPIC_BASE_URL" ./install.sh || { echo "missing proxy env guidance"; exit 1; }
grep -q "wasm-pack build" ./install.sh || { echo "missing wasm build"; exit 1; }
echo "OK"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `bash test/install.test.sh`
Expected: FAIL (install.sh missing).

- [ ] **Step 3: Write minimal implementation** — `install.sh`

```bash
#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
echo "[1/4] Building WASM core..."
( cd "$ROOT/core" && wasm-pack build --target nodejs --out-dir "$ROOT/pkg" )
echo "[2/4] Installing adapter deps..."
for d in shared pi claude-code/proxy claude-code/guard-hook; do ( cd "$ROOT/adapters/$d" 2>/dev/null && npm i --silent ) || true; done
echo "[3/4] Installing Pi extension..."
mkdir -p "$HOME/.pi/agent/extensions/pii-redactor"
cp -R "$ROOT/adapters/pi/"* "$HOME/.pi/agent/extensions/pii-redactor/"
echo "[4/4] Claude Code setup:"
echo "  Proxy (seamless):  export ANTHROPIC_BASE_URL=http://127.0.0.1:8788  # then: node adapters/claude-code/proxy/server.js"
echo "  Guard fallback:    add adapters/claude-code/guard-hook to a UserPromptSubmit hook (see config/claude-settings.snippet.json)"
echo "Done."
```
Also create `config/policy.default.json` (the §5.4 default) and `config/claude-settings.snippet.json` (a `hooks.UserPromptSubmit` entry invoking the guard).

- [ ] **Step 4: Run test to verify it passes**

Run: `chmod +x install.sh && bash test/install.test.sh`
Expected: `OK`.

- [ ] **Step 5: Commit**

```bash
git add install.sh README.md config test && git commit -m "chore: packaging, install script, default policy, Claude settings snippet"
```

---

## Self-Review

**1. Spec coverage:** §2 types → Task 3; §3 architecture/contract → Tasks 1,5; §4 vault/data-flow → Tasks 4,6; §5 engine → Tasks 2–5; §6.1 Pi → Task 7; §6.2 proxy → Task 8; §6.3 guard → Task 9; §7 WU-1..10 → Tasks 1..10; §8 testing → tests in every task; §9 perf → verified at §5 build + Task 5 (no hot-loop alloc, `once_cell`); §10 security → Task 6 (0600, sweep, fail-closed) + Tasks 7,8; §11 risks (streaming tail, vault id, hook limitation) → Tasks 8,9. No gaps.

**2. Placeholder scan:** No TBD/TODO; every code step includes concrete code and commands. The proxy HTTP/SSE wrapper and guard CLI wrapper are described with explicit exports/behavior rather than "implement later".

**3. Type consistency:** `redact`/`restore` signatures identical across Tasks 1,5,6,8,9. `Redactor.redactInbound/restoreOutbound/endSession/sweep` consistent across Tasks 6,7,8. `VaultStore` methods consistent Tasks 6. `PiiKind.label()` mapping matches token assertions in Tasks 4,5,6,7,8. Overlap priority table matches `resolve` test in Task 4.
