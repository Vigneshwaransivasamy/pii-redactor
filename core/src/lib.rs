mod kind; mod detector; pub mod validation; pub mod detectors; pub mod vault; pub mod policy; pub mod resolve;
pub use kind::PiiKind; pub use detector::{Match, Detector};
use wasm_bindgen::prelude::*;
use crate::{policy::Policy, vault::Vault, resolve::resolve, detectors::all};
use std::collections::BTreeMap;

#[wasm_bindgen]
pub fn redact(text: &str, policy_json: &str, prior_vault_json: &str) -> String {
    let policy = Policy::from_json(policy_json);
    let mut matches: Vec<Match> = Vec::new();
    for d in all(policy.entropy_threshold) {
        if !policy.is_enabled(d.kind()) { continue; }
        for m in d.find(text) { if d.validate(&m.value) { matches.push(m); } }
    }
    let resolved = resolve(matches);
    // Seed from the prior session vault so tokens stay stable and never collide.
    let mut vault = Vault::from_json(prior_vault_json);
    let mut stats: BTreeMap<String, u32> = BTreeMap::new();
    let mut ordered = resolved; ordered.sort_by(|a,b| a.start.cmp(&b.start));
    let mut replacements = Vec::with_capacity(ordered.len());
    for m in &ordered {
        let token = vault.mint(m.kind, &m.value);
        replacements.push((m.start, m.end, token));
    }
    // splice back-to-front to preserve byte offsets
    let mut redacted = text.to_string();
    for (start, end, token) in replacements.iter().rev() {
        redacted.replace_range(*start..*end, token);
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
