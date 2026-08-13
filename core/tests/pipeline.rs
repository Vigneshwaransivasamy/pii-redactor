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
fn email_tokens_are_minted_in_first_occurrence_order() {
    let out: Value = serde_json::from_str(&redact("first a@b.com then c@d.com", r#"{"enabled":["email"]}"#, "{}")).unwrap();
    assert_eq!(out["redacted_text"].as_str().unwrap(), "first [EMAIL_1] then [EMAIL_2]");
}

#[test]
fn redaction_uses_policy_entropy_threshold_for_secrets() {
    let input = "key sk-aaaaaaaaaaaaaaaaaaaa";
    let out: Value = serde_json::from_str(&redact(input, r#"{"enabled":["secret"],"entropy_threshold":0.0}"#, "{}")).unwrap();
    assert_eq!(out["redacted_text"].as_str().unwrap(), "key [SECRET_1]");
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
