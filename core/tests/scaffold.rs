use pii_core::{redact, restore};
use serde_json::Value;

#[test]
fn redact_stub_returns_json_with_original_text() {
    let out = redact("hello", "{\"enabled\":[]}", "{}");
    assert!(out.contains("\"redacted_text\":\"hello\""));
}

#[test]
fn redact_stub_emits_valid_json_for_control_chars() {
    let out = pii_core::redact("a\nb\tc", "{}", "{}");
    let v: Value = serde_json::from_str(&out).expect("valid json");
    assert_eq!(v["redacted_text"], "a\nb\tc");
}

#[test]
fn restore_stub_returns_text() {
    assert_eq!(restore("hello", "{}"), "hello");
}
