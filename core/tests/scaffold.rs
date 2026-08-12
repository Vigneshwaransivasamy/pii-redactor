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
