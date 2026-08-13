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
