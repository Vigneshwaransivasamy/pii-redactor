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
