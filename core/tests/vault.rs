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
