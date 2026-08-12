use pii_core::vault::Vault;
use pii_core::resolve::resolve;
use pii_core::detector::Match;
use pii_core::kind::PiiKind;
use pii_core::policy::Policy;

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
fn from_json_then_mint_continues_without_collision() {
    let mut v = Vault::from_json("{\"[EMAIL_1]\":\"a@b.com\"}");
    let t = v.mint(PiiKind::Email, "c@d.com");
    assert_eq!(t, "[EMAIL_2]");
    assert_eq!(v.mint(PiiKind::Email, "a@b.com"), "[EMAIL_1]");
}

#[test]
fn policy_present_and_absent() {
    let all = Policy::from_json("{}");
    assert!(all.is_enabled(PiiKind::Email) && all.is_enabled(PiiKind::Mac));

    let some = Policy::from_json("{\"enabled\":[\"email\"]}");
    assert!(some.is_enabled(PiiKind::Email) && !some.is_enabled(PiiKind::Ssn));
    assert_eq!(some.entropy_threshold, 3.5);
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

#[test]
fn resolve_three_way_overlap_keeps_highest_and_adjacent_spans_kept() {
    let ms = vec![
        Match { kind: PiiKind::Phone, start: 0, end: 10, value: "a".into() },
        Match { kind: PiiKind::CreditCard, start: 0, end: 10, value: "b".into() },
        Match { kind: PiiKind::Secret, start: 0, end: 10, value: "c".into() },
    ];
    let out = resolve(ms);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].kind, PiiKind::Secret);

    let adj = vec![
        Match { kind: PiiKind::Email, start: 0, end: 5, value: "x".into() },
        Match { kind: PiiKind::Email, start: 5, end: 10, value: "y".into() },
    ];
    assert_eq!(resolve(adj).len(), 2);
}
