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
