use pii_core::validation::*;

#[test] fn luhn_ok() { assert!(luhn("4111111111111111")); assert!(!luhn("4111111111111112")); }
#[test] fn iban_ok() { assert!(iban_mod97("GB82WEST12345698765432")); assert!(!iban_mod97("GB00WEST12345698765432")); }
#[test] fn ipv4_ok() { assert!(ipv4_octets("192.168.0.1")); assert!(!ipv4_octets("999.1.1.1")); }
#[test] fn ipv4_rejects_leading_plus() { assert!(!ipv4_octets("192.168.0.+1")); }
#[test] fn entropy_gt() { assert!(shannon_entropy("aAzZ09xQ7pLm") > 3.0); assert!(shannon_entropy("aaaaaaaa") < 1.0); }
#[test] fn entropy_deterministic() { let a = shannon_entropy("mixQ7pLm9AzZ"); let b = shannon_entropy("mixQ7pLm9AzZ"); assert_eq!(a.to_bits(), b.to_bits()); }
#[test] fn ssn_ok() { assert!(ssn_valid("123-45-6789")); assert!(!ssn_valid("000-45-6789")); assert!(!ssn_valid("666-45-6789")); assert!(!ssn_valid("900-45-6789")); assert!(!ssn_valid("123-00-6789")); assert!(!ssn_valid("123-45-0000")); }
