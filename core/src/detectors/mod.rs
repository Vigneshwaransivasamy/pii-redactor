mod credit_card; mod ssn; mod email; mod phone; mod ipv4; mod ipv6; mod secret; mod iban; mod mac;
use crate::detector::Detector;
pub fn all(entropy_threshold: f64) -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(secret::SecretDetector { entropy_threshold }), Box::new(iban::IbanDetector), Box::new(credit_card::CreditCardDetector),
        Box::new(ssn::SsnDetector), Box::new(email::EmailDetector), Box::new(ipv6::Ipv6Detector),
        Box::new(ipv4::Ipv4Detector), Box::new(mac::MacDetector), Box::new(phone::PhoneDetector),
    ]
}
