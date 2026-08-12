#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiiKind { CreditCard, Ssn, Email, Phone, Ipv4, Ipv6, Secret, Iban, Mac }

impl PiiKind {
    pub fn label(&self) -> &'static str {
        match self {
            PiiKind::CreditCard => "CARD", PiiKind::Ssn => "SSN", PiiKind::Email => "EMAIL",
            PiiKind::Phone => "PHONE", PiiKind::Ipv4 => "IP", PiiKind::Ipv6 => "IP6",
            PiiKind::Secret => "SECRET", PiiKind::Iban => "IBAN", PiiKind::Mac => "MAC",
        }
    }
    pub fn priority(&self) -> u8 {
        match self {
            PiiKind::Secret => 9, PiiKind::Iban => 8, PiiKind::CreditCard => 7, PiiKind::Ssn => 6,
            PiiKind::Email => 5, PiiKind::Ipv6 => 4, PiiKind::Ipv4 => 3, PiiKind::Mac => 2, PiiKind::Phone => 1,
        }
    }
}
