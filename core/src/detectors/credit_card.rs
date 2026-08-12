use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;
use crate::validation;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(?:\d[ -]?){13,19}\b").unwrap());

pub struct CreditCardDetector;
impl Detector for CreditCardDetector {
    fn kind(&self) -> PiiKind { PiiKind::CreditCard }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::CreditCard, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool {
        let digits: String = c.chars().filter(|ch| ch.is_ascii_digit()).collect();
        validation::luhn(&digits)
    }
}
