use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;
use crate::validation;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b").unwrap());

pub struct IbanDetector;
impl Detector for IbanDetector {
    fn kind(&self) -> PiiKind { PiiKind::Iban }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Iban, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool { validation::iban_mod97(c) }
}
