use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;
use crate::validation;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d{3}[- ]\d{2}[- ]\d{4}\b").unwrap());

pub struct SsnDetector;
impl Detector for SsnDetector {
    fn kind(&self) -> PiiKind { PiiKind::Ssn }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Ssn, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool { validation::ssn_valid(c) }
}
