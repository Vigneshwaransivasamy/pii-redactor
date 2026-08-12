use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:\+?\d[\d\-\s().]{6,}\d)").unwrap());

pub struct PhoneDetector;
impl Detector for PhoneDetector {
    fn kind(&self) -> PiiKind { PiiKind::Phone }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Phone, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool {
        let digits = c.chars().filter(|ch| ch.is_ascii_digit()).count();
        (7..=15).contains(&digits)
    }
}
