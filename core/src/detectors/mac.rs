use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").unwrap());

pub struct MacDetector;
impl Detector for MacDetector {
    fn kind(&self) -> PiiKind { PiiKind::Mac }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Mac, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool {
        let parts: Vec<&str> = c.split([':', '-']).collect();
        parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|ch| ch.is_ascii_hexdigit()))
    }
}
