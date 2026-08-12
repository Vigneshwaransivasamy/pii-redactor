use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b").unwrap());

pub struct Ipv6Detector;
impl Detector for Ipv6Detector {
    fn kind(&self) -> PiiKind { PiiKind::Ipv6 }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Ipv6, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool {
        let parts: Vec<&str> = c.split(':').collect();
        parts.len() >= 3 && parts.iter().all(|p| !p.is_empty() && p.len() <= 4 && p.chars().all(|ch| ch.is_ascii_hexdigit()))
    }
}
