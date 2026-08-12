use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;
use crate::validation;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").unwrap());

pub struct Ipv4Detector;
impl Detector for Ipv4Detector {
    fn kind(&self) -> PiiKind { PiiKind::Ipv4 }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Ipv4, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool { validation::ipv4_octets(c) }
}
