use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").unwrap());

pub struct EmailDetector;
impl Detector for EmailDetector {
    fn kind(&self) -> PiiKind { PiiKind::Email }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Email, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool { c.contains('@') && c.rsplit('.').next().map(|t| t.len() >= 2).unwrap_or(false) }
}
