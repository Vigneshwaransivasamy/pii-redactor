use once_cell::sync::Lazy;
use regex::Regex;
use crate::detector::{Detector, Match};
use crate::kind::PiiKind;
use crate::validation;

static RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})").unwrap());

pub struct SecretDetector { pub entropy_threshold: f64 }
impl Detector for SecretDetector {
    fn kind(&self) -> PiiKind { PiiKind::Secret }
    fn find(&self, text: &str) -> Vec<Match> {
        RE.find_iter(text).map(|m| Match { kind: PiiKind::Secret, start: m.start(), end: m.end(), value: m.as_str().to_string() }).collect()
    }
    fn validate(&self, c: &str) -> bool {
        c.starts_with("AKIA") || c.starts_with("ghp_") || c.starts_with("xox") || c.starts_with("-----BEGIN") || validation::shannon_entropy(c) >= self.entropy_threshold
    }
}
