use crate::kind::PiiKind;
pub struct Match { pub kind: PiiKind, pub start: usize, pub end: usize, pub value: String }
pub trait Detector {
    fn kind(&self) -> PiiKind;
    fn find(&self, text: &str) -> Vec<Match>;
    fn validate(&self, candidate: &str) -> bool;
}
