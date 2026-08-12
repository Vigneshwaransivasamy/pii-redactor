use crate::detector::Match;
pub fn resolve(mut ms: Vec<Match>) -> Vec<Match> {
    ms.sort_by(|a, b| a.start.cmp(&b.start).then(b.kind.priority().cmp(&a.kind.priority())));
    let mut out: Vec<Match> = Vec::new();
    for m in ms {
        if let Some(last) = out.last() {
            if m.start < last.end {
                if m.kind.priority() > last.kind.priority() { out.pop(); out.push(m); }
                continue;
            }
        }
        out.push(m);
    }
    out
}
