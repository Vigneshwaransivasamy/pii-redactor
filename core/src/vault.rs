use crate::kind::PiiKind;
pub struct Vault { forward: Vec<(String, String)>, counters: std::collections::HashMap<&'static str, u32> }
impl Vault {
    pub fn new() -> Self { Self { forward: vec![], counters: Default::default() } }
    pub fn mint(&mut self, kind: PiiKind, value: &str) -> String {
        if let Some((t, _)) = self.forward.iter().find(|(_, v)| v == value) { return t.clone(); }
        let n = self.counters.entry(kind.label()).or_insert(0); *n += 1;
        let token = format!("[{}_{}]", kind.label(), n);
        self.forward.push((token.clone(), value.to_string()));
        token
    }
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self.forward.iter().map(|(t, v)| format!("{}:{}", serde_json::to_string(t).unwrap(), serde_json::to_string(v).unwrap())).collect();
        format!("{{{}}}", items.join(","))
    }
    pub fn from_json(s: &str) -> Self {
        let map: std::collections::BTreeMap<String, String> = serde_json::from_str(s).unwrap_or_default();
        let mut v = Vault::new(); for (t, val) in map { v.forward.push((t, val)); } v
    }
    pub fn lookup_all(&self) -> Vec<(String, String)> { self.forward.clone() }
}
