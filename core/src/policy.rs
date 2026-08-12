use crate::kind::PiiKind;
pub struct Policy { pub enabled: Vec<PiiKind>, pub token_style: String, pub entropy_threshold: f64 }
impl Policy {
    pub fn from_json(s: &str) -> Policy {
        let v: serde_json::Value = serde_json::from_str(s).unwrap_or(serde_json::json!({}));
        let map = [("credit_card",PiiKind::CreditCard),("ssn",PiiKind::Ssn),("email",PiiKind::Email),("phone",PiiKind::Phone),("ipv4",PiiKind::Ipv4),("ipv6",PiiKind::Ipv6),("secret",PiiKind::Secret),("iban",PiiKind::Iban),("mac",PiiKind::Mac)];
        let enabled = match v.get("enabled").and_then(|e| e.as_array()) {
            Some(arr) => arr.iter().filter_map(|x| x.as_str()).filter_map(|s| map.iter().find(|(n,_)| *n==s).map(|(_,k)| *k)).collect(),
            None => map.iter().map(|(_,k)| *k).collect(),
        };
        Policy { enabled, token_style: v.get("token_style").and_then(|x| x.as_str()).unwrap_or("indexed").to_string(), entropy_threshold: v.get("entropy_threshold").and_then(|x| x.as_f64()).unwrap_or(3.5) }
    }
    pub fn is_enabled(&self, k: PiiKind) -> bool { self.enabled.contains(&k) }
}
