mod kind; mod detector;
pub use kind::PiiKind; pub use detector::{Match, Detector};
use wasm_bindgen::prelude::*;

fn escape(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"") }

#[wasm_bindgen]
pub fn redact(text: &str, _policy_json: &str) -> String {
    format!("{{\"redacted_text\":\"{}\",\"vault_json\":\"{{}}\",\"stats_json\":\"{{}}\"}}", escape(text))
}

#[wasm_bindgen]
pub fn restore(text: &str, _vault_json: &str) -> String { text.to_string() }
