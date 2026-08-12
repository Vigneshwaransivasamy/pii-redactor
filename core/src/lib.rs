pub mod kind; pub mod detector;
pub mod detectors;
pub mod validation;
pub mod vault; pub mod policy; pub mod resolve;
pub use kind::PiiKind; pub use detector::{Match, Detector};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn redact(text: &str, _policy_json: &str) -> String {
    serde_json::json!({ "redacted_text": text, "vault_json": "{}", "stats_json": "{}" }).to_string()
}

#[wasm_bindgen]
pub fn restore(text: &str, _vault_json: &str) -> String { text.to_string() }
