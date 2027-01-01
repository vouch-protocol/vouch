//! Make a big action wait, so a person can stop it.
//!
//! Each function takes one JSON object and answers with one, the same on
//! every SDK.

use serde_json::Value;

use super::outcomes::reasoning;
use super::second_signature::noted;
use crate::error::Result;

/// Announces an action before doing it.
pub fn commit_intent(params: &Value) -> Result<Value> {
    reasoning("commitIntent", params)
}

/// Why an announcement does not hold up, or null.
pub fn verify_intent(params: &Value) -> Result<Value> {
    let answer = reasoning("verifyIntent", params);
    noted(params, answer, &[("credential", "mldsaPublicKey")])
}

/// A person or a witness stops an announced action.
pub fn veto_intent(params: &Value) -> Result<Value> {
    reasoning("vetoIntent", params)
}

/// Signs the doing of an announced action.
pub fn execute(params: &Value) -> Result<Value> {
    reasoning("execute", params)
}

/// Whether an announced action may be done now.
pub fn check_execution(params: &Value) -> Result<Value> {
    let answer = reasoning("checkExecution", params);
    let announcer = match params["intentPublicKey"].is_null() {
        true => "executorMldsaPublicKey",
        false => "intentMldsaPublicKey",
    };
    let records = [
        ("executeCredential", "executorMldsaPublicKey"),
        ("intentCredential", announcer),
    ];
    noted(params, answer, &records)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared vector's cases, through the SDK.
    #[test]
    fn the_shared_vector_gives_the_same_reasons() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/deliberation/vector.json"
        );
        let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for case in vector["cases"].as_array().unwrap() {
            let mut params = case["request"].clone();
            params.as_object_mut().unwrap().remove("fn");
            let got = check_execution(&params).unwrap();
            assert_eq!(got["reason"], case["expected"], "{}", case["name"]);
        }
    }
}
