//! The call rate rule (`rate.take`) plays the shared vectors in
//! `test-vectors/call-rate`. Python and TypeScript play the same file.

#![cfg(feature = "std")]

use serde_json::{json, Value};

use vouch_core::limits::rules_json;

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/call-rate/vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("vector JSON")
}

fn request(case: &Value) -> Value {
    let mut req = case["request"].clone();
    req["fn"] = json!("rate.take");
    req
}

#[test]
fn every_case_gives_its_answer() {
    let v = vector();
    for case in v["cases"].as_array().unwrap() {
        let got = rules_json(&request(case)).expect("answers");
        assert_eq!(got, case["answer"], "{}", case["name"]);
    }
}

#[test]
fn every_error_case_is_refused() {
    let v = vector();
    for case in v["errors"].as_array().unwrap() {
        assert!(rules_json(&request(case)).is_err(), "{}", case["name"]);
    }
}
