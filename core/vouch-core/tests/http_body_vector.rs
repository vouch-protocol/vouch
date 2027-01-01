//! Replays test-vectors/http-body/vector.json: request bodies that carry their
//! credential themselves.
#![cfg(feature = "std")]

use serde_json::{json, Value};
use std::path::Path;

#[test]
fn each_body_is_read_as_the_vector_says() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/http-body/vector.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let request = json!({"fn": "bodyProofs", "body": case["body"]});
        let got = vouch_core::policy::rules_json(&request).unwrap();
        for member in ["proofs", "rest", "problem"] {
            assert_eq!(got[member], case["expect"][member], "{}", case["name"]);
        }
    }
    assert!(vouch_core::policy::rules_json(&json!({"fn": "bodyProofs", "body": 5})).is_err());
}
