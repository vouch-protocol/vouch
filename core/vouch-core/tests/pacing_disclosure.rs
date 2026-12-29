//! Plays `test-vectors/pacing/disclosure.json`, written from the Python
//! reference.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

#[test]
fn every_case_answers_as_python_does() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/disclosure.json")).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        match (rules_json(&case["request"]), case.get("error")) {
            (Ok(answer), None) => assert_eq!(answer, case["answer"], "{name}"),
            (Err(error), Some(words)) => {
                let words = words.as_str().unwrap();
                assert!(error.to_string().contains(words), "{name}: {error}");
            }
            (answer, _) => panic!("{name}: {answer:?}"),
        }
    }
}

#[test]
fn what_the_core_does_not_read_is_refused() {
    for request in [
        json!({"fn": "pacing.disclosure.unknown"}),
        json!({"fn": "pacing.disclosure.descriptorDigest", "descriptor": {}, "more": 1}),
        json!({"fn": "pacing.disclosure.collectRound", "commitments": {}, "reveals": []}),
        json!({"fn": "pacing.disclosure.evaluatePredicate",
               "descriptor": {"credentialSubject": {}}, "state": {"revealed": {"a": "1"}}}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}
