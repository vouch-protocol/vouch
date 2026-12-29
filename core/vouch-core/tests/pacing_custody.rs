//! Plays `test-vectors/pacing/custody.json`, written from the Python
//! reference.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

#[test]
fn every_case_answers_as_python_does() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/custody.json")).unwrap();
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
    let entry = json!([{"workload": "w", "magnitude": 1}]);
    for request in [
        json!({"fn": "pacing.custody.unknown"}),
        json!({"fn": "pacing.custody.mandateId", "mandate": {"id": "a"}, "more": 1}),
        json!({"fn": "pacing.custody.computeMandate", "issuer": "a", "operator": "b",
               "period": "p", "envelope": "5", "validFrom": "2026-01-01T00:00:00Z"}),
        json!({"fn": "pacing.custody.providerAggregate", "signerDid": "a", "counterparty": "b",
               "period": "p", "totalMagnitude": true, "validFrom": "2026-01-01T00:00:00Z"}),
        json!({"fn": "pacing.custody.declaredLedger", "operator": "a", "period": "p",
               "entries": entry}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}
