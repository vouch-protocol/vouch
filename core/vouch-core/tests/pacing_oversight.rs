//! Plays `test-vectors/pacing/oversight.json`, written from the Python
//! reference.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

#[test]
fn every_case_answers_as_python_does() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/oversight.json")).unwrap();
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
    let ledger = json!({"remaining": {}, "consumed": []});
    for request in [
        json!({"fn": "pacing.oversight.unknown"}),
        json!({"fn": "pacing.oversight.receiptKey", "performer": "a", "nonce": "b", "more": 1}),
        json!({"fn": "pacing.oversight.register", "ledger": ledger, "key": "a", "measure": true}),
        json!({"fn": "pacing.oversight.accumulate", "receipts": [], "stepArtifacts": "uA",
               "period": "p", "publicKeys": {}}),
        json!({"fn": "pacing.oversight.accumulate", "receipts": [], "stepArtifacts": [],
               "period": "p", "publicKeys": {}, "classWeights": {"human-review": "2"}}),
        json!({"fn": "pacing.oversight.checkRatio", "computeMeasure": 1, "ratio": 1,
               "accumulation": {"total": 1}}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}

/// Python's `float()` reads an expected ratio given as text, "nan" and the
/// infinities included. None of those can match the ratio in force.
#[test]
fn an_expected_ratio_that_is_not_finite_is_refused() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/oversight.json")).unwrap();
    let holds = file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "verifyAuthorization: holds")
        .unwrap();
    let with = |expected: Value| {
        let mut request = holds["request"].clone();
        request["expectedRatio"] = expected;
        rules_json(&request).unwrap()
    };
    let refused = json!({"reasons": ["oversight_ratio_not_met"]});
    for text in ["nan", "NaN", "inf", "-inf", " Infinity ", "-nan"] {
        assert_eq!(with(json!(text)), refused, "{text}");
    }
    assert_eq!(with(json!("0.5")), json!({"reasons": []}));
    assert_eq!(with(json!(0.5)), json!({"reasons": []}));
}
