//! Plays `test-vectors/pacing/redline.json`, written from the Python
//! reference.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

#[test]
fn every_case_answers_as_python_does() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/redline.json")).unwrap();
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
fn a_fresh_blinding_is_drawn_for_each_threshold_without_one() {
    let thresholds = json!([
        {"name": "a", "measurement": "m", "comparison": ">", "value": 1, "consequence": "halt"},
        {"name": "b", "measurement": "m", "comparison": ">", "value": 1, "consequence": "halt"},
    ]);
    let made = rules_json(&json!({"fn": "pacing.redline.commitPolicy", "thresholds": thresholds}))
        .unwrap();
    let blindings = &made["policy"]["blindings"];
    assert_ne!(blindings["a"], blindings["b"]);
    let root = rules_json(&json!({"fn": "pacing.redline.policyRoot", "policy": made["policy"]}));
    assert_eq!(root.unwrap()["cardinality"], 2);
}

#[test]
fn what_the_core_does_not_read_is_refused() {
    for request in [
        json!({"fn": "pacing.redline.unknown"}),
        json!({"fn": "pacing.redline.threshold", "threshold": {"more": 1}}),
        json!({"fn": "pacing.redline.commitPolicy", "thresholds": {}}),
        json!({"fn": "pacing.redline.verifyAmendmentChain", "credentials": {}}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}
