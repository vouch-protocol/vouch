//! Plays `test-vectors/pacing/ordering.json`, written from the Python
//! reference.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

#[test]
fn every_case_answers_as_python_does() {
    // Some records here nest past the plain reader's limit.
    let file: Value =
        vouch_core::jcs::parse_deep(include_str!("../../../test-vectors/pacing/ordering.json"))
            .unwrap();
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
    let log = json!({"publicKey": null, "logId": "l", "head": null});
    for request in [
        json!({"fn": "pacing.ordering.unknown"}),
        json!({"fn": "pacing.ordering.headFailure", "log": log, "more": 1}),
        json!({"fn": "pacing.ordering.headFailure", "log": {"logId": "l", "key": "a"}}),
        json!({"fn": "pacing.ordering.readLog", "log": log, "digestEntries": [true]}),
        json!({"fn": "pacing.ordering.logEvidence", "logDigests": ["u"], "index": 0,
               "treeHead": {"credentialSubject": {"treeSize": 1}}}),
        json!({"fn": "pacing.ordering.claimedIndexConflicts", "subject": {}, "proven": -1}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}
