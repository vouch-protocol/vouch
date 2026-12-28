//! Plays `test-vectors/pacing/restraint.json`, written from the Python
//! reference.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

#[test]
fn every_case_answers_as_python_does() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/restraint.json")).unwrap();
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
fn a_new_seed_is_fresh_and_in_the_seed_form() {
    let new = || rules_json(&json!({"fn": "pacing.restraint.newSampleSeed"})).unwrap();
    let (first, second) = (new(), new());
    assert_ne!(first, second);
    let digest = json!({"fn": "pacing.restraint.seedDigest", "seed": first["seed"]});
    assert!(rules_json(&digest).is_ok());
}

#[test]
fn what_the_core_does_not_read_is_refused() {
    let census = json!({"operator": "o", "root": "u", "cardinality": 0});
    let view = json!({"census": census, "period": "p"});
    for request in [
        json!({"fn": "pacing.restraint.unknown"}),
        json!({"fn": "pacing.restraint.newSampleSeed", "more": 1}),
        json!({"fn": "pacing.restraint.periodAccounting", "census": census, "period": "p",
               "records": [{"record": {}, "key": "k"}]}),
        json!({"fn": "pacing.restraint.verifyRestraint", "attestation": {},
               "operatorPublicKey": "k", "accounting": view, "proofResults": {"range": 1}}),
        json!({"fn": "pacing.restraint.attestRestraint", "operator": "o", "accounting": view,
               "ceiling": "1", "quota": 1, "validFrom": "2026-01-01T00:00:00Z"}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
}
