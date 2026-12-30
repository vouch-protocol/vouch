//! `pacing.recursion`, checked against the Python reference in
//! `vouch/profiles/pacing/recursion.py`.
//!
//! The cases are made by `test-vectors/pacing/gen_recursion.py`.

#![cfg(feature = "std")]

use serde_json::Value;
use vouch_core::limits::rules_json;

#[test]
fn every_case_gives_pythons_answer() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/recursion.json")).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let answer = rules_json(&case["request"]);
        let name = &case["name"];
        if case["error"] == true {
            assert!(answer.is_err(), "{name}: {answer:?}");
        } else {
            let answer = answer.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(answer, case["answer"], "{name}");
        }
    }
}
