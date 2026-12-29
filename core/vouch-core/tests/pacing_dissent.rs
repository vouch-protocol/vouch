//! `pacing.dissent`, checked against the Python reference in
//! `vouch/profiles/pacing/dissent.py`.
//!
//! The cases are made by `test-vectors/pacing/gen_dissent.py`. Sealing uses
//! fresh random keys, so for those cases the sealed object is opened again
//! instead of compared.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

fn call(request: Value) -> Value {
    rules_json(&request).unwrap_or_else(|e| panic!("{e}: {request}"))
}

fn open(sealed: &Value, private_key: &Value) -> Value {
    call(json!({
        "fn": "pacing.dissent.unsealConcern",
        "sealed": sealed,
        "escrowPrivateKey": private_key,
    }))["concern"]
        .clone()
}

#[test]
fn every_case_gives_pythons_answer() {
    let file: Value =
        serde_json::from_str(include_str!("../../../test-vectors/pacing/dissent.json")).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let answer = rules_json(&case["request"]);
        let name = &case["name"];
        if case["error"] == true {
            assert!(answer.is_err(), "{name}: {answer:?}");
            continue;
        }
        let mut answer = answer.unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut expected = case["answer"].clone();
        if let Some(opens) = case.get("opens") {
            assert_eq!(
                &open(&answer["sealed"], &file["escrowPrivateKey"]),
                opens,
                "{name}"
            );
            // The sealed object is new each time, and the digest covers it.
            for value in [&mut answer, &mut expected] {
                let value = value.as_object_mut().unwrap();
                value.remove("sealed");
                value.remove("entryDigest");
            }
        }
        assert_eq!(answer, expected, "{name}");
    }
}

#[test]
fn a_new_escrow_key_pair_seals_and_opens() {
    let keys = call(json!({"fn": "pacing.dissent.escrowKeypair"}));
    let concern = json!({"statement": "s", "subjectDescriptor": "d"});
    let registered = call(json!({
        "fn": "pacing.dissent.registerConcern",
        "concern": concern,
        "escrowPublicKey": keys["publicKey"],
        "registrySalt": "uAAAAAAAAAAAAAAAAAAAAAA",
    }));
    assert_eq!(open(&registered["sealed"], &keys["privateKey"]), concern);
    let entry = json!({
        "commitment": registered["commitment"],
        "sealed": registered["sealed"],
        "subjectTag": registered["subjectTag"],
    });
    let reasons = call(json!({
        "fn": "pacing.dissent.verifyRelease",
        "revealedConcern": concern,
        "blinding": registered["blinding"],
        "registrationEntry": entry,
    }));
    assert_eq!(reasons, json!({"reasons": []}));
}
