//! Plays `test-vectors/pacing/post_quantum.json`, written from the Python
//! reference: records with both proofs, with either one missing, wrong or from
//! another key, and each setting of `requirePostQuantum`. Then
//! `released_5_0_0.json`: records made by the published 5.0.0.

#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

fn cases() -> Vec<Value> {
    read(include_str!(
        "../../../test-vectors/pacing/post_quantum.json"
    ))
}

fn read(text: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(text).unwrap();
    file["cases"].as_array().unwrap().clone()
}

#[test]
fn every_case_answers_as_python_does() {
    answers(cases());
}

#[test]
fn records_of_5_0_0_read_as_they_did() {
    answers(read(include_str!(
        "../../../test-vectors/pacing/released_5_0_0.json"
    )));
}

fn answers(cases: Vec<Value>) {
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

/// A keeper takes a pace exactly when `verifyEpoch` finds nothing wrong with it.
#[test]
fn a_keeper_reads_the_proofs_the_same_way() {
    let (mut taken, mut left) = (0, 0);
    for case in cases() {
        let request = &case["request"];
        if request["fn"] != "pacing.pace.verifyEpoch" {
            continue;
        }
        let candidate = json!({
            "record": request["record"], "endorsements": request["endorsements"],
        });
        let mut keep = json!({
            "fn": "pacing.pace.accept",
            "policy": request["policy"],
            "holderPublicKeys": request["holderPublicKeys"],
            "candidates": [candidate.to_string()],
            "at": "2027-01-01T00:00:00Z",
            "scope": ["frontier"],
            "newKeeper": true,
        });
        for name in ["mldsaKeys", "requirePostQuantum"] {
            if let Some(value) = request.get(name) {
                keep[name] = value.clone();
            }
        }
        let read = rules_json(&keep).unwrap();
        assert_eq!(read["next"], "read", "{read}");
        let key = read["key"].as_str().unwrap();
        keep["stored"] = json!({ key: null });
        let step = rules_json(&keep).unwrap();
        let good = case["answer"]["reasons"] == json!([]);
        assert_eq!(step["next"] == "swap", good, "{}: {step}", case["name"]);
        if good {
            taken += 1;
        } else {
            left += 1;
        }
    }
    assert!(taken > 0 && left > 0, "{taken} taken, {left} left");
}

/// With `noted.` before the rule's name, the answer says what the check left
/// open: once for each signer of one signature, and every time for a record
/// that is refused for want of a key.
#[test]
fn a_check_gives_the_lines_to_log() {
    let vectors = cases();
    let open = |rule: &str, reason: &str| {
        let found = vectors.iter().find(|case| {
            let request = &case["request"];
            request["fn"] == rule
                && request.get("mldsaKeys").is_none()
                && request.get("requirePostQuantum").is_none()
                && case["answer"]["reasons"] == json!([reason])
        });
        let case = found.unwrap_or_else(|| panic!("no case for {rule} {reason}"));
        let mut request = case["request"].clone();
        request["fn"] = json!(format!("noted.{rule}"));
        (request, case["answer"].clone())
    };
    let (request, mut answer) = open("pacing.fuse.checkAdvancement", "mldsa_key_missing");
    let did = request["credential"]["issuer"].as_str().unwrap();
    answer["notes"] = json!([format!(
        "Vouch Protocol: a record from {did} has two signatures, and no ML-DSA key was given \
         for that DID, so the record is refused. Give its ML-DSA key to check both signatures."
    )]);
    for _ in 0..2 {
        assert_eq!(rules_json(&request).unwrap(), answer);
    }

    let released = read(include_str!(
        "../../../test-vectors/pacing/released_5_0_0.json"
    ));
    let one = released
        .iter()
        .find(|case| case["request"]["fn"] == "pacing.fuse.checkAdvancement")
        .unwrap();
    let mut request = one["request"].clone();
    request["fn"] = json!("noted.pacing.fuse.checkAdvancement");
    let did = request["credential"]["issuer"].as_str().unwrap().to_owned();
    let first = rules_json(&request).unwrap();
    assert_eq!(
        first["notes"],
        json!([format!(
            "Vouch Protocol: only the Ed25519 signature of a record from {did} was checked. Give \
             the ML-DSA key of that DID to check both signatures."
        )])
    );
    assert_eq!(rules_json(&request).unwrap(), one["answer"]);
    // A caller that decided gets no line.
    let mut decided = request.clone();
    decided["credential"]["issuer"] = json!("did:web:other.example");
    decided["requirePostQuantum"] = json!(false);
    assert!(rules_json(&decided).unwrap().get("notes").is_none());
}
