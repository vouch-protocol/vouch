//! Credential issuance against the shared, Python-generated vector: the Rust
//! core must sign the same credential byte for byte (one eddsa-jcs-2022
//! proof), or give the same refusal text. For a post-quantum proof set the
//! ML-DSA-44 signature is randomized, so it is verified instead of compared,
//! and the rest of the credential must match.

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::fs;

use vouch_core::error::CoreError;
use vouch_core::issuance::{check_parent_grants_json, issue_json};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/issuance/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read issuance vector"))
        .expect("parse issuance vector")
}

fn without_ml_proof_value(mut cred: Value) -> Value {
    if let Some(items) = cred["proof"].as_array_mut() {
        for p in items {
            if p["cryptosuite"] == "mldsa44-jcs-2024" {
                p.as_object_mut().unwrap().remove("proofValue");
            }
        }
    }
    cred
}

#[test]
fn issuance_matches_reference() {
    let v = vector();
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() > 20);
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let req = &case["request"];
        let expect = &case["expect"];
        match (issue_json(req), expect.get("error")) {
            (Err(CoreError::Json(msg)), Some(want)) => {
                if want.as_str() != Some(msg.as_str()) {
                    failures.push(format!("{name}: refusal {msg:?} != {want}"));
                }
            }
            // A post-quantum proof is signed with fresh randomness, which only
            // the std build has.
            (Err(e), _) if common::needs_std(&e.to_string()) => {}
            (Err(e), _) => failures.push(format!("{name}: error {e}, expected {expect}")),
            (Ok(got), Some(want)) => {
                failures.push(format!("{name}: signed {got}, expected refusal {want}"))
            }
            (Ok(got), None) => {
                let want = &expect["credential"];
                if req["postQuantum"] == true {
                    if without_ml_proof_value(got.clone()) != without_ml_proof_value(want.clone()) {
                        failures.push(format!("{name}: {got} != {want}"));
                    }
                    let ed = vouch_core::keys::Ed25519KeyPair::from_seed_slice(
                        &STANDARD
                            .decode(req["ed25519Seed"].as_str().unwrap())
                            .unwrap(),
                    )
                    .unwrap()
                    .public_key();
                    let ml = STANDARD
                        .decode(req["mldsa44PublicKey"].as_str().unwrap())
                        .unwrap();
                    for (label, cred) in [("rust", &got), ("python", want)] {
                        if !vouch_core::hybrid::verify_dual(cred, &ed, &ml).unwrap() {
                            failures.push(format!("{name}: the {label} proof set does not verify"));
                        }
                    }
                } else if &got != want {
                    failures.push(format!("{name}: {got} != {want}"));
                } else if serde_json::to_vec(&got).unwrap() != serde_json::to_vec(want).unwrap() {
                    // The same members in the same order as the reference wrote them.
                    failures.push(format!("{name}: member order differs"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// What checking a parent by itself answers, case by case: the refusal, or
/// what no key was at hand for.
#[test]
fn parent_checks_match_reference() {
    let v = vector();
    let checks = v["parentChecks"].as_array().expect("parentChecks");
    assert!(checks.len() > 30);
    let mut seen = (0, 0);
    for check in checks {
        let name = check["name"].as_str().unwrap();
        let got = check_parent_grants_json(&check["request"]).unwrap();
        if common::needs_std(&got.to_string()) {
            continue;
        }
        assert_eq!(got, check["expect"], "{name}");
        seen.0 += usize::from(!got["refusal"].is_null());
        seen.1 += usize::from(!got["unchecked"].as_array().unwrap().is_empty());
    }
    assert!(seen.0 > 10 && seen.1 > 3, "{seen:?}");
}

#[test]
fn a_parent_check_reads_only_its_own_members() {
    let v = vector();
    let request = &v["parentChecks"][0]["request"];
    for (member, value) in [
        ("resolvedKey", Value::Object(Default::default())),
        ("ed25519Seed", Value::String("AAAA".into())),
        ("documents", Value::Array(vec![])),
        ("now", Value::Null),
    ] {
        let mut changed = request.clone();
        changed[member] = value;
        assert!(check_parent_grants_json(&changed).is_err(), "{member}");
    }
}
