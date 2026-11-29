//! Delegation chain verification against the shared vector (Rust side).
//!
//! The Python reference (tests/test_delegation_chain_vectors.py), the TypeScript
//! SDK, and the Go sidecar read the SAME vector and must return the SAME verdict
//! for every case.

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;

use vouch_core::credentials;
use vouch_core::delegation::{verify_delegation_chain, REASON_TRUSTED_ROOTS_REQUIRED};
use vouch_core::multikey;

fn cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/delegation-chain/vector.json"
    );
    let v: Value =
        serde_json::from_str(&fs::read_to_string(path).expect("read delegation-chain vector"))
            .expect("parse vector");
    v["cases"].as_array().expect("cases").clone()
}

/// The chain's own starting point, which the caller names as trusted.
fn root_of(case: &Value) -> Vec<String> {
    let chain = &case["credential"]["credentialSubject"]["delegationChain"];
    vec![chain[0]["issuer"].as_str().unwrap().to_string()]
}

#[test]
fn chain_verdicts_match_reference() {
    let cases = cases();
    assert!(cases.len() >= 16);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let now = case["now"].as_str().unwrap();
        let roots = root_of(case);
        let got =
            verify_delegation_chain(&case["credential"], now, 30, &BTreeMap::new(), Some(&roots));
        let expected = case["expected"].as_str().map(String::from);
        assert_eq!(got, expected, "case {name}");
        // With no trusted starting point named, every chain is refused.
        assert_eq!(
            verify_delegation_chain(&case["credential"], now, 30, &BTreeMap::new(), None),
            Some(REASON_TRUSTED_ROOTS_REQUIRED.to_string()),
            "case {name} without roots"
        );
    }
}

#[test]
fn full_verify_agrees_with_chain_verdict() {
    for case in cases() {
        let name = case["name"].as_str().unwrap();
        let cred = &case["credential"];
        let issuer = cred["issuer"].as_str().unwrap();
        let key = multikey::decode(issuer.strip_prefix("did:key:").unwrap())
            .unwrap()
            .raw_key;
        let now = case["now"].as_str().unwrap();
        // An Err (for example an intent.resource that is not a URI) refuses too.
        let valid = credentials::verify_with_roots(cred, &key, now, 30, &root_of(&case))
            .map(|r| r.is_valid())
            .unwrap_or(false);
        assert_eq!(valid, case["expected"].is_null(), "case {name}");
        // The entry point without roots refuses a credential that carries a chain.
        if let Ok(r) = credentials::verify(cred, &key, now, 30) {
            assert!(r.proof_valid && !r.chain_valid, "case {name} without roots");
        }
    }
}

#[test]
fn untrusted_root_is_refused_when_roots_are_pinned() {
    let valid = cases()
        .into_iter()
        .find(|c| c["name"] == "valid_two_hop")
        .unwrap();
    let now = valid["now"].as_str().unwrap();
    let pinned = vec!["did:key:z6MkNotTheRoot".to_string()];
    assert_eq!(
        verify_delegation_chain(
            &valid["credential"],
            now,
            30,
            &BTreeMap::new(),
            Some(&pinned)
        ),
        Some("untrusted_principal".to_string())
    );
}
