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

/// The trusted roots the case names (`trustedRoots`); older vectors without
/// the field trust the chain's own starting point.
fn root_of(case: &Value) -> Vec<String> {
    if let Some(roots) = case.get("trustedRoots").and_then(|r| r.as_array()) {
        return roots
            .iter()
            .map(|r| r.as_str().expect("trustedRoots are strings").to_string())
            .collect();
    }
    let chain = &case["credential"]["credentialSubject"]["delegationChain"];
    vec![chain[0]["issuer"].as_str().unwrap().to_string()]
}

/// Set the value at `path` (object keys and array indexes) to `value`.
fn set_path(target: &mut Value, path: &[Value], value: Value) {
    let mut slot = target;
    for (i, step) in path.iter().enumerate() {
        let last = i + 1 == path.len();
        slot = match step {
            Value::String(k) => {
                let obj = slot.as_object_mut().expect("path object");
                if last {
                    obj.insert(k.clone(), Value::Null);
                }
                obj.get_mut(k).expect("path key")
            }
            Value::Number(n) => slot
                .get_mut(n.as_u64().unwrap() as usize)
                .expect("path index"),
            _ => panic!("path step {step}"),
        };
    }
    *slot = value;
}

#[test]
fn size_guard_cases_match_reference() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/delegation-chain/size-guard.json"
    );
    let guard: Value =
        serde_json::from_str(&fs::read_to_string(path).expect("read size-guard vector"))
            .expect("parse size-guard vector");
    assert_eq!(
        guard["maxChainBytes"].as_u64(),
        Some(vouch_core::delegation::MAX_CHAIN_BYTES as u64)
    );
    let base = cases();
    for case in guard["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let from = base
            .iter()
            .find(|c| c["name"] == case["baseCase"])
            .expect("base case");
        let mut cred = from["credential"].clone();
        let inflate = &case["inflate"];
        let filler = inflate["char"]
            .as_str()
            .unwrap()
            .repeat(inflate["count"].as_u64().unwrap() as usize);
        set_path(
            &mut cred,
            inflate["path"].as_array().unwrap(),
            Value::String(filler),
        );
        let roots = root_of(from);
        let got = verify_delegation_chain(
            &cred,
            from["now"].as_str().unwrap(),
            30,
            &BTreeMap::new(),
            Some(&roots),
        );
        assert_eq!(got.as_deref(), case["expected"].as_str(), "case {name}");
    }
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
