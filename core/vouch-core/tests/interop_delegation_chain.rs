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

// The checks in this file are about the classical (Ed25519) rules, so they
// opt out of the post-quantum default (require_pq true since 5.0). The
// default itself is checked in pq_default.rs and the unit tests.
#[allow(dead_code)]
fn classic_opts<'a>() -> vouch_core::delegation::ChainOptions<'a> {
    vouch_core::delegation::ChainOptions {
        require_pq: false,
        ..Default::default()
    }
}

#[allow(dead_code)]
fn classic_verify(
    c: &serde_json::Value,
    k: &[u8],
    now: &str,
    skew: i64,
) -> vouch_core::error::Result<vouch_core::credentials::VerifyResult> {
    vouch_core::credentials::verify_explained(c, k, now, skew, &classic_opts()).map(|r| r.0)
}

#[allow(dead_code)]
fn classic_verify_with_roots(
    c: &serde_json::Value,
    k: &[u8],
    now: &str,
    skew: i64,
    roots: &[String],
) -> vouch_core::error::Result<vouch_core::credentials::VerifyResult> {
    let opts = vouch_core::delegation::ChainOptions {
        trusted_roots: Some(roots),
        ..classic_opts()
    };
    vouch_core::credentials::verify_explained(c, k, now, skew, &opts).map(|r| r.0)
}

#[allow(dead_code)]
fn classic_chain(
    credential: &serde_json::Value,
    now: &str,
    skew: i64,
    root_keys: &std::collections::BTreeMap<String, Vec<u8>>,
    root_dids: Option<&[String]>,
) -> Option<String> {
    vouch_core::delegation::verify_delegation_chain_with(
        credential,
        now,
        skew,
        &vouch_core::delegation::ChainOptions {
            trusted_roots: root_dids,
            grant_keys: Some(root_keys),
            ..classic_opts()
        },
    )
}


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
        let got = classic_chain(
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
            classic_chain(&case["credential"], now, 30, &BTreeMap::new(), Some(&roots));
        let expected = case["expected"].as_str().map(String::from);
        assert_eq!(got, expected, "case {name}");
        // With no trusted starting point named, every chain is refused: a
        // well-formed chain for want of roots, a malformed one as malformed.
        let no_roots =
            classic_chain(&case["credential"], now, 30, &BTreeMap::new(), None);
        if expected.as_deref() == Some("malformed_delegation") {
            assert!(no_roots.is_some(), "case {name} without roots");
        } else {
            assert_eq!(
                no_roots,
                Some(REASON_TRUSTED_ROOTS_REQUIRED.to_string()),
                "case {name} without roots"
            );
        }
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
        // An Err (for example an intent.resource that is not a string) refuses too.
        let valid = classic_verify_with_roots(cred, &key, now, 30, &root_of(&case))
            .map(|r| r.is_valid())
            .unwrap_or(false);
        assert_eq!(valid, case["expected"].is_null(), "case {name}");
        // The entry point without roots refuses a credential that carries a chain.
        if let Ok(r) = classic_verify(cred, &key, now, 30) {
            assert!(r.proof_valid && !r.chain_valid, "case {name} without roots");
        }
    }
}

/// A credential whose chain and own proof are both broken is reported with
/// the chain's reason, as the Python reference and the TypeScript SDK do.
#[test]
fn broken_chain_and_broken_issuer_proof_report_the_chain_reason() {
    let case = cases()
        .into_iter()
        .find(|c| c["name"] == "forged_grant_signature")
        .unwrap();
    let mut cred = case["credential"].clone();
    // The issuer's own proof no longer matches either.
    cred["id"] = Value::String("urn:uuid:00000000-0000-4000-8000-0000000000ff".into());
    let issuer = cred["issuer"].as_str().unwrap().to_string();
    let key = multikey::decode(issuer.strip_prefix("did:key:").unwrap())
        .unwrap()
        .raw_key;
    let now = case["now"].as_str().unwrap();
    let roots = root_of(&case);
    let opts = vouch_core::delegation::ChainOptions {
        trusted_roots: Some(&roots),
        ..classic_opts()
    };
    let (r, reason) = credentials::verify_explained(&cred, &key, now, 30, &opts).unwrap();
    assert!(!r.proof_valid && !r.chain_valid && !r.is_valid());
    assert_eq!(reason.as_deref(), Some("delegation_signature_invalid"));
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
        classic_chain(
            &valid["credential"],
            now,
            30,
            &BTreeMap::new(),
            Some(&pinned)
        ),
        Some("untrusted_principal".to_string())
    );
}

fn load_vector(rel: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(rel);
    serde_json::from_str(&fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}")))
        .expect("parse vector")
}

#[test]
fn trusted_root_spellings_match_reference() {
    use vouch_core::delegation::{root_did, root_matches};
    let v = load_vector("trusted-roots/vector.json");
    let roots = v["roots"].as_array().unwrap();
    let issuers = v["issuers"].as_array().unwrap();
    for r in roots {
        let input = r["input"].as_str().unwrap();
        assert_eq!(
            root_did(input).as_deref(),
            r["normalized"].as_str(),
            "root {input:?}"
        );
    }
    let trusted: std::collections::BTreeSet<(usize, usize)> = v["trusted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p[0].as_u64().unwrap() as usize,
                p[1].as_u64().unwrap() as usize,
            )
        })
        .collect();
    for (i, r) in roots.iter().enumerate() {
        for (j, iss) in issuers.iter().enumerate() {
            let input = r["input"].as_str().unwrap();
            let issuer = iss.as_str().unwrap();
            assert_eq!(
                root_matches(input, issuer),
                trusted.contains(&(i, j)),
                "root {input:?} issuer {issuer:?}"
            );
        }
    }
}

#[test]
fn post_quantum_grant_cases_match_reference() {
    use vouch_core::delegation::{verify_delegation_chain_with, ChainOptions};
    let v = load_vector("delegation-chain/grant-proofs-pq.json");
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let roots: Vec<String> = case["trustedRoots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_string())
            .collect();
        let mut keys = BTreeMap::new();
        for (did, mk) in case["mldsaKeys"].as_object().unwrap() {
            keys.insert(
                did.clone(),
                multikey::decode(mk.as_str().unwrap()).unwrap().raw_key,
            );
        }
        let opts = ChainOptions {
            trusted_roots: Some(&roots),
            mldsa_keys: Some(&keys),
            require_pq: case["requirePostQuantum"].as_bool().unwrap(),
            ..Default::default()
        };
        let got = verify_delegation_chain_with(
            &case["credential"],
            case["now"].as_str().unwrap(),
            30,
            &opts,
        );
        assert_eq!(got.as_deref(), case["expected"].as_str(), "case {name}");
    }
}
