//! delegate refuses a `*` in a grant's resource, with the words of the shared
//! vector (test-vectors/grant-star). In a grant `*` and `**` are ordinary
//! characters: wildcards belong in policy rules.
//!
//! Played through `AgentIdentity::delegate` and through the one JSON entry
//! point the .NET, Java, Swift and C++ SDKs sign with (`sign` and `prepare`
//! with a delegatee).

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::error::CoreError;
use vouch_core::identity::rules_json;
use vouch_core::keys::Ed25519KeyPair;

const NOW: &str = "2026-12-24T12:00:00Z";

fn cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/grant-star/vector.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["cases"].as_array().unwrap().clone()
}

fn words(e: CoreError) -> String {
    match e {
        CoreError::Json(m) => m,
        other => panic!("not a refusal: {other}"),
    }
}

#[test]
fn the_vector_refuses_some_and_grants_some() {
    let all = cases();
    assert!(all.iter().any(|c| c["expect"]["error"].is_string()));
    assert!(all.iter().any(|c| c["expect"]["granted"] == true));
}

#[cfg(feature = "sdk")]
#[test]
fn delegate_plays_the_vector() {
    use vouch_core::sdk::AgentIdentity;

    let boss = AgentIdentity::create().unwrap();
    let helper = AgentIdentity::create().unwrap();
    for c in cases() {
        let resource = c["resource"].as_str().unwrap();
        let made = boss.delegate(helper.did(), "read", "files", resource);
        match c["expect"]["error"].as_str() {
            Some(error) => assert_eq!(words(made.unwrap_err()), error, "{resource}"),
            None => {
                let grant: Value = serde_json::from_str(&made.unwrap()).unwrap();
                assert_eq!(grant["credentialSubject"]["intent"]["resource"], resource);
            }
        }
    }
}

#[test]
fn the_json_entry_point_plays_the_vector() {
    let pair = Ed25519KeyPair::from_seed(&[7; 32]);
    let helper = Ed25519KeyPair::from_seed(&[8; 32]).did_key();
    let keys = json!({
        "did": pair.did_key(),
        "ed25519Seed": STANDARD.encode([7; 32]),
        "ed25519PublicKey": STANDARD.encode(pair.public_key()),
    });
    for c in cases() {
        let resource = c["resource"].as_str().unwrap();
        let sign =
            json!({"action": "read", "target": "files", "resource": resource, "delegatee": helper});
        // The identity is Ed25519 only, so it signs with that key alone.
        let requests = [
            json!({"fn": "sign", "keys": keys, "now": NOW, "sign": sign, "postQuantum": false}),
            json!({"fn": "prepare", "did": keys["did"], "publicKey": keys["ed25519PublicKey"],
                   "now": NOW, "sign": sign}),
        ];
        for request in requests {
            let answer = rules_json(&request);
            match c["expect"]["error"].as_str() {
                Some(error) => assert_eq!(words(answer.unwrap_err()), error, "{resource}"),
                None => assert!(answer.is_ok(), "{resource}: {answer:?}"),
            }
        }
    }
}

#[test]
fn a_replica_grant_is_left_as_it_was() {
    // A replica grant is a copy of its signer, made by the replica calls;
    // delegate's check is for grants that are handed on.
    let pair = Ed25519KeyPair::from_seed(&[7; 32]);
    let replica = Ed25519KeyPair::from_seed(&[9; 32]).did_key();
    let keys = json!({
        "did": pair.did_key(),
        "ed25519Seed": STANDARD.encode([7; 32]),
        "ed25519PublicKey": STANDARD.encode(pair.public_key()),
    });
    let sign = json!({"action": "read", "target": "files", "resource": "reports/**",
                      "delegatee": replica, "replicaOf": pair.did_key()});
    // The identity is Ed25519 only: by default it refuses to sign, and it
    // signs once it says so.
    let refused = rules_json(&json!({"fn": "sign", "keys": keys, "now": NOW, "sign": sign}));
    assert!(
        words(refused.unwrap_err()).contains("holds no post-quantum key"),
        "an Ed25519-only identity signed by default"
    );
    assert!(rules_json(
        &json!({"fn": "sign", "keys": keys, "now": NOW, "sign": sign, "postQuantum": false})
    )
    .is_ok());
}
