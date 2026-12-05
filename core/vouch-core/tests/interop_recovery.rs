//! Cross-implementation identity recovery.
//!
//! Recovers every case of `test-vectors/recovery/vector.json`, written by the
//! Python reference, and checks the rebuilt identity: DID, Ed25519 seed and
//! public key, and every further key such as the ML-DSA-44 key in "#key-2".
//! Also checks that what the Rust core splits, it recovers, with the same
//! rules the vector pins.

// Identity recovery (Shamir shares) is part of the std build only.
#![cfg(feature = "std")]

use serde_json::{json, Value};
use std::fs;

use vouch_core::keys::ed25519_to_did_key;
use vouch_core::recovery_json::{recover_identity, split_identity, split_identity_keys};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/recovery/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read recovery vector"))
        .expect("parse recovery vector")
}

#[test]
fn recovers_every_vector_case() {
    let v = vector();
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 10);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let shares = case["input"]["shares"].to_string();
        let did = case["input"]["did"].as_str().unwrap();
        let want = &case["expected"];
        let got = recover_identity(&shares, did);
        if want.get("error").is_some() {
            assert!(got.is_err(), "{name}: expected an error, got {got:?}");
            continue;
        }
        let got: Value =
            serde_json::from_str(&got.unwrap_or_else(|e| panic!("{name}: {e}"))).unwrap();
        assert_eq!(got["seed"], want["seed"], "{name}: seed");
        assert_eq!(got["public_key"], want["public_key"], "{name}: public key");
        assert_eq!(got["keys"], want["keys"], "{name}: further keys");
        // With no DID in the shares or from the caller, the core names the
        // identity by a did:key of its public key.
        let expected_did = match want["did"].as_str() {
            Some(d) => d.to_string(),
            None => {
                use base64::{engine::general_purpose::STANDARD, Engine};
                let raw = STANDARD
                    .decode(want["public_key"].as_str().unwrap())
                    .unwrap();
                let raw: [u8; 32] = raw.try_into().unwrap();
                ed25519_to_did_key(&raw).unwrap()
            }
        };
        assert_eq!(got["did"], json!(expected_did), "{name}: did");
    }
}

#[test]
fn split_with_keys_round_trips() {
    let v = vector();
    let full = &v["cases"][0]["expected"];
    let identity = json!({"did": full["did"], "seed": full["seed"], "keys": full["keys"]});
    let shares: Vec<String> =
        serde_json::from_str(&split_identity_keys(&identity.to_string(), 2, 3).unwrap()).unwrap();
    assert!(shares.iter().all(|s| s.starts_with("vouch-recovery-2:")));
    let back: Value = serde_json::from_str(
        &recover_identity(&json!([shares[2], shares[0]]).to_string(), "").unwrap(),
    )
    .unwrap();
    assert_eq!(back["did"], full["did"]);
    assert_eq!(back["seed"], full["seed"]);
    assert_eq!(back["keys"], full["keys"]);
    // A DID that disagrees with the shares is refused.
    assert!(recover_identity(
        &json!([shares[0], shares[1]]).to_string(),
        "did:web:other.example"
    )
    .is_err());
    // Too few.
    assert!(recover_identity(&json!([shares[0]]).to_string(), "").is_err());
}

#[test]
fn split_refuses_a_mismatched_post_quantum_key() {
    let v = vector();
    let full = &v["cases"][0]["expected"];
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut keys = full["keys"].clone();
    // Damage the private half so it no longer matches the stated public key.
    let mut bytes = STANDARD
        .decode(keys[0]["private_key"].as_str().unwrap())
        .unwrap();
    bytes[100] ^= 0xff;
    keys[0]["private_key"] = json!(STANDARD.encode(&bytes));
    let identity = json!({"did": full["did"], "seed": full["seed"], "keys": keys});
    assert!(split_identity_keys(&identity.to_string(), 2, 3).is_err());
}

#[test]
fn seed_only_split_uses_the_backup_format() {
    let seed = {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD.encode([3u8; 32])
    };
    let shares: Vec<String> = serde_json::from_str(&split_identity(&seed, 3, 5).unwrap()).unwrap();
    assert!(shares.iter().all(|s| s.starts_with("vouch-recovery-2:")));
    let back: Value = serde_json::from_str(
        &recover_identity(
            &json!([shares[4], shares[0], shares[2]]).to_string(),
            "did:web:x.example",
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(back["seed"], json!(seed));
    assert_eq!(back["did"], json!("did:web:x.example"));
    assert!(recover_identity(&json!([shares[0], shares[1]]).to_string(), "").is_err());
}

#[test]
fn index_zero_is_never_a_share() {
    use vouch_core::recovery::combine_shares;
    assert!(combine_shares(&[vec![0, 1, 2], vec![1, 3, 4]]).is_err());
}
