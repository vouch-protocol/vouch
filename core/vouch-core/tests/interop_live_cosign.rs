//! Live authority co-signs (Rust side of test-vectors/live-cosign): prepare,
//! sign, attach and verify give the Python reference's answers. A replayed
//! nonce, a stale co-sign, a key outside the group and any changed member are
//! refused.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::authority_state::{
    attach_live_cosign, build_live_cosign, prepare_live_cosign, rules_json, verify_live_cosign,
};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::time::parse_protocol_time_ns;

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/live-cosign/vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn words(error: &str) -> String {
    error
        .split_once(": ")
        .map_or(error, |(_, rest)| rest)
        .to_string()
}

#[test]
fn every_shared_prepare_case() {
    let v = vector();
    for case in v["prepare"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let got = rules_json(&case["request"]).map_err(|e| e.to_string());
        match case["expect"].get("error").and_then(Value::as_str) {
            Some(text) => assert_eq!(words(&got.expect_err(name)), text, "{name}"),
            None => assert_eq!(got.unwrap(), case["expect"], "{name}"),
        }
    }
}

#[test]
fn every_shared_build_case() {
    let v = vector();
    for case in v["build"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let seed: [u8; 32] = STANDARD
            .decode(case["seed"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let key = Ed25519KeyPair::from_seed(&seed);
        let prepared = rules_json(&json!({
            "fn": "liveCosignPrepare",
            "authority": case["authority"], "authorityEpoch": case["authorityEpoch"],
            "status": case["status"], "nonce": case["nonce"], "created": case["created"],
        }))
        .unwrap();
        let input = STANDARD
            .decode(prepared["signingInput"].as_str().unwrap())
            .unwrap();
        let attached = rules_json(&json!({
            "fn": "liveCosignAttach",
            "cosign": prepared["cosign"],
            "signature": STANDARD.encode(key.sign(&input)),
        }))
        .unwrap();
        assert_eq!(attached["cosign"], case["expect"], "{name}");
        // The typed door gives the same co-sign.
        let created = parse_protocol_time_ns(case["created"].as_str().unwrap()).unwrap();
        let typed = build_live_cosign(
            case["authority"].as_str().unwrap(),
            case["authorityEpoch"].as_i64().unwrap(),
            case["status"].as_str().unwrap(),
            case["nonce"].as_str(),
            created,
            |bytes| Ok(key.sign(bytes).to_vec()),
        )
        .unwrap();
        assert_eq!(typed, case["expect"], "{name}");
        assert_eq!(
            serde_json::to_string(&typed).unwrap(),
            serde_json::to_string(&case["expect"]).unwrap(),
            "{name}: members in the reference's order"
        );
    }
}

#[test]
fn every_shared_verify_case() {
    let v = vector();
    let cases = v["verify"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = rules_json(&case["request"]).unwrap();
        assert_eq!(got, case["expect"], "{name}");
        // The typed door agrees where the limit is a whole number.
        let r = &case["request"];
        if let (Some(max), Some(key)) = (
            r["maxAgeSeconds"].as_i64(),
            STANDARD.decode(r["groupPublicKey"].as_str().unwrap()).ok(),
        ) {
            let now = parse_protocol_time_ns(r["now"].as_str().unwrap()).unwrap();
            let typed = verify_live_cosign(
                &r["cosign"],
                &key,
                r["expectedNonce"].as_str().unwrap(),
                max,
                now,
            );
            assert_eq!(typed.ok, case["expect"]["ok"] == true, "{name}");
            assert_eq!(
                typed.reason,
                case["expect"]["reason"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                typed.authority_epoch,
                case["expect"]["authorityEpoch"].as_i64(),
                "{name}"
            );
        }
    }
}

/// A fresh nonce needs a random source, which a `no_std` build does not have.
#[cfg(feature = "std")]
#[test]
fn a_fresh_nonce_is_made_when_none_is_given() {
    let created = parse_protocol_time_ns("2026-08-02T10:00:00Z").unwrap();
    let (a, _) = prepare_live_cosign("did:web:a.example", 1, "active", None, created).unwrap();
    let (b, _) = prepare_live_cosign("did:web:a.example", 1, "active", Some(""), created).unwrap();
    let nonce = a["nonce"].as_str().unwrap();
    assert_eq!(nonce.len(), 32);
    assert!(nonce
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(&nonce[12..13], "4");
    assert_ne!(a["nonce"], b["nonce"]);
}

#[test]
fn attach_refuses_what_prepare_did_not_give() {
    let created = parse_protocol_time_ns("2026-08-02T10:00:00Z").unwrap();
    let (prepared, _) =
        prepare_live_cosign("did:web:a.example", 1, "active", Some("n"), created).unwrap();
    assert!(attach_live_cosign(&prepared, &[0u8; 63]).is_err());
    assert!(attach_live_cosign(&prepared, &[0u8; 65]).is_err());
    let mut extra = prepared.clone();
    extra["proofValue"] = json!("z1");
    assert!(attach_live_cosign(&extra, &[0u8; 64]).is_err());
    let mut wrong = prepared.clone();
    wrong["type"] = json!("AuthorityState");
    assert!(attach_live_cosign(&wrong, &[0u8; 64]).is_err());
    let mut epoch = prepared.clone();
    epoch["authorityEpoch"] = json!(-1);
    assert!(attach_live_cosign(&epoch, &[0u8; 64]).is_err());
    assert!(attach_live_cosign(&json!("x"), &[0u8; 64]).is_err());
    assert!(rules_json(
        &json!({"fn": "liveCosignAttach", "cosign": prepared, "signature": "not base64!"})
    )
    .is_err());
    assert!(rules_json(&json!({"fn": "liveCosignPrepare", "authority": "d", "authorityEpoch": 1, "created": "2026-08-02T10:00:00Z", "nonce": 5})).is_err());
    assert!(rules_json(&json!({"fn": "liveCosignPrepare", "authority": "d", "authorityEpoch": 1, "created": "later"})).is_err());
}

#[test]
fn a_signing_function_that_fails_or_gives_no_signature_is_refused() {
    let created = parse_protocol_time_ns("2026-08-02T10:00:00Z").unwrap();
    let failed = build_live_cosign("did:web:a.example", 1, "active", Some("n"), created, |_| {
        Err(vouch_core::error::CoreError::Crypto(
            "quorum not reached".into(),
        ))
    });
    assert!(failed.is_err());
    let short = build_live_cosign("did:web:a.example", 1, "active", Some("n"), created, |_| {
        Ok(vec![1; 10])
    });
    assert!(short.is_err());
}

#[test]
fn a_cosign_is_good_once_only_for_its_nonce_and_its_window() {
    let key = Ed25519KeyPair::from_seed(&[5; 32]);
    let created = parse_protocol_time_ns("2026-08-02T10:00:00Z").unwrap();
    let cosign = build_live_cosign(
        "did:web:a.example",
        4,
        "active",
        Some("action-1"),
        created,
        |b| Ok(key.sign(b).to_vec()),
    )
    .unwrap();
    let at = |s: i128| created + s * 1_000_000_000;
    let public = key.public_key();
    assert!(verify_live_cosign(&cosign, &public, "action-1", 30, at(1)).ok);
    let replay = verify_live_cosign(&cosign, &public, "action-2", 30, at(1));
    assert_eq!(replay.reason, "cosign_nonce_mismatch");
    assert!(!verify_live_cosign(&cosign, &public, "action-1", 30, at(31)).ok);
    let outsider = Ed25519KeyPair::from_seed(&[6; 32]).public_key();
    let r = verify_live_cosign(&cosign, &outsider, "action-1", 30, at(1));
    assert_eq!(r.reason, "cosign_signature_invalid");
    assert_eq!(r.authority_epoch, None);
}
