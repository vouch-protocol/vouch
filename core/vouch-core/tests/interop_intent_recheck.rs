//! Intent-recheck interop against the shared, Python-generated vector.
//!
//! The Rust core must agree with the reference on the SAME bytes: a seal built in
//! Python (the credential's `eddsa-jcs-2022` proof) verifies here, the pinned
//! `justification_digest` recomputes byte-for-byte, and `verify_intent_freshness`
//! returns the SAME reason string for every case, so a fresh seal is accepted and
//! a stale seal is rejected identically across languages.

use serde_json::Value;
use std::fs;

use vouch_core::decision::mldsa_key_from_json;
use vouch_core::hybrid::verify_dual;
use vouch_core::reasoning::{
    check_reasoned_action_with, justification_digest, recheck_intent_freshness,
    recheck_intent_freshness_with, reference_requirement, ReasonedActionRule, RecordRule,
};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/intent-recheck/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read intent-recheck vector"))
        .expect("parse intent-recheck vector")
}

fn public_key(v: &Value) -> Vec<u8> {
    unhex(v["public_key_hex"].as_str().unwrap())
}

fn escrow_key(v: &Value) -> Vec<u8> {
    unhex(v["escrow_public_key_hex"].as_str().unwrap())
}

fn ml(v: &Value, name: &str) -> Vec<u8> {
    mldsa_key_from_json(&v[name]).expect("an ML-DSA Multikey")
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn justification_digest_matches_reference() {
    let v = vector();
    let digest = justification_digest(&v["reference_justification"]).unwrap();
    assert_eq!(
        digest,
        v["expected_justification_digest"].as_str().unwrap(),
        "JCS justification digest must match the Python reference byte for byte"
    );
}

#[test]
fn cross_language_signature_verifies() {
    let v = vector();
    let pk = public_key(&v);
    let (agent_ml, escrow_ml) = (
        ml(&v, "mldsa_public_key"),
        ml(&v, "escrow_mldsa_public_key"),
    );
    let rule = ReasonedActionRule {
        require_post_quantum: true,
        mldsa_public: Some(&agent_ml),
        escrow_mldsa_public: Some(&escrow_ml),
    };
    for case in v["cases"].as_array().unwrap() {
        let cred = &case["credential"];
        let alone = case["name"] == "reject_action_with_the_ed25519_proof_alone";
        assert!(
            alone || verify_dual(cred, &pk, &agent_ml).unwrap(),
            "case {}: both Python-made proofs must verify in Rust",
            case["name"]
        );
        // The signature and commitment gate agrees with the reference.
        let got = check_reasoned_action_with(
            cred,
            &pk,
            Some(&escrow_key(&v)),
            false,
            Some((
                case["now"].as_str().unwrap(),
                v["clock_skew_seconds"].as_i64().unwrap(),
            )),
            rule,
        )
        .unwrap();
        assert_eq!(
            got.as_deref(),
            case["expected_check_reason"].as_str(),
            "case {}: check_reasoned_action",
            case["name"]
        );
    }
}

#[test]
fn intent_freshness_verdict_matches_every_case() {
    let v = vector();
    let escrow_ml = ml(&v, "escrow_mldsa_public_key");
    let escrow_rule = RecordRule {
        require_post_quantum: true,
        mldsa_public: Some(&escrow_ml),
    };
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let tier = case["tier"].as_i64().unwrap();
        let last_pulse = case["last_pulse"].as_str().unwrap();
        let cred = &case["credential"];

        let got = recheck_intent_freshness_with(
            cred,
            tier,
            last_pulse,
            reference_requirement(tier),
            case["now"].as_str().unwrap(),
            v["clock_skew_seconds"].as_i64().unwrap(),
            Some(&escrow_key(&v)),
            false,
            escrow_rule,
        )
        .unwrap();
        // Without the escrow's ML-DSA key a witnessed seal never verifies.
        let strict = recheck_intent_freshness(
            cred,
            tier,
            last_pulse,
            reference_requirement(tier),
            case["now"].as_str().unwrap(),
            v["clock_skew_seconds"].as_i64().unwrap(),
            Some(&escrow_key(&v)),
        )
        .unwrap();
        let witnessed = cred["credentialSubject"]["justification"]["escrowReceipt"].is_object();
        if got.is_none() && witnessed && reference_requirement(tier).require_fresh_seal {
            assert_eq!(strict.as_deref(), Some("escrow_receipt_invalid"), "{name}");
        }
        let expected = case["expected_reason"].as_str();

        assert_eq!(
            got.as_deref(),
            expected,
            "case {name}: intent-freshness verdict must match the reference (null == accepted)"
        );
    }
}
