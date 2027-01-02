//! The shared heartbeat equivocation vector (Rust side). The companion
//! runners in Python (tests/test_wave2_h1m1.py), the TypeScript SDK and the Go
//! sidecar read the SAME vector and must give the same verdict and reason.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::fs;

use vouch_core::authority_state::did_key_ed25519;
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::lineage::{
    proof_applies_to, verify_equivocation_proof, verify_equivocation_proof_with,
    EquivocationVerdict, MAX_PROOFS_CHECKED,
};
use vouch_core::record_proof::SecondProof;

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/heartbeat-equivocation/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read equivocation vector"))
        .expect("parse equivocation vector")
}

fn agent_key(v: &Value) -> Vec<u8> {
    STANDARD
        .decode(v["ed25519"]["public_key_b64"].as_str().unwrap())
        .unwrap()
}

/// The heartbeats of the vector carry the Ed25519 signature alone.
fn one_signature(proof: &Value, key: &[u8]) -> EquivocationVerdict {
    assert_eq!(
        verify_equivocation_proof(proof, key).valid,
        false,
        "both signatures are asked for by default"
    );
    verify_equivocation_proof_with(proof, key, SecondProof::Skipped.with_key(None))
}

#[test]
fn every_case_matches_the_reference() {
    let v = vector();
    let key = agent_key(&v);
    // The key the vector gives is the one the agent's did:key names.
    assert_eq!(
        did_key_ed25519(v["agent_did"].as_str().unwrap()).unwrap(),
        key
    );
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let got = one_signature(&case["proof"], &key);
        assert_eq!(
            got.valid,
            case["expected_valid"].as_bool().unwrap(),
            "verdict mismatch for {name}"
        );
        assert_eq!(
            got.reason,
            case["expected_reason"].as_str().unwrap(),
            "reason mismatch for {name}"
        );
    }
}

#[test]
fn proof_applies_to_matches_the_reference() {
    let v = vector();
    let key = agent_key(&v);
    let agent = v["agent_did"].as_str().unwrap();
    assert_eq!(
        v["max_proofs_checked"].as_u64().unwrap() as usize,
        MAX_PROOFS_CHECKED
    );
    let cases = v["applies_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let proofs = case["proofs"].as_array().unwrap();
        let found = proof_applies_to(proofs, agent, &key)
            .map(|f| proofs.iter().position(|p| std::ptr::eq(p, f)).unwrap());
        let expected = case["expected_index"].as_u64().map(|i| i as usize);
        assert_eq!(found, expected, "index mismatch for {name}");
    }
}

fn proven(v: &Value) -> Value {
    v["cases"][0]["proof"].clone()
}

#[test]
fn adversarial_proofs_are_refused() {
    let v = vector();
    let key = agent_key(&v);
    let reason = |p: &Value, k: &[u8]| one_signature(p, k).reason;
    let p = proven(&v);
    assert_eq!(reason(&p, &key), "equivocation_proven");
    // Another key.
    let other = Ed25519KeyPair::from_seed(&[9u8; 32]).public_key();
    assert_eq!(reason(&p, &other), "proof_signature_invalid");
    assert_eq!(reason(&p, &[1, 2, 3]), "proof_key_unusable");
    // A tampered signed field.
    let mut t = p.clone();
    t["heartbeats"][1]["session_id"] = json!("urn:uuid:tampered");
    assert_eq!(reason(&t, &key), "proof_signature_invalid");
    // A tampered predecessor no longer verifies either.
    let mut t = p.clone();
    t["heartbeats"][1]["predecessor"] = json!("genesis");
    assert_eq!(reason(&t, &key), "proof_signature_invalid");
    // The proof made for another purpose.
    let mut t = p.clone();
    t["heartbeats"][0]["proof"]["proofPurpose"] = json!("authentication");
    assert_eq!(reason(&t, &key), "proof_signature_invalid");
    // No proof.
    let mut t = p.clone();
    t["heartbeats"][0].as_object_mut().unwrap().remove("proof");
    assert_eq!(reason(&t, &key), "proof_signature_invalid");
    // Sidecars ride outside the signed body: adding them changes nothing.
    let mut t = p.clone();
    t["heartbeats"][0]["lineage"] = json!([{"x": 1}]);
    t["heartbeats"][1]["authorityState"] = json!({"y": 2});
    assert_eq!(reason(&t, &key), "equivocation_proven");
    // Shapes.
    let mut t = p.clone();
    t["type"] = json!("Other");
    assert_eq!(reason(&t, &key), "proof_malformed:type");
    assert_eq!(reason(&json!([]), &key), "proof_malformed:type");
    let mut t = p.clone();
    t["agent"] = json!("");
    assert_eq!(reason(&t, &key), "proof_malformed:agent");
    let mut t = p.clone();
    t["heartbeats"] = json!([p["heartbeats"][0].clone()]);
    assert_eq!(
        reason(&t, &key),
        "proof_malformed:two heartbeats are needed"
    );
    let mut t = p.clone();
    t["heartbeats"][0] = json!("x");
    assert_eq!(reason(&t, &key), "proof_malformed:heartbeat");
    for (field, bad) in [
        ("version", json!("2.0")),
        ("interval_index", json!(-1)),
        ("interval_index", json!(1.5)),
        ("canaryCommitment", json!("uAAA")),
        ("issued_at", json!("2026-12-03 06:00:00")),
        ("predecessor", json!(null)),
        ("predecessor", json!({"session": ""})),
        ("subject_did", json!("not a did")),
        ("audience", json!([])),
        ("authorityStateDigest", json!("uEiA")),
        ("behavioralDigest", json!([])),
    ] {
        let mut t = p.clone();
        t["heartbeats"][0][field] = bad;
        assert_eq!(reason(&t, &key), "proof_malformed:heartbeat", "{field}");
    }
    let mut t = p.clone();
    t["agent"] = json!("did:key:z6MkOther");
    assert_eq!(reason(&t, &key), "proof_subject_mismatch");
    // proof_applies_to finds the proof for its agent only.
    let proofs = vec![v["cases"][2]["proof"].clone(), p.clone()];
    let agent = v["agent_did"].as_str().unwrap();
    assert_eq!(proof_applies_to(&proofs, agent, &key), Some(&proofs[1]));
    assert_eq!(proof_applies_to(&proofs, "did:web:x", &key), None);
    assert_eq!(proof_applies_to(&proofs[..1], agent, &key), None);
}
