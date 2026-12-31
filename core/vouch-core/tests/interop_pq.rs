//! Post-quantum interop: can the Rust FIPS-204 core verify an ML-DSA-44
//! signature produced by the SDK's `@noble/post-quantum`?
//!
//! The shared vector carries the v1.6.x composite proofValue =
//! base58btc(ed25519_sig(64) || mldsa44_sig(2420)) over the SHA-256 digest of
//! the JCS-canonical credential (with unsigned proof). We split out the ML-DSA
//! signature and verify it against the vector's ML-DSA public key. Success
//! proves cross-library ML-DSA verification interop (the property that matters,
//! since ML-DSA signing is randomized and not byte-reproducible).
//!
//! The credential itself is a refusal vector: its signatures are valid, and
//! every verifier refuses it because the composite proof is no longer read.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{Map, Value};
use std::fs;

use vouch_core::data_integrity::legacy_proof_digest;
use vouch_core::hybrid;
use vouch_core::pq;

const ED25519_SIG_LEN: usize = 64;

fn hybrid_vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/hybrid-eddsa-mldsa44/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read hybrid vector"))
        .expect("parse hybrid vector")
}

#[test]
fn verifies_noble_mldsa_signature() {
    let v = hybrid_vector();
    let mldsa_pub = STANDARD
        .decode(v["mldsa"]["public_key_b64"].as_str().unwrap())
        .unwrap();

    let sc = &v["signed_credential"];
    let mut unsigned: Map<String, Value> = sc["proof"].as_object().unwrap().clone();
    unsigned.remove("proofValue");
    let mut cred = sc.clone();
    cred.as_object_mut().unwrap().remove("proof");
    // The shared vector is the v1.6.x composite, signed over the pre-alignment
    // digest, so the ML-DSA signature verifies against that digest.
    let digest = legacy_proof_digest(&cred, &unsigned).unwrap();

    let proof_value = sc["proof"]["proofValue"].as_str().unwrap();
    let combined = bs58::decode(&proof_value[1..]).into_vec().unwrap();
    assert_eq!(combined.len(), ED25519_SIG_LEN + pq::MLDSA44_SIG_LEN);
    let mldsa_sig = &combined[ED25519_SIG_LEN..];

    assert!(
        pq::verify(pq::MlDsaLevel::L44, &mldsa_pub, &digest, mldsa_sig).unwrap(),
        "Rust FIPS-204 must verify the SDK's @noble ML-DSA-44 signature"
    );
}

#[test]
fn imports_shared_keypair_and_signs() {
    // Load the vector's real ML-DSA secret/public key, sign, and self-verify,
    // confirming the key import path works on standard FIPS 204 key bytes.
    let v = hybrid_vector();
    let pk = STANDARD
        .decode(v["mldsa"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let sk = STANDARD
        .decode(v["mldsa"]["secret_key_b64"].as_str().unwrap())
        .unwrap();
    let kp = pq::MlDsaKeyPair::from_bytes(&sk, &pk).unwrap();
    assert_eq!(kp.public_key().to_vec(), pk);
    // Signing is hedged with fresh randomness, which only the std build has.
    if cfg!(feature = "std") {
        let sig = kp.sign(b"interop").unwrap();
        assert!(pq::verify(kp.level(), &kp.public_key(), b"interop", &sig).unwrap());
    }
}

#[test]
fn every_verifier_refuses_the_composite_credential() {
    // The shared refusal vector: a composite credential whose two signatures
    // are valid (checked above for ML-DSA-44) is refused by every verifier,
    // with or without the ML-DSA-44 key. One proof object is an
    // eddsa-jcs-2022 proof or it is refused.
    let v = hybrid_vector();
    assert_eq!(v["expected"]["valid"], false);
    let reason = v["expected"]["reason"].as_str().unwrap();
    assert_eq!(reason, hybrid::REASON_UNSUPPORTED_CRYPTOSUITE);
    let ed_pub = STANDARD
        .decode(v["ed25519"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let ml_pub = STANDARD
        .decode(v["mldsa"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let cred = &v["signed_credential"];
    let now = v["now"].as_str().unwrap();

    // The credential verifier with keys.
    let opts = vouch_core::delegation::ChainOptions::default();
    let (with_key, _) =
        vouch_core::credentials::verify_with_keys(cred, &ed_pub, Some(&ml_pub), now, 30, &opts)
            .unwrap();
    assert!(!with_key.proof_valid && with_key.time_valid);
    let (without, _) =
        vouch_core::credentials::verify_with_keys(cred, &ed_pub, None, now, 30, &opts).unwrap();
    assert!(!without.proof_valid && without.time_valid);

    // The verifier's decision, which gives the reason.
    let ed_mk = vouch_core::multikey::encode_ed25519_public(&ed_pub).unwrap();
    let ml_mk = vouch_core::multikey::encode_mldsa_public(&ml_pub).unwrap();
    for keys in [
        serde_json::json!({"publicKey": ed_mk, "mldsaPublicKey": ml_mk}),
        serde_json::json!({"publicKey": ed_mk}),
    ] {
        let mut request = keys;
        request["credential"] = cred.clone();
        request["now"] = serde_json::json!(now);
        request["checkStatus"] = serde_json::json!(false);
        let answer = vouch_core::decision::decide_json(&request).unwrap();
        assert_eq!(answer["valid"], false);
        assert_eq!(answer["reason"], reason);
    }

    // The proof set primitives and the robot credential verify.
    assert!(hybrid::verify_dual(cred, &ed_pub, &ml_pub).is_err());
    assert!(hybrid::verify_set(cred, &ed_pub, Some(&ml_pub), None).is_err());
    assert!(!vouch_core::robotics::is_pq(cred));
    assert!(!vouch_core::robotics::verify_pq(cred, &ed_pub, &ml_pub).unwrap());
}
