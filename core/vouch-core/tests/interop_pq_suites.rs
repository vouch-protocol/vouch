//! The post-quantum suite vectors, checked by the Rust core:
//!
//!   test-vectors/slhdsa128-jcs-2024/vector.json   SLH-DSA-SHA2-128s
//!       signatures, Multikeys, credentials, and the W3C draft's own vector
//!   test-vectors/proof-set/all-suites.json        a proof set of all three
//!       proofs
//!   test-vectors/require-suites/vector.json       the requireSuites setting
//!
//! The core wrote these files (examples/gen_pq_vectors.rs); this test reads
//! them back the way every other language's runner does.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::Value;
use std::fs;

use vouch_core::decision::{decide_json, MISSING_MLDSA44_KEY};
use vouch_core::{data_integrity, hybrid, multikey, slh};

fn load(rel: &str) -> Value {
    let path = format!("{}/../../test-vectors/{rel}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
        .unwrap()
}

fn b64(v: &Value) -> Vec<u8> {
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}

/// Run one decision case: the verdict and reason, or the named error.
fn check(name: &str, request: &Value, expect: &Value) {
    match (
        decide_json(request),
        expect.get("error").and_then(Value::as_str),
    ) {
        (Ok(answer), None) => {
            assert_eq!(answer["valid"], expect["valid"], "{name}: {answer}");
            assert_eq!(answer["reason"], expect["reason"], "{name}");
        }
        (Err(e), Some(kind)) => {
            let missing = e.to_string().contains(MISSING_MLDSA44_KEY);
            assert_eq!(missing, kind == "missing_mldsa44_key", "{name}: {e}");
        }
        (answer, _) => panic!("{name}: unexpected answer {answer:?}, want {expect}"),
    }
}

#[test]
#[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
fn slhdsa128_signature_cases() {
    let v = load("slhdsa128-jcs-2024/vector.json");
    assert_eq!(v["cryptosuite"], hybrid::SLHDSA128_CRYPTOSUITE_ID);
    assert_eq!(v["sizes"]["publicKey"], slh::SLHDSA128_PUBLIC_LEN);
    assert_eq!(v["sizes"]["secretKey"], slh::SLHDSA128_SECRET_LEN);
    assert_eq!(v["sizes"]["signature"], slh::SLHDSA128_SIG_LEN);
    let cases = v["signatureCases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let (key, msg, sig) = (
            b64(&c["publicKey_b64"]),
            b64(&c["message_b64"]),
            b64(&c["signature_b64"]),
        );
        // The typed call errors on a wrong length; the JSON entry point says
        // "not valid". Neither ever says valid.
        let typed = slh::verify(&key, &msg, &sig).unwrap_or(false);
        assert_eq!(typed, c["valid"], "{name}");
        let answer = slh::verify_json(&serde_json::json!({
            "publicKey": c["publicKey_b64"], "message": c["message_b64"], "signature": c["signature_b64"],
        }))
        .unwrap();
        assert_eq!(answer["valid"], c["valid"], "{name} (JSON)");
    }

    // The saved key pair: the secret key makes the public key, signs, and
    // its deterministic signature is the one in the vector.
    let pair = slh::SlhDsa128KeyPair::from_secret(&b64(&v["keys"]["secretKey_b64"])).unwrap();
    assert_eq!(pair.public_key().to_vec(), b64(&v["keys"]["publicKey_b64"]));
    let first = &cases[0];
    assert_eq!(first["name"], "valid, deterministic");
    assert_eq!(
        pair.sign_deterministic(&b64(&first["message_b64"]))
            .unwrap(),
        b64(&first["signature_b64"])
    );
    let fresh = pair.sign(b"a new message").unwrap();
    assert!(slh::verify(&pair.public_key(), b"a new message", &fresh).unwrap());
    assert_eq!(
        multikey::encode_slhdsa128_public(&pair.public_key()).unwrap(),
        v["keys"]["publicKeyMultibase"].as_str().unwrap()
    );
}

#[test]
fn slhdsa128_multikey_cases() {
    let v = load("slhdsa128-jcs-2024/vector.json");
    let key = b64(&v["keys"]["publicKey_b64"]);
    for c in v["multikeyCases"].as_array().unwrap() {
        let decoded = multikey::decode(c["multikey"].as_str().unwrap());
        let ok = decoded
            .as_ref()
            .is_ok_and(|d| d.algorithm == multikey::SLHDSA128 && d.raw_key == key);
        assert_eq!(ok, c["valid"], "{}", c["name"]);
        // Nothing but the key itself decodes at all.
        assert_eq!(
            decoded.is_ok(),
            c["valid"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn slhdsa128_credential_cases() {
    let v = load("slhdsa128-jcs-2024/vector.json");
    let cases = v["credentialCases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        check(c["name"].as_str().unwrap(), &c["request"], &c["expect"]);
    }
}

#[test]
fn the_w3c_draft_vector_verifies() {
    // The draft's own signed credential, unchanged: its key decodes as the
    // Multikey the draft gives, and its signature verifies over hashData.
    let v = load("slhdsa128-jcs-2024/vector.json");
    let draft = &v["w3cDraftVector"];
    let decoded = multikey::decode(draft["publicKeyMultibase"].as_str().unwrap()).unwrap();
    assert_eq!(decoded.algorithm, multikey::SLHDSA128);
    assert_eq!(
        hex::encode(&decoded.raw_key),
        draft["publicKeyHex"].as_str().unwrap()
    );
    let signed = &draft["signedCredential"];
    assert_eq!(
        signed["proof"]["cryptosuite"],
        hybrid::SLHDSA128_CRYPTOSUITE_ID
    );
    let mut base = signed.clone();
    base.as_object_mut().unwrap().remove("proof");
    let mut proof = signed["proof"].as_object().unwrap().clone();
    let value = proof.remove("proofValue").unwrap();
    let sig = hybrid::decode_slhdsa128_proof_value(value.as_str().unwrap()).unwrap();
    let input = data_integrity::hash_data(&base, &proof).unwrap();
    assert!(slh::verify(&decoded.raw_key, &input, &sig).unwrap());
    let mut other = input;
    other[0] ^= 1;
    assert!(!slh::verify(&decoded.raw_key, &other, &sig).unwrap());
}

#[test]
fn proof_set_of_all_three_suites() {
    let v = load("proof-set/all-suites.json");
    let credential = &v["credential"];
    let suites: Vec<&str> = hybrid::proof_suites(credential)
        .iter()
        .map(|s| s.id())
        .collect();
    assert_eq!(
        suites,
        [
            hybrid::EDDSA_CRYPTOSUITE_ID,
            hybrid::MLDSA44_CRYPTOSUITE_ID,
            hybrid::SLHDSA128_CRYPTOSUITE_ID
        ]
    );
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for c in cases {
        check(c["name"].as_str().unwrap(), &c["request"], &c["expect"]);
    }

    // The set primitive with raw keys.
    let key = |name: &str| multikey::decode(v[name].as_str().unwrap()).unwrap().raw_key;
    let (ed, ml, slh_key) = (
        key("publicKey"),
        key("mldsa44PublicKey"),
        key("slhdsa128PublicKey"),
    );
    assert!(hybrid::verify_set(credential, &ed, Some(&ml), Some(&slh_key)).unwrap());
    assert!(!hybrid::verify_set(credential, &ed, Some(&ml), None).unwrap());
    assert!(!hybrid::verify_set(credential, &ed, None, Some(&slh_key)).unwrap());
    // The two-key call has no SLH-DSA key, so it cannot accept this set.
    assert!(!hybrid::verify_dual(credential, &ed, &ml).unwrap());
    // A grant check that was not asked for post-quantum checks the members
    // whose key it has.
    assert!(hybrid::verify_set_known_keys(credential, &ed, Some(&ml), None).unwrap());

    // The set cases: arrays that are and are not a proof set.
    let set_cases = v["setCases"].as_array().unwrap();
    assert!(set_cases.len() >= 20);
    let own = credential["proof"].as_array().unwrap();
    for c in set_cases {
        let name = c["name"].as_str().unwrap();
        let members: Vec<Value> = c["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                own.iter()
                    .find(|p| p["cryptosuite"] == *m)
                    .cloned()
                    .unwrap_or_else(|| v["extraProofs"][m.as_str().unwrap()].clone())
            })
            .collect();
        let mut candidate = credential.clone();
        candidate["proof"] = Value::Array(members);
        let has = |suite: &str| c["keys"].as_array().unwrap().iter().any(|k| k == suite);
        let got = hybrid::verify_set(
            &candidate,
            &ed,
            has(hybrid::MLDSA44_CRYPTOSUITE_ID).then_some(&ml[..]),
            has(hybrid::SLHDSA128_CRYPTOSUITE_ID).then_some(&slh_key[..]),
        )
        .unwrap();
        assert_eq!(got, c["valid"], "{name}");
        assert_eq!(
            hybrid::verify_dual(&candidate, &ed, &ml).unwrap(),
            c["dual"],
            "{name} (dual helper)"
        );
        // The lenient form for grants never accepts what the strict one
        // refuses for its shape.
        if !got && has(hybrid::MLDSA44_CRYPTOSUITE_ID) && has(hybrid::SLHDSA128_CRYPTOSUITE_ID) {
            assert!(
                !hybrid::verify_set_known_keys(&candidate, &ed, Some(&ml), Some(&slh_key)).unwrap(),
                "{name} (known keys)"
            );
        }
    }
}

#[test]
fn require_suites_cases() {
    let v = load("require-suites/vector.json");
    assert_eq!(v["reason"], hybrid::REASON_REQUIRED_SUITE_MISSING);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 30);
    for c in cases {
        let mut request = c["request"].clone();
        request["credential"] = v["credentials"][c["credential"].as_str().unwrap()].clone();
        assert!(request["credential"].is_object(), "{}", c["name"]);
        check(c["name"].as_str().unwrap(), &request, &c["expect"]);
    }
}
