//! The shared justification vector: a justification is accepted only for the
//! action it names, when signing and when verifying.

use serde_json::Value;
use std::fs;

use vouch_core::pq::MlDsaKeyPair;
use vouch_core::reasoning::{
    check_reasoned_action, check_reasoned_action_with, sign_reasoned_action, verify_justification,
    ReasonedActionRule, SignReasonedActionOptions,
};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/justification/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read justification vector"))
        .expect("parse justification vector")
}

fn bytes(v: &Value) -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(v.as_str().unwrap()).unwrap()
}

#[test]
#[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
fn signing_takes_only_a_justification_for_the_same_action() {
    let v = vector();
    let (seed, key) = (bytes(&v["seed_b64"]), bytes(&v["public_key_b64"]));
    let mldsa_public = bytes(&v["mldsa_public_key_b64"]);
    let mldsa =
        MlDsaKeyPair::from_bytes(&bytes(&v["mldsa_secret_key_b64"]), &mldsa_public).unwrap();
    let rule = ReasonedActionRule {
        mldsa_public: Some(&mldsa_public),
        ..Default::default()
    };
    let text = |name: &str| v[name].as_str().unwrap();
    for case in v["sign"].as_array().unwrap() {
        let name = &case["name"];
        let signed = sign_reasoned_action(
            &seed,
            Some(&mldsa),
            text("did"),
            text("verification_method"),
            &case["intent"],
            &case["justification"],
            text("signed_at"),
            "urn:uuid:1",
            &SignReasonedActionOptions::new(),
        );
        match case["expected_reason"].as_str() {
            None => {
                let credential = signed.unwrap();
                let checked =
                    check_reasoned_action_with(&credential, &key, None, false, None, rule);
                assert_eq!(checked.unwrap(), None, "{name}");
                // Without the ML-DSA key the default check refuses it.
                assert!(check_reasoned_action(&credential, &key, None, false).is_some());
                assert_eq!(
                    credential["credentialSubject"]["justification"]["commitment"]["digest"],
                    case["expected_digest"],
                    "{name}"
                );
            }
            Some(reason) => {
                let error = signed.unwrap_err().to_string();
                assert!(error.contains(reason), "{name}: {error}");
            }
        }
    }
}

#[test]
fn verifying_takes_only_a_justification_for_the_same_action() {
    let v = vector();
    let key = bytes(&v["public_key_b64"]);
    let mldsa_public = bytes(&v["mldsa_public_key_b64"]);
    let rule = ReasonedActionRule {
        mldsa_public: Some(&mldsa_public),
        ..Default::default()
    };
    for case in v["verify"].as_array().unwrap() {
        let name = &case["name"];
        let expected = case["expected_reason"].as_str();
        // The signatures are good in every case.
        let check =
            check_reasoned_action_with(&case["credential"], &key, None, false, None, rule).unwrap();
        if expected == Some("missing_commitment") {
            assert_eq!(check.as_deref(), expected, "{name}");
        } else {
            assert_eq!(check, None, "{name}");
        }
        let (ok, reason) = verify_justification(
            &case["justification"],
            &case["credential"]["credentialSubject"],
            |reference| case["records"].get(reference).cloned(),
        );
        assert_eq!(reason.as_deref(), expected, "{name}");
        assert_eq!(ok, expected.is_none(), "{name}");
    }
}
