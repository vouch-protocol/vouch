//! Post-quantum by default (5.0): a new identity signs an Ed25519 proof and
//! an ML-DSA proof, and a verifier refuses a credential without a
//! post-quantum proof unless it opts out. These are the attacks on that
//! default: proofs stripped, swapped, re-labelled at another level, signed
//! with another key, tampered with, the old composite suite, keys in the
//! retired base58btc spelling, and ML-DSA-87 while the W3C draft does not
//! define it.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::decision::decide_json;
use vouch_core::identity::rules_json;
use vouch_core::multikey;

const NOW: &str = "2026-12-28T12:00:00Z";

fn create(suites: Option<Value>) -> Value {
    let mut request = json!({"fn": "create"});
    if let Some(s) = suites {
        request["postQuantumSuites"] = s;
    }
    rules_json(&request).unwrap()["keys"].clone()
}

fn sign_request(keys: &Value, post_quantum: Option<Value>, resource: &str) -> Value {
    let mut request = json!({
        "fn": "sign",
        "keys": keys,
        "now": NOW,
        "sign": {"action": "read", "target": "crm", "resource": resource},
    });
    if let Some(pq) = post_quantum {
        request["postQuantum"] = pq;
    }
    request
}

fn sign(keys: &Value, post_quantum: Option<Value>) -> Value {
    rules_json(&sign_request(keys, post_quantum, "customers/7")).unwrap()["credential"].clone()
}

fn raw(keys: &Value, name: &str) -> Vec<u8> {
    STANDARD.decode(keys[name].as_str().unwrap()).unwrap()
}

fn ed_multikey(keys: &Value) -> String {
    multikey::encode_ed25519_public(&raw(keys, "ed25519PublicKey")).unwrap()
}

fn ml_multikey(keys: &Value) -> String {
    multikey::encode_mldsa_public(&raw(keys, "mldsaPublicKey")).unwrap()
}

/// The verdict of the default verifier, with the issuer's keys pinned:
/// its Ed25519 key, and its ML-DSA key when `ml` is given.
fn decide(credential: &Value, keys: &Value, ml: Option<String>, extra: Value) -> (bool, String) {
    let did = keys["did"].as_str().unwrap();
    let mut request = json!({
        "credential": credential.to_string(),
        "now": NOW,
        "trustedKeys": {did: ed_multikey(keys)},
        "requireTrustedIssuer": true,
    });
    if let Some(ml) = ml {
        request["mldsaKeys"] = json!({did: ml});
    }
    for (k, v) in extra.as_object().unwrap() {
        request[k] = v.clone();
    }
    let answer = decide_json(&request).unwrap();
    (
        answer["valid"] == true,
        answer["reason"].as_str().unwrap_or("").to_string(),
    )
}

fn opt_out() -> Value {
    json!({"requirePostQuantum": false})
}

fn proofs(credential: &Value) -> Vec<Value> {
    credential["proof"].as_array().unwrap().clone()
}

fn with_proof(credential: &Value, proof: Value) -> Value {
    let mut c = credential.clone();
    c["proof"] = proof;
    c
}

fn suite_of(proof: &Value) -> &str {
    proof["cryptosuite"].as_str().unwrap()
}

#[test]
fn a_new_identity_signs_both_proofs_by_default() {
    let keys = create(None);
    assert_eq!(
        raw(&keys, "mldsaPublicKey").len(),
        1312,
        "ML-DSA-44 by default"
    );
    let credential = sign(&keys, None);
    let suites: Vec<String> = proofs(&credential)
        .iter()
        .map(|p| suite_of(p).to_string())
        .collect();
    assert_eq!(suites, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    assert!(decide(&credential, &keys, Some(ml_multikey(&keys)), json!({})).0);
    // An Ed25519-only credential when asked for one.
    let classical = sign(&keys, Some(json!(false)));
    assert_eq!(classical["proof"]["cryptosuite"], "eddsa-jcs-2022");
}

#[test]
fn an_identity_without_a_post_quantum_key_refuses_to_sign_by_default() {
    let keys = create(Some(json!([])));
    assert!(keys.get("mldsaPublicKey").is_none());
    let err = rules_json(&sign_request(&keys, None, "customers/7"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("holds no post-quantum key"), "{err}");
    assert!(rules_json(&sign_request(&keys, Some(json!(false)), "customers/7")).is_ok());
}

#[test]
fn an_ed25519_only_credential_is_refused_by_default_and_taken_on_opt_out() {
    let keys = create(None);
    let classical = sign(&keys, Some(json!(false)));
    // No ML-DSA key known: refused by default, accepted on opt-out.
    assert!(!decide(&classical, &keys, None, json!({})).0);
    assert!(decide(&classical, &keys, None, opt_out()).0);
    // ML-DSA key known: refused even on opt-out (the known key wins).
    assert!(!decide(&classical, &keys, Some(ml_multikey(&keys)), opt_out()).0);
}

#[test]
fn a_stripped_ml_dsa_proof_is_refused() {
    let keys = create(None);
    let credential = sign(&keys, None);
    let ed_only: Vec<Value> = proofs(&credential)
        .into_iter()
        .filter(|p| suite_of(p) == "eddsa-jcs-2022")
        .collect();
    for stripped in [
        with_proof(&credential, json!(ed_only)),
        with_proof(&credential, ed_only[0].clone()),
    ] {
        assert!(!decide(&stripped, &keys, Some(ml_multikey(&keys)), json!({})).0);
        assert!(!decide(&stripped, &keys, Some(ml_multikey(&keys)), opt_out()).0);
        assert!(!decide(&stripped, &keys, None, json!({})).0);
    }
}

#[test]
fn a_stripped_ed25519_proof_is_refused() {
    let keys = create(None);
    let credential = sign(&keys, None);
    let ml_only: Vec<Value> = proofs(&credential)
        .into_iter()
        .filter(|p| suite_of(p) != "eddsa-jcs-2022")
        .collect();
    for stripped in [
        with_proof(&credential, json!(ml_only)),
        with_proof(&credential, ml_only[0].clone()),
    ] {
        for extra in [json!({}), opt_out()] {
            assert!(!decide(&stripped, &keys, Some(ml_multikey(&keys)), extra).0);
        }
    }
}

#[test]
fn proofs_swapped_between_two_credentials_are_refused() {
    let keys = create(None);
    let one = sign(&keys, None);
    let two = rules_json(&sign_request(&keys, None, "customers/8")).unwrap()["credential"].clone();
    let (p1, p2) = (proofs(&one), proofs(&two));
    let mixed = with_proof(&one, json!([p1[0], p2[1]]));
    let mixed_other = with_proof(&one, json!([p2[0], p1[1]]));
    for c in [mixed, mixed_other] {
        assert!(!decide(&c, &keys, Some(ml_multikey(&keys)), json!({})).0);
    }
    // Both proofs of the other credential on this one's body.
    assert!(
        !decide(
            &with_proof(&one, json!(p2)),
            &keys,
            Some(ml_multikey(&keys)),
            json!({})
        )
        .0
    );
}

#[test]
fn a_wrong_ml_dsa_key_is_refused() {
    let keys = create(None);
    let other = create(None);
    let credential = sign(&keys, None);
    assert!(!decide(&credential, &keys, Some(ml_multikey(&other)), json!({})).0);
    assert!(!decide(&credential, &keys, Some(ml_multikey(&other)), opt_out()).0);
    // A key of another level is not this issuer's key either.
    let other65 = create(Some(json!(["mldsa65-jcs-2024"])));
    assert!(!decide(&credential, &keys, Some(ml_multikey(&other65)), json!({})).0);
}

#[test]
fn a_tampered_byte_is_refused() {
    let keys = create(None);
    let credential = sign(&keys, None);
    let ml = Some(ml_multikey(&keys));
    let mut body = credential.clone();
    body["credentialSubject"]["intent"]["resource"] = json!("customers/9");
    assert!(!decide(&body, &keys, ml.clone(), json!({})).0);
    for index in 0..2 {
        let mut c = credential.clone();
        let pv = c["proof"][index]["proofValue"]
            .as_str()
            .unwrap()
            .to_string();
        // Change one character in the middle of the signature.
        let mid = pv.len() / 2;
        let swap = if &pv[mid..mid + 1] == "A" { "B" } else { "A" };
        c["proof"][index]["proofValue"] =
            json!(format!("{}{}{}", &pv[..mid], swap, &pv[mid + 1..]));
        assert!(!decide(&c, &keys, ml.clone(), json!({})).0, "proof {index}");
        assert!(!decide(&c, &keys, ml.clone(), opt_out()).0, "proof {index}");
    }
}

#[test]
fn the_old_composite_suite_is_refused() {
    let keys = create(None);
    let credential = sign(&keys, None);
    let mut composite = proofs(&credential)[1].clone();
    composite["cryptosuite"] = json!("hybrid-eddsa-mldsa44-jcs-2026");
    for proof in [
        composite.clone(),
        json!([proofs(&credential)[0], composite]),
    ] {
        for extra in [json!({}), opt_out()] {
            let c = with_proof(&credential, proof.clone());
            assert!(!decide(&c, &keys, Some(ml_multikey(&keys)), extra).0);
        }
    }
}

#[test]
fn ml_dsa_65_signs_and_verifies_and_never_passes_for_another_level() {
    let keys = create(Some(json!(["mldsa65-jcs-2024"])));
    assert_eq!(raw(&keys, "mldsaPublicKey").len(), 1952);
    let credential = sign(&keys, None);
    assert_eq!(suite_of(&proofs(&credential)[1]), "mldsa65-jcs-2024");
    let ml = Some(ml_multikey(&keys));
    assert!(decide(&credential, &keys, ml.clone(), json!({})).0);
    // The ML-DSA-65 proof re-labelled as ML-DSA-44 (and the other way):
    // the suite's level must be the key's level.
    let mut relabelled = credential.clone();
    relabelled["proof"][1]["cryptosuite"] = json!("mldsa44-jcs-2024");
    assert!(!decide(&relabelled, &keys, ml.clone(), json!({})).0);
    let keys44 = create(None);
    let c44 = sign(&keys44, None);
    let mut up = c44.clone();
    up["proof"][1]["cryptosuite"] = json!("mldsa65-jcs-2024");
    assert!(!decide(&up, &keys44, Some(ml_multikey(&keys44)), json!({})).0);
    // A verifier that names ML-DSA-65 refuses an ML-DSA-44 credential.
    let want65 = json!({"requireSuites": ["mldsa65-jcs-2024"]});
    assert!(!decide(&c44, &keys44, Some(ml_multikey(&keys44)), want65.clone()).0);
    assert!(decide(&credential, &keys, ml, want65).0);
}

#[test]
fn one_identity_holds_one_ml_dsa_level() {
    let err = rules_json(&json!({"fn": "create",
        "postQuantumSuites": ["mldsa44-jcs-2024", "mldsa65-jcs-2024"]}))
    .unwrap_err()
    .to_string();
    assert!(err.contains("one ML-DSA suite"), "{err}");
    let keys = create(None);
    let err = rules_json(&json!({"fn": "addKey", "keys": keys, "suite": "mldsa65-jcs-2024"}))
        .unwrap_err()
        .to_string();
    assert!(err.contains("already holds an ML-DSA key"), "{err}");
    let err = rules_json(&sign_request(&keys, Some(json!(["mldsa65-jcs-2024"])), "x"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("cannot sign with mldsa65-jcs-2024"), "{err}");
}

#[test]
fn a_base58_ml_dsa_key_is_refused_in_plain_words() {
    let keys = create(None);
    let mut bytes = multikey::mldsa_pub_prefix(vouch_core::pq::MlDsaLevel::L44).to_vec();
    bytes.extend_from_slice(&raw(&keys, "mldsaPublicKey"));
    let z = format!("z{}", bs58::encode(bytes).into_string());
    let err = multikey::decode(&z).unwrap_err().to_string();
    assert!(err.contains("now written in base64url"), "{err}");
    // A verifier handed the old spelling has no key: the proof is refused.
    let credential = sign(&keys, None);
    assert!(!decide(&credential, &keys, Some(z), json!({})).0);
    assert!(ml_multikey(&keys).starts_with('u'));
}

#[cfg(not(feature = "mldsa87-draft"))]
#[test]
fn ml_dsa_87_is_refused_until_the_draft_defines_it() {
    let reason = vouch_core::hybrid::REASON_SUITE_NOT_DEFINED;
    let err = rules_json(&json!({"fn": "create", "postQuantumSuites": ["mldsa87-jcs-2024"]}))
        .unwrap_err()
        .to_string();
    assert!(err.contains(reason), "{err}");
    let keys = create(None);
    let c = sign(&keys, None);
    let mut relabelled = c.clone();
    relabelled["proof"][1]["cryptosuite"] = json!("mldsa87-jcs-2024");
    assert!(!decide(&relabelled, &keys, Some(ml_multikey(&keys)), json!({})).0);
    let request = json!({
        "credential": c.to_string(),
        "now": NOW,
        "trustedKeys": {keys["did"].as_str().unwrap(): ed_multikey(&keys)},
        "requireSuites": ["mldsa87-jcs-2024"],
    });
    let refused = match decide_json(&request) {
        Err(e) => e.to_string().contains(reason),
        Ok(answer) => answer["valid"] == false,
    };
    assert!(refused);
}

#[cfg(feature = "mldsa87-draft")]
#[test]
fn ml_dsa_87_signs_and_verifies_with_the_draft_feature() {
    let keys = create(Some(json!(["mldsa87-jcs-2024"])));
    assert_eq!(raw(&keys, "mldsaPublicKey").len(), 2592);
    let credential = sign(&keys, None);
    assert_eq!(suite_of(&proofs(&credential)[1]), "mldsa87-jcs-2024");
    let ml = Some(ml_multikey(&keys));
    assert!(decide(&credential, &keys, ml.clone(), json!({})).0);
    let mut down = credential.clone();
    down["proof"][1]["cryptosuite"] = json!("mldsa65-jcs-2024");
    assert!(!decide(&down, &keys, ml.clone(), json!({})).0);
    let cnsa = json!({"requireSuites": ["mldsa87-jcs-2024"]});
    assert!(decide(&credential, &keys, ml, cnsa.clone()).0);
    let keys44 = create(None);
    assert!(
        !decide(
            &sign(&keys44, None),
            &keys44,
            Some(ml_multikey(&keys44)),
            cnsa
        )
        .0
    );
}
