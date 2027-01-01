//! Round-trip interop on the shared Authority Freshness vector (Rust side).
//!
//! The companion runners in Python (tests/test_authority_state_vectors.py), the
//! TypeScript SDK, and the Go sidecar read the SAME vector and assert the SAME
//! properties, proving every language agrees byte-for-byte on the AuthorityState
//! proof and on the epoch-collapse rule.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use std::fs;

use vouch_core::authority_state::{check_epoch_literal, evaluate_authority_freshness, verify_with};
use vouch_core::data_integrity::{build_proof, BuildProofOptions};
use vouch_core::record_proof::{ProofRule, SecondProof};

/// The states here carry the Ed25519 proof alone, so each check opts out.
const ONE: ProofRule<'static> = ProofRule {
    second: SecondProof::Skipped,
    mldsa_public: None,
};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/authority-state/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read authority-state vector"))
        .expect("parse authority-state vector")
}

#[test]
fn verifies_shared_signed_credential() {
    let v = vector();
    let pub_key = STANDARD
        .decode(v["ed25519"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let result = verify_with(
        &v["signed_credential"],
        &pub_key,
        ONE,
        "2026-07-26T10:02:00Z",
        30,
    )
    .unwrap();
    assert!(
        result.is_valid(),
        "Rust must verify the shared AuthorityState credential"
    );
}

#[test]
fn reproduces_shared_proof_value() {
    let v = vector();
    let seed = STANDARD
        .decode(v["ed25519"]["seed_b64"].as_str().unwrap())
        .unwrap();
    let opts = BuildProofOptions::new(
        v["verificationMethod"].as_str().unwrap().to_string(),
        v["created"].as_str().unwrap().to_string(),
    );
    let proof = build_proof(&v["unsigned_credential"], &seed, &opts).unwrap();
    assert_eq!(
        proof["proofValue"], v["proofValue"],
        "Rust must reproduce the shared proofValue exactly"
    );
}

#[test]
fn rejects_stale_epoch_tamper() {
    let v = vector();
    let pub_key = STANDARD
        .decode(v["ed25519"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let mut tampered = v["signed_credential"].clone();
    tampered["credentialSubject"]["authorityEpoch"] = serde_json::json!(999);
    let result = verify_with(&tampered, &pub_key, ONE, "2026-07-26T10:02:00Z", 30).unwrap();
    assert!(
        !result.proof_valid,
        "Rust must reject a credential whose epoch was tampered after signing"
    );
}

#[test]
fn freshness_cases_match() {
    let v = vector();
    for case in v["freshness"]["cases"].as_array().unwrap() {
        let tier = case["tier"].as_str().unwrap();
        let live_pass_epoch = case["live_pass_epoch"].as_i64();
        let last_seen_epoch = case["last_seen_epoch"].as_i64();
        let current_status = case["current_status"].as_str();
        let live_cosign_ok = case["live_cosign_ok"].as_bool();
        let name = case["name"].as_str().unwrap();
        let result = evaluate_authority_freshness(
            tier,
            live_pass_epoch,
            last_seen_epoch,
            current_status,
            live_cosign_ok,
        );
        if case["expected_error"].as_bool() == Some(true) {
            assert!(result.is_err(), "{name} must be refused with an error");
            continue;
        }
        let verdict = result.unwrap_or_else(|e| panic!("{name}: unexpected error {e}"));
        assert_eq!(
            verdict.allow,
            case["expected_allow"].as_bool().unwrap(),
            "allow mismatch for {name}"
        );
        if let Some(expected_reason) = case.get("expected_reason").and_then(|r| r.as_str()) {
            assert_eq!(
                verdict.reason, expected_reason,
                "reason mismatch for {name}"
            );
        }
    }
}

#[test]
fn verify_cases_match() {
    let v = vector();
    let pub_key = STANDARD
        .decode(v["ed25519"]["public_key_b64"].as_str().unwrap())
        .unwrap();
    let group = &v["verify_cases"];
    let now = group["now"].as_str().unwrap();
    let skew = group["skew"].as_i64().unwrap();
    for case in group["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let text = case["credential_text"].as_str().unwrap();
        let cred: Value = serde_json::from_str(text).unwrap();
        // A refusal by error counts as not valid. The text check refuses an
        // epoch written as a float literal, which a parsed value cannot show.
        let valid = check_epoch_literal(text)
            .and_then(|_| verify_with(&cred, &pub_key, ONE, now, skew))
            .map(|r| r.is_valid())
            .unwrap_or(false);
        assert_eq!(
            valid,
            case["expected_valid"].as_bool().unwrap(),
            "verdict mismatch for {name}"
        );
    }
}

// --------------------------------------------------------------------------- //
// Authority state by reference: issuer binding, content digest, live_pass fields
// --------------------------------------------------------------------------- //

use std::collections::BTreeMap;

use serde_json::json;
use vouch_core::authority_state::{
    authority_state_digest, authority_state_digest_text, check_attached_authority_state_text_with,
    check_attached_authority_state_with, live_pass_authority, live_pass_authority_epoch,
    live_pass_authority_problem, sign_authority_state_with, trusted_authority_pins,
    verify_authority_state_bound_text_with, verify_authority_state_bound_with, AuthorityEntry,
    AuthorityKeys, BuildAuthorityStateOptions, AUTHORITY_ISSUER_UNTRUSTED,
    AUTHORITY_STATE_DIGEST_MISMATCH, AUTHORITY_STATE_MISSING, STATUS_ACTIVE,
};
use vouch_core::keys::Ed25519KeyPair;

fn trusted_from_vector(v: &Value) -> BTreeMap<String, AuthorityKeys> {
    let entries: Vec<AuthorityEntry> = v["issuer_binding_cases"]["trusted_authorities"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(did, k)| {
            (
                did.clone(),
                Some(STANDARD.decode(k.as_str().unwrap()).unwrap()),
                None,
            )
        })
        .collect();
    trusted_authority_pins(&entries).unwrap()
}

#[test]
fn issuer_binding_cases_match() {
    let v = vector();
    let group = &v["issuer_binding_cases"];
    let trusted = trusted_from_vector(&v);
    let now = group["now"].as_str().unwrap();
    let skew = group["skew"].as_i64().unwrap();
    let cases = group["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let text = case["credential_text"].as_str().unwrap();
        let got = verify_authority_state_bound_text_with(
            text,
            None,
            Some(&trusted),
            None,
            ONE,
            now,
            skew,
        )
        .unwrap()
        .is_some();
        assert_eq!(
            got,
            case["expected_valid"].as_bool().unwrap(),
            "verdict mismatch for {name}"
        );
    }
}

#[test]
fn an_empty_trusted_authority_list_is_an_error() {
    use vouch_core::authority_state::{
        check_attached_authority_state_text_with, trusted_authorities_from_json,
        EMPTY_TRUSTED_AUTHORITIES,
    };
    let v = vector();
    let group = &v["issuer_binding_cases"];
    let now = group["now"].as_str().unwrap();
    let cases = group["empty_trusted_cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        assert!(case["expected_error"].as_bool().unwrap());
        // The bindings read the list from JSON: an error, never a verdict.
        let err = trusted_authorities_from_json(&case["trusted_authorities"]).unwrap_err();
        assert!(
            err.to_string().contains(EMPTY_TRUSTED_AUTHORITIES),
            "{name}: {err}"
        );
        let text = case["credential_text"].as_str().unwrap();
        let empty = BTreeMap::new();
        assert!(
            verify_authority_state_bound_text_with(text, None, Some(&empty), None, ONE, now, 30)
                .is_err(),
            "{name}"
        );
        assert!(
            check_attached_authority_state_text_with(
                Some(text),
                &empty,
                None,
                None,
                SecondProof::Skipped,
                now,
                30
            )
            .is_err(),
            "{name}"
        );
    }
    assert!(trusted_authority_pins(&[]).is_err());
}

#[test]
fn signed_by_another_trusted_authority_fails_under_the_old_key_form_too() {
    // The old form takes the key on the caller's word; with the expected
    // issuer named, a state signed by the second authority for the first is
    // refused under the first authority's key.
    let v = vector();
    let group = &v["issuer_binding_cases"];
    let trusted = trusted_from_vector(&v);
    let case = group["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "signed_by_another_trusted_authority")
        .unwrap();
    let text = case["credential_text"].as_str().unwrap();
    let first = &trusted["did:web:treasury.example.com"].ed25519;
    let second = &trusted["did:web:audit.example.com"].ed25519;
    let now = group["now"].as_str().unwrap();
    let check = |key: &[u8], issuer: Option<&str>| {
        verify_authority_state_bound_text_with(text, Some(key), None, issuer, ONE, now, 30)
            .unwrap()
            .is_some()
    };
    assert!(!check(first, Some("did:web:treasury.example.com")));
    // The second key makes the signature valid, but the state names the first
    // authority as its issuer: expecting the second authority refuses it.
    assert!(!check(second, Some("did:web:audit.example.com")));
}

#[test]
fn digest_cases_match() {
    let v = vector();
    let cases = v["digest_cases"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let text = case["credential_text"].as_str().unwrap();
        let got = authority_state_digest_text(text);
        if case["expected_error"].as_bool() == Some(true) {
            assert!(got.is_err(), "{name} must be refused");
        } else {
            assert_eq!(
                got.unwrap(),
                case["expected_digest"].as_str().unwrap(),
                "digest mismatch for {name}"
            );
        }
    }
    // The digest of the parsed signed credential is the same value.
    assert_eq!(
        authority_state_digest(&v["signed_credential"]).unwrap(),
        cases[0]["expected_digest"].as_str().unwrap()
    );
    assert!(authority_state_digest(&json!([])).is_err());
}

#[test]
fn duplicate_keys_are_refused_at_every_depth() {
    let v = vector();
    let text = v["digest_cases"]["cases"][0]["credential_text"]
        .as_str()
        .unwrap()
        .to_string();
    // A key named twice inside credentialSubject, also when spelled with an
    // escape.
    let nested = text.replacen(
        "\"status\":\"active\"",
        "\"status\":\"active\",\"st\\u0061tus\":\"revoked\"",
        1,
    );
    assert_ne!(nested, text);
    assert!(authority_state_digest_text(&nested).is_err());
    let trusted = trusted_from_vector(&v);
    assert!(verify_authority_state_bound_text_with(
        &nested,
        None,
        Some(&trusted),
        None,
        ONE,
        "2026-07-26T10:02:00Z",
        30
    )
    .unwrap()
    .is_none());
    assert!(authority_state_digest_text("{\"a\":NaN}").is_err());
}

fn did_key_state(seed: [u8; 32], signer_seed: [u8; 32], subject: &str) -> (Value, String) {
    let did = Ed25519KeyPair::from_seed(&seed).did_key();
    let opts = BuildAuthorityStateOptions {
        issuer_did: did.clone(),
        credential_id: "urn:uuid:22222222-2222-4222-8222-222222222222".into(),
        authority_epoch: 9,
        status: STATUS_ACTIVE.into(),
        valid_from: "2026-07-26T10:00:00Z".into(),
        valid_until: "2026-07-26T10:05:00Z".into(),
        subject_did: Some(subject.into()),
    };
    let created = "2026-07-26T10:00:00Z";
    (
        sign_authority_state_with(&opts, &signer_seed, &format!("{did}#key-1"), None, created)
            .unwrap(),
        did,
    )
}

#[test]
fn a_did_key_state_verifies_only_under_its_own_key() {
    let now = "2026-07-26T10:02:00Z";
    let (own, did) = did_key_state([3u8; 32], [3u8; 32], "did:web:agent.example");
    let (forged, _) = did_key_state([3u8; 32], [4u8; 32], "did:web:agent.example");
    let other_key = Ed25519KeyPair::from_seed(&[4u8; 32]).public_key();
    let own_key = Ed25519KeyPair::from_seed(&[3u8; 32]).public_key();
    // The old verify: the key the caller passes must be the DID's own.
    assert!(verify_with(&own, &own_key, ONE, now, 30)
        .unwrap()
        .is_valid());
    assert!(!verify_with(&forged, &other_key, ONE, now, 30)
        .unwrap()
        .is_valid());
    // No key at all: a did:key issuer is read from its DID.
    let p = verify_authority_state_bound_with(&own, None, None, None, ONE, now, 30)
        .unwrap()
        .unwrap();
    assert_eq!(p.issuer_did, did);
    assert_eq!(p.subject_did, "did:web:agent.example");
    assert_eq!(p.authority_epoch, 9);
    assert!(
        verify_authority_state_bound_with(&forged, Some(&other_key), None, None, ONE, now, 30)
            .unwrap()
            .is_none()
    );
    // A trusted list of did:key DIDs takes each key from its DID; another key
    // for a did:key is refused when the list is built.
    let trusted = trusted_authority_pins(&[(did.clone(), None, None)]).unwrap();
    assert!(
        verify_authority_state_bound_with(&own, None, Some(&trusted), None, ONE, now, 30)
            .unwrap()
            .is_some()
    );
    assert!(trusted_authority_pins(&[(did.clone(), Some(other_key.to_vec()), None)]).is_err());
    assert!(trusted_authority_pins(&[("treasury".into(), Some(own_key.to_vec()), None)]).is_err());
    assert!(trusted_authority_pins(&[("did:web:x".into(), None, None)]).is_err());
    assert!(trusted_authority_pins(&[("did:web:x".into(), Some(vec![1, 2, 3]), None)]).is_err());
    // An expected issuer the state does not name is refused.
    assert!(verify_authority_state_bound_with(
        &own,
        None,
        None,
        Some("did:web:other"),
        ONE,
        now,
        30
    )
    .unwrap()
    .is_none());
    // A did:web issuer with no key and no trusted map is refused.
    let v = vector();
    assert!(verify_authority_state_bound_with(
        &v["signed_credential"],
        None,
        None,
        None,
        ONE,
        now,
        30
    )
    .unwrap()
    .is_none());
    // A bad skew is the caller's error.
    assert!(verify_authority_state_bound_with(&own, None, None, None, ONE, now, 121).is_err());
}

fn live_pass_with(fields: Value) -> Value {
    let mut subject = json!({"id": "did:web:agent.example", "decayLambda": 0.001});
    for (k, val) in fields.as_object().unwrap() {
        subject[k] = val.clone();
    }
    json!({"type": ["VerifiableCredential", "LivePass"], "credentialSubject": subject})
}

#[test]
fn live_pass_authority_fields_are_all_or_nothing() {
    let full = json!({
        "authorityStateDigest": "uEiCz45BPZlHi8r-QKCcK_ioMl9mMNbbVdY2lhmvY1s4FjA",
        "authorityEpoch": 5,
        "authorityStatus": "active",
        "authorityIssuer": "did:web:treasury.example.com",
    });
    let v = live_pass_with(full.clone());
    assert!(live_pass_authority_problem(&v["credentialSubject"]).is_none());
    let a = live_pass_authority(&v).unwrap();
    assert_eq!(a.epoch, 5);
    assert_eq!(a.issuer, "did:web:treasury.example.com");
    // A lone epoch counts as none: no problem, and no epoch.
    let lone = live_pass_with(json!({"authorityEpoch": 42}));
    assert!(live_pass_authority_problem(&lone["credentialSubject"]).is_none());
    assert!(live_pass_authority(&lone).is_none());
    assert_eq!(live_pass_authority_epoch(&lone), None);
    assert!(live_pass_authority(&live_pass_with(json!({}))).is_none());
    // Any other partial set is malformed.
    for drop in [
        "authorityStateDigest",
        "authorityEpoch",
        "authorityStatus",
        "authorityIssuer",
    ] {
        let mut part = full.clone();
        part.as_object_mut().unwrap().remove(drop);
        let pv = live_pass_with(part);
        assert_eq!(
            live_pass_authority_problem(&pv["credentialSubject"]).as_deref(),
            Some("the authority fields must be all present or all absent"),
            "{drop}"
        );
        assert!(live_pass_authority(&pv).is_none());
    }
    for name in ["authorityStateDigest", "authorityStatus", "authorityIssuer"] {
        for bad in [json!(""), json!(5), json!(null)] {
            let mut part = full.clone();
            part[name] = bad;
            let pv = live_pass_with(part);
            assert_eq!(
                live_pass_authority_problem(&pv["credentialSubject"]),
                Some(format!("{name} must be a non-empty string"))
            );
        }
    }
}

#[test]
fn attached_authority_state_reasons() {
    let v = vector();
    let trusted = trusted_from_vector(&v);
    let now = "2026-07-26T10:02:00Z";
    let group = &v["issuer_binding_cases"]["cases"];
    let text_of = |name: &str| {
        group
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()["credential_text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let good_text = text_of("own_issuer_own_key");
    let good: Value = serde_json::from_str(&good_text).unwrap();
    let digest = authority_state_digest(&good).unwrap();
    let caller = "did:web:treasury.example.com";
    let live_pass = live_pass_with(json!({
        "authorityStateDigest": digest,
        "authorityEpoch": 5,
        "authorityStatus": "active",
        "authorityIssuer": "did:web:treasury.example.com",
    }));
    let check = |state: Option<&Value>, live_pass: Option<&Value>, caller: Option<&str>| {
        check_attached_authority_state_with(
            state,
            &trusted,
            live_pass,
            caller,
            SecondProof::Skipped,
            now,
            30,
        )
        .unwrap()
    };
    let p = check(Some(&good), Some(&live_pass), Some(caller)).unwrap();
    assert_eq!(p.authority_epoch, 5);
    assert_eq!(p.status, "active");
    assert_eq!(
        check(None, Some(&live_pass), Some(caller)),
        Err(AUTHORITY_STATE_MISSING)
    );
    assert_eq!(
        check(Some(&json!([])), Some(&live_pass), Some(caller)),
        Err(AUTHORITY_STATE_MISSING)
    );
    let rogue: Value = serde_json::from_str(&text_of("untrusted_issuer")).unwrap();
    assert_eq!(
        check(Some(&rogue), Some(&live_pass), Some(caller)),
        Err(AUTHORITY_ISSUER_UNTRUSTED)
    );
    let forged: Value =
        serde_json::from_str(&text_of("signed_by_another_trusted_authority")).unwrap();
    assert_eq!(
        check(Some(&forged), Some(&live_pass), Some(caller)),
        Err(AUTHORITY_STATE_MISSING)
    );
    // Another subject than the caller.
    assert_eq!(
        check(Some(&good), Some(&live_pass), Some("did:web:someone.else")),
        Err(AUTHORITY_STATE_MISSING)
    );
    assert_eq!(
        check(Some(&good), Some(&live_pass), None),
        Err(AUTHORITY_STATE_MISSING)
    );
    // The live pass records another digest, another issuer, a lone epoch, or
    // nothing.
    let mut other = live_pass.clone();
    other["credentialSubject"]["authorityStateDigest"] =
        json!("uEiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    assert_eq!(
        check(Some(&good), Some(&other), Some(caller)),
        Err(AUTHORITY_STATE_DIGEST_MISMATCH)
    );
    let mut other = live_pass.clone();
    other["credentialSubject"]["authorityIssuer"] = json!("did:web:audit.example.com");
    assert_eq!(
        check(Some(&good), Some(&other), Some(caller)),
        Err(AUTHORITY_STATE_DIGEST_MISMATCH)
    );
    let lone = live_pass_with(json!({"authorityEpoch": 5}));
    assert_eq!(
        check(Some(&good), Some(&lone), Some(caller)),
        Err(AUTHORITY_STATE_DIGEST_MISMATCH)
    );
    assert_eq!(
        check(Some(&good), None, Some(caller)),
        Err(AUTHORITY_STATE_DIGEST_MISMATCH)
    );
    // As text: a key named twice is no state.
    let doubled = good_text[..good_text.len() - 1].to_string() + ",\"id\":\"urn:x\"}";
    assert_eq!(
        check_attached_authority_state_text_with(
            Some(&doubled),
            &trusted,
            Some(&live_pass),
            Some(caller),
            SecondProof::Skipped,
            now,
            30
        )
        .unwrap(),
        Err(AUTHORITY_STATE_MISSING)
    );
    assert!(check_attached_authority_state_text_with(
        Some(&good_text),
        &trusted,
        Some(&live_pass),
        Some(caller),
        SecondProof::Skipped,
        now,
        30
    )
    .unwrap()
    .is_ok());
    // The reason strings are the shared ones.
    assert_eq!(AUTHORITY_STATE_MISSING, "authority_state_missing");
    assert_eq!(
        AUTHORITY_STATE_DIGEST_MISMATCH,
        "authority_state_digest_mismatch"
    );
    assert_eq!(AUTHORITY_ISSUER_UNTRUSTED, "authority_issuer_untrusted");
}
