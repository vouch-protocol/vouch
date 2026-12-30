//! Round-2 hardening of the robotics core and its JSON facade (the surface WASM,
//! UniFFI, the C ABI and every wrapper call). The interop vectors cover most
//! findings; these cover the ones the vectors cannot reach: the facade's empty
//! key, the lease re-check, the ACCEPT session bound and conformance binding.

use vouch_core::collections::HashSet;

use serde_json::{json, Value};

use vouch_core::data_integrity::{sign, BuildProofOptions};
use vouch_core::keys::{ed25519_to_did_key, Ed25519KeyPair};
use vouch_core::robotics as r;
use vouch_core::robotics_json as rj;
use vouch_core::robotics_verify::Keys;

const NOW: &str = "2026-01-01T00:02:00Z";
const ROBOT: &str = "did:web:robot.example.com";

/// A freshly minted did:key: the attacker.
fn did_key(seed: u8) -> ([u8; 32], String) {
    let s = [seed; 32];
    let pk = Ed25519KeyPair::from_seed(&s).public_key().to_vec();
    (s, ed25519_to_did_key(&pk).unwrap())
}

fn killswitch(seed: &[u8], did: &str) -> Value {
    r::build_killswitch_credential(
        seed,
        &r::BuildKillswitch {
            issuer_did: did.into(),
            target: ROBOT.into(),
            reason: "x".into(),
            command: None,
            scope: None,
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: None,
        },
    )
    .unwrap()
}

/// The opt-out: these credentials are signed with the Ed25519 key alone.
const CLASSICAL: Option<&str> = Some(r#"{"requirePostQuantum": false}"#);

#[test]
fn facade_empty_key_never_trusts_a_did_key_authority() {
    let (seed, did) = did_key(0x41);
    let ks = killswitch(&seed, &did).to_string();
    // The WASM repro: roboticsVerifyKillswitch(cred, '') used to return the subject.
    let got = rj::verify_killswitch_credential(&ks, &[], None, None, NOW, CLASSICAL).unwrap();
    assert_eq!(got, "null");
    // Naming the DID next to an empty key does not make it trusted either.
    let got = rj::verify_killswitch_credential(&ks, &[], None, Some(&did), NOW, CLASSICAL).unwrap();
    assert_eq!(got, "null");
    // Only the trusted-authority list can name it.
    let trusted = json!([did]).to_string();
    let got =
        rj::verify_killswitch_credential(&ks, &[], Some(&trusted), None, NOW, CLASSICAL).unwrap();
    assert_ne!(got, "null");
}

#[test]
fn facade_empty_key_access_grant_and_lease_are_refused() {
    let (seed, did) = did_key(0x42);
    let grant = r::build_access_grant(
        &seed,
        &r::BuildAccessGrant {
            operator_did: did.clone(),
            robot_did: ROBOT.into(),
            resource: "door".into(),
            operations: vec!["open".into()],
            zone: None,
            granted_at: "2026-01-01T00:00:00Z".into(),
            valid_until: Some("2026-01-01T01:00:00Z".into()),
        },
    )
    .unwrap();
    let req = json!({"grant": grant, "now": NOW}).to_string();
    assert_eq!(
        rj::verify_access_grant(&req, &[], NOW, CLASSICAL).unwrap(),
        "null"
    );
    let req = json!({"grant": grant, "now": NOW, "trustedOperators": [did]}).to_string();
    assert_ne!(
        rj::verify_access_grant(&req, &[], NOW, CLASSICAL).unwrap(),
        "null"
    );

    let lease = r::build_delegation_lease(
        &seed,
        &r::BuildDelegationLease {
            issuer_did: did,
            robot_did: ROBOT.into(),
            lease_id: "L".into(),
            scope: json!({"maxForceN": 5000.0}),
            parent_lease_id: None,
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: "2026-01-01T01:00:00Z".into(),
        },
    )
    .unwrap();
    assert_eq!(
        rj::verify_delegation_lease(&lease.to_string(), &[], NOW, None, None, ROBOT, CLASSICAL)
            .unwrap(),
        "null"
    );
}

#[test]
fn keyless_core_verifiers_need_a_pin_or_a_trusted_set() {
    let (seed, did) = did_key(0x43);
    let ks = killswitch(&seed, &did);
    assert!(
        r::verify_killswitch_credential(&ks, Keys::Embedded, None, NOW)
            .unwrap()
            .is_none()
    );
    let empty: HashSet<String> = HashSet::new();
    assert!(
        r::verify_killswitch_credential(&ks, Keys::Embedded, Some(&empty), NOW)
            .unwrap()
            .is_none()
    );
    let named: HashSet<String> = [did.clone()].into_iter().collect();
    assert!(
        r::verify_killswitch_credential(&ks, Keys::Embedded, Some(&named), NOW)
            .unwrap()
            .is_some()
    );
}

#[test]
fn lease_permits_refuses_a_redated_copy() {
    let seed = [0x44u8; 32];
    let pk = Ed25519KeyPair::from_seed(&seed).public_key().to_vec();
    let issuer = "did:web:op.example.com";
    let lease = r::build_delegation_lease(
        &seed,
        &r::BuildDelegationLease {
            issuer_did: issuer.into(),
            robot_did: ROBOT.into(),
            lease_id: "L".into(),
            scope: json!({"maxForceN": 50.0}),
            parent_lease_id: None,
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: "2026-01-01T00:10:00Z".into(),
        },
    )
    .unwrap();
    let subject = lease["credentialSubject"].clone();
    let act = r::PhysicalAction {
        force_n: Some(10.0),
        ..Default::default()
    };
    let keys = Keys::One(issuer, &pk);
    assert!(r::lease_permits(&subject, &act, Some(&lease), keys, None, NOW).unwrap());
    let mut fake = lease.clone();
    fake["validUntil"] = json!("2099-01-01T00:00:00Z");
    let later = "2026-02-01T00:00:00Z";
    assert!(!r::lease_permits(&subject, &act, Some(&fake), keys, None, later).unwrap());
    // and through the facade, which now needs the key too
    let p =
        json!({"subject": subject, "action": {"forceN": 10.0}, "credential": fake, "now": later});
    assert!(!rj::lease_permits(&p.to_string(), NOW, CLASSICAL).unwrap());
}

#[test]
fn accept_needs_issued_at_and_a_bounded_session() {
    let (a_seed, b_seed) = ([0x45u8; 32], [0x46u8; 32]);
    let a = Ed25519KeyPair::from_seed(&a_seed);
    let b = Ed25519KeyPair::from_seed(&b_seed);
    let (a_did, b_did) = ("did:web:a.example.com", "did:web:b.example.com");
    let hello = r::build_hello(
        &a_seed,
        &r::BuildHello {
            from_did: a_did.into(),
            proposed_scope: vec!["move".into()],
            nonce: "n1".into(),
            peer_did: Some(b_did.into()),
            issued_at: "2026-01-01T00:00:00Z".into(),
        },
    )
    .unwrap();
    let policy = r::TrustPolicy::new(["a.example.com".to_string()], false);
    let accept = r::build_accept(
        &b_seed,
        &hello,
        Keys::One(a_did, &a.public_key()),
        &policy,
        &r::BuildAccept {
            from_did: b_did.into(),
            offered_scope: vec!["move".into()],
            session_id: "urn:uuid:s".into(),
            valid_until: "2026-01-01T00:05:00Z".into(),
            created: "2026-01-01T00:00:01Z".into(),
        },
    )
    .unwrap();
    let b_pub = b.public_key();
    let bk = Keys::One(b_did, &b_pub);
    let at = "2026-01-01T00:00:02Z";
    assert!(r::verify_accept(&accept, bk, &hello, None, None, at)
        .unwrap()
        .is_some());
    let resign = |mut v: Value| {
        v.as_object_mut().unwrap().remove("proof");
        let opts = BuildProofOptions::new(format!("{b_did}#key-1"), "2026-01-01T00:00:01Z");
        sign(&v, &b_seed, &opts).unwrap()
    };
    let mut no_issued = accept.clone();
    no_issued.as_object_mut().unwrap().remove("issuedAt");
    assert!(
        r::verify_accept(&resign(no_issued), bk, &hello, None, None, at)
            .unwrap()
            .is_none()
    );
    let mut endless = accept.clone();
    endless["validUntil"] = json!("2099-01-01T00:00:00Z");
    assert!(
        r::verify_accept(&resign(endless), bk, &hello, None, None, at)
            .unwrap()
            .is_none()
    );
}

#[test]
fn conformance_report_is_bound_to_one_robot() {
    let other = json!({
        "type": ["VerifiableCredential", "RobotSafetyRecordCredential"],
        "credentialSubject": {"id": "did:web:other.example.com", "totalEvents": 1, "logHead": "u"},
    });
    let anyone = r::check_conformance(std::slice::from_ref(&other), "ul-3300").unwrap();
    let mine =
        r::check_conformance_for(std::slice::from_ref(&other), "ul-3300", Some(ROBOT)).unwrap();
    assert!(mine["satisfiedCount"].as_i64() < anyone["satisfiedCount"].as_i64());
    assert_eq!(mine["robotDid"], json!(ROBOT));
    let via = rj::check_conformance(
        &json!({"credentials": [other], "robotDid": ROBOT}).to_string(),
        "ul-3300",
    )
    .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&via).unwrap(), mine);
}
