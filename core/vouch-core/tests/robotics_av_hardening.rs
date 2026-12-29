//! Attacks on a vehicle's wear history, chain of custody and geoscoped grants:
//! a history cut short, a former owner presenting a chain that stops at
//! itself, a stale or replayed head, and a place-bound grant with no end.

use serde_json::{json, Value};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::robotics as r;
use vouch_core::robotics_dtn as dtn;
use vouch_core::robotics_verify::Keys;

const NOW: &str = "2026-06-01T12:00:00Z";

fn pair(seed: u8) -> ([u8; 32], Ed25519KeyPair) {
    let s = [seed; 32];
    (s, Ed25519KeyPair::from_seed(&s))
}

fn wear(
    seed: &[u8; 32],
    did: &str,
    level: f64,
    prev: Option<String>,
    at: &str,
    ch: Option<&str>,
) -> Value {
    r::build_wear_attestation(
        seed,
        &r::BuildWearAttestation {
            robot_did: did.into(),
            wear_level: level,
            metrics: None,
            prev_proof: prev,
            attested_at: Some(at.into()),
            valid_from: at.into(),
            valid_until: None,
            challenge: ch.map(String::from),
        },
    )
    .unwrap()
}

fn proof_value(c: &Value) -> String {
    c["proof"]["proofValue"].as_str().unwrap().to_string()
}

fn wear_history(seed: &[u8; 32], did: &str) -> Vec<Value> {
    let w1 = wear(seed, did, 0.1, None, "2026-01-01T00:00:00Z", None);
    let w2 = wear(
        seed,
        did,
        0.4,
        Some(proof_value(&w1)),
        "2026-03-01T00:00:00Z",
        None,
    );
    let w3 = wear(
        seed,
        did,
        0.7,
        Some(proof_value(&w2)),
        "2026-06-01T08:00:00Z",
        None,
    );
    vec![w1, w2, w3]
}

#[test]
fn wear_history_whole_and_fresh_verifies() {
    let (seed, kp) = pair(71);
    let did = kp.did_key();
    let h = wear_history(&seed, &did);
    let latest = r::verify_wear_chain(&h, Keys::Pinned(&did), NOW, &Default::default())
        .unwrap()
        .expect("a whole, fresh history verifies");
    assert_eq!(latest["wearLevel"].as_f64(), Some(0.7));
}

#[test]
fn wear_history_cut_at_the_end_is_refused() {
    let (seed, kp) = pair(72);
    let did = kp.did_key();
    let h = wear_history(&seed, &did);
    // The seller drops the newest, highest reading.
    let cut = &h[..2];
    assert!(
        r::verify_wear_chain(cut, Keys::Pinned(&did), NOW, &Default::default())
            .unwrap()
            .is_none()
    );
}

#[test]
fn wear_history_cut_at_the_start_is_refused() {
    let (seed, kp) = pair(73);
    let did = kp.did_key();
    let h = wear_history(&seed, &did);
    assert!(
        r::verify_wear_chain(&h[1..], Keys::Pinned(&did), NOW, &Default::default())
            .unwrap()
            .is_none()
    );
    // Continuing from a proof the verifier already holds is accepted.
    let from = proof_value(&h[0]);
    let check = r::WearChainCheck {
        from_proof: Some(&from),
        ..Default::default()
    };
    assert!(
        r::verify_wear_chain(&h[1..], Keys::Pinned(&did), NOW, &check)
            .unwrap()
            .is_some()
    );
    // And a wrong starting proof is refused.
    let wrong = proof_value(&h[1]);
    let check = r::WearChainCheck {
        from_proof: Some(&wrong),
        ..Default::default()
    };
    assert!(
        r::verify_wear_chain(&h[1..], Keys::Pinned(&did), NOW, &check)
            .unwrap()
            .is_none()
    );
}

#[test]
fn wear_reading_from_the_future_or_bad_max_age_is_refused() {
    let (seed, kp) = pair(74);
    let did = kp.did_key();
    // Dated ahead of now: refused.
    let w = wear(&seed, &did, 0.2, None, "2026-06-02T12:00:00Z", None);
    assert!(
        r::verify_wear_chain(&[w], Keys::Pinned(&did), NOW, &Default::default())
            .unwrap()
            .is_none()
    );
    let w = wear(&seed, &did, 0.2, None, "2026-06-01T11:00:00Z", None);
    let zero = r::WearChainCheck {
        max_age_seconds: Some(0),
        ..Default::default()
    };
    assert!(r::verify_wear_chain(&[w], Keys::Pinned(&did), NOW, &zero)
        .unwrap()
        .is_none());
}

#[test]
fn wear_challenge_must_match() {
    let (seed, kp) = pair(75);
    let did = kp.did_key();
    let w = wear(
        &seed,
        &did,
        0.2,
        None,
        "2026-06-01T11:59:00Z",
        Some("buyer-nonce-1"),
    );
    let ok = r::WearChainCheck {
        challenge: Some("buyer-nonce-1"),
        ..Default::default()
    };
    let other = r::WearChainCheck {
        challenge: Some("buyer-nonce-2"),
        ..Default::default()
    };
    assert!(
        r::verify_wear_chain(std::slice::from_ref(&w), Keys::Pinned(&did), NOW, &ok)
            .unwrap()
            .is_some()
    );
    assert!(r::verify_wear_chain(&[w], Keys::Pinned(&did), NOW, &other)
        .unwrap()
        .is_none());
    // A reading made without the challenge doesn't satisfy one.
    let plain = wear(&seed, &did, 0.2, None, "2026-06-01T11:59:00Z", None);
    assert!(r::verify_wear_chain(&[plain], Keys::Pinned(&did), NOW, &ok)
        .unwrap()
        .is_none());
}

struct Sale {
    car_seed: [u8; 32],
    car: String,
    fleet: String,
    lessor: String,
    buyer: String,
    t1: Value,
    t2: Value,
    keys: Vec<r::OwnerKey>,
}

fn transfer(
    seed: &[u8; 32],
    from: &str,
    robot: &str,
    to: &str,
    id: &str,
    prev: Option<&str>,
    at: &str,
) -> Value {
    r::build_ownership_transfer(
        seed,
        &r::BuildOwnershipTransfer {
            issuer_did: from.into(),
            robot_did: robot.into(),
            to_owner: to.into(),
            from_owner: None,
            prev_transfer_id: prev.map(String::from),
            credential_id: id.into(),
            valid_from: at.into(),
        },
    )
    .unwrap()
}

fn sale() -> Sale {
    let (car_seed, car_kp) = pair(81);
    let (fs, fk) = pair(82);
    let (ls, lk) = pair(83);
    let (_, bk) = pair(84);
    let car = car_kp.did_key();
    let (fleet, lessor, buyer) = (fk.did_key(), lk.did_key(), bk.did_key());
    let t1 = transfer(
        &fs,
        &fleet,
        &car,
        &lessor,
        "urn:uuid:t1",
        None,
        "2026-02-01T00:00:00Z",
    );
    let t2 = transfer(
        &ls,
        &lessor,
        &car,
        &buyer,
        "urn:uuid:t2",
        Some("urn:uuid:t1"),
        "2026-05-01T00:00:00Z",
    );
    Sale {
        car_seed,
        car,
        fleet,
        lessor,
        buyer,
        t1,
        t2,
        keys: vec![],
    }
}

fn head(s: &Sale, owner: &str, head_id: Option<&str>, at: &str, ch: Option<&str>) -> Value {
    r::build_custody_head(
        &s.car_seed,
        &r::BuildCustodyHead {
            robot_did: s.car.clone(),
            owner: owner.into(),
            head_transfer_id: head_id.map(String::from),
            attested_at: at.into(),
            challenge: ch.map(String::from),
        },
    )
    .unwrap()
}

fn custody(s: &Sale, transfers: &[Value], check: &r::CustodyCheck<'_>) -> r::CustodyResult {
    r::verify_custody_chain(transfers, &s.keys, &s.car, Some(&s.fleet), NOW, check).unwrap()
}

#[test]
fn current_owner_needs_the_cars_head() {
    let s = sale();
    let chain = [s.t1.clone(), s.t2.clone()];
    // No head and no history-only request: refused.
    assert!(!custody(&s, &chain, &Default::default()).ok);
    // History only: the links verify, and nobody is named current.
    let hist = custody(
        &s,
        &chain,
        &r::CustodyCheck {
            history_only: true,
            ..Default::default()
        },
    );
    assert!(hist.ok);
    assert_eq!(hist.last_owner.as_deref(), Some(s.buyer.as_str()));
    assert_eq!(hist.current_owner, None);
    // With the car's fresh head: the buyer is the current owner.
    let h = head(
        &s,
        &s.buyer,
        Some("urn:uuid:t2"),
        "2026-06-01T11:00:00Z",
        None,
    );
    let res = custody(
        &s,
        &chain,
        &r::CustodyCheck {
            head: Some(&h),
            ..Default::default()
        },
    );
    assert!(res.ok);
    assert_eq!(res.current_owner.as_deref(), Some(s.buyer.as_str()));
}

#[test]
fn former_owner_cannot_present_a_chain_cut_at_itself() {
    let s = sale();
    // The lessor shows only t1 and an old head from when it held the car.
    let old = head(
        &s,
        &s.lessor,
        Some("urn:uuid:t1"),
        "2026-04-01T00:00:00Z",
        None,
    );
    let res = custody(
        &s,
        std::slice::from_ref(&s.t1),
        &r::CustodyCheck {
            head: Some(&old),
            ..Default::default()
        },
    );
    assert!(!res.ok, "a stale head is refused");
    // The car's current head names t2, so it can't vouch for the cut chain.
    let now_head = head(
        &s,
        &s.buyer,
        Some("urn:uuid:t2"),
        "2026-06-01T11:00:00Z",
        None,
    );
    let res = custody(
        &s,
        std::slice::from_ref(&s.t1),
        &r::CustodyCheck {
            head: Some(&now_head),
            ..Default::default()
        },
    );
    assert!(!res.ok);
}

#[test]
fn head_must_be_the_cars_and_match_the_end() {
    let s = sale();
    let chain = [s.t1.clone(), s.t2.clone()];
    // Right car, wrong owner named.
    let h = head(
        &s,
        &s.lessor,
        Some("urn:uuid:t2"),
        "2026-06-01T11:00:00Z",
        None,
    );
    assert!(
        !custody(
            &s,
            &chain,
            &r::CustodyCheck {
                head: Some(&h),
                ..Default::default()
            }
        )
        .ok
    );
    // Right owner, wrong transfer id.
    let h = head(
        &s,
        &s.buyer,
        Some("urn:uuid:t1"),
        "2026-06-01T11:00:00Z",
        None,
    );
    assert!(
        !custody(
            &s,
            &chain,
            &r::CustodyCheck {
                head: Some(&h),
                ..Default::default()
            }
        )
        .ok
    );
    // Signed by someone other than the car.
    let (other_seed, other) = pair(90);
    let forged = r::build_custody_head(
        &other_seed,
        &r::BuildCustodyHead {
            robot_did: other.did_key(),
            owner: s.buyer.clone(),
            head_transfer_id: Some("urn:uuid:t2".into()),
            attested_at: "2026-06-01T11:00:00Z".into(),
            challenge: None,
        },
    )
    .unwrap();
    assert!(
        !custody(
            &s,
            &chain,
            &r::CustodyCheck {
                head: Some(&forged),
                ..Default::default()
            }
        )
        .ok
    );
    // A tampered head.
    let mut h = head(
        &s,
        &s.buyer,
        Some("urn:uuid:t2"),
        "2026-06-01T11:00:00Z",
        None,
    );
    h["credentialSubject"]["owner"] = json!(s.lessor);
    assert!(
        !custody(
            &s,
            &chain,
            &r::CustodyCheck {
                head: Some(&h),
                ..Default::default()
            }
        )
        .ok
    );
}

#[test]
fn head_challenge_must_match() {
    let s = sale();
    let chain = [s.t1.clone(), s.t2.clone()];
    let h = head(
        &s,
        &s.buyer,
        Some("urn:uuid:t2"),
        "2026-06-01T11:59:00Z",
        Some("n-1"),
    );
    let ok = r::CustodyCheck {
        head: Some(&h),
        challenge: Some("n-1"),
        ..Default::default()
    };
    let bad = r::CustodyCheck {
        head: Some(&h),
        challenge: Some("n-2"),
        ..Default::default()
    };
    assert!(custody(&s, &chain, &ok).ok);
    assert!(!custody(&s, &chain, &bad).ok);
}

#[test]
fn no_transfers_yet_head_names_the_origin() {
    let s = sale();
    let h = head(&s, &s.fleet, None, "2026-06-01T11:00:00Z", None);
    let res = custody(
        &s,
        &[],
        &r::CustodyCheck {
            head: Some(&h),
            ..Default::default()
        },
    );
    assert!(res.ok);
    assert_eq!(res.current_owner.as_deref(), Some(s.fleet.as_str()));
}

#[test]
fn geoscoped_grant_needs_an_end() {
    let (seed, kp) = pair(95);
    let did = kp.did_key();
    let region = json!({"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0});
    // The builder refuses a grant with no end, or one that ends before it starts.
    for until in ["", "2026-06-01T00:00:00Z"] {
        assert!(dtn::build_geoscoped_grant(
            &seed,
            &did,
            "did:web:car",
            "g",
            &region,
            None,
            None,
            "2026-06-01T00:00:00Z",
            until
        )
        .is_err());
    }
    let g = dtn::build_geoscoped_grant(
        &seed,
        &did,
        "did:web:car",
        "g",
        &region,
        None,
        None,
        "2026-06-01T00:00:00Z",
        "2026-06-01T18:00:00Z",
    )
    .unwrap();
    assert!(
        dtn::verify_geoscoped_grant(&g, Keys::Pinned(&did), None, NOW)
            .unwrap()
            .is_some()
    );
    // Expired.
    assert!(
        dtn::verify_geoscoped_grant(&g, Keys::Pinned(&did), None, "2026-06-02T00:00:00Z")
            .unwrap()
            .is_none()
    );
    // A grant signed without validUntil (as before 4.3) is refused.
    let mut bare = g.clone();
    bare.as_object_mut().unwrap().remove("validUntil");
    bare.as_object_mut().unwrap().remove("proof");
    let opts = vouch_core::data_integrity::BuildProofOptions::new(
        vouch_core::verification_method::ed25519_method(&did),
        "2026-06-01T00:00:00Z",
    );
    let resigned = vouch_core::data_integrity::sign(&bare, &seed, &opts).unwrap();
    assert!(
        dtn::verify_geoscoped_grant(&resigned, Keys::Pinned(&did), None, NOW)
            .unwrap()
            .is_none()
    );
}
