//! A JSON value the caller built itself, nested 120 levels deep, handed to a
//! public entry point of the no_std build.
//!
//! serde_json clones, compares, prints and drops values by recursion, so on a
//! microcontroller such a value could run the stack out. Every public
//! function that takes JSON refuses it first (`nesting::deep_guard!`, and the
//! source scan in `nesting.rs` checks every one has it). These tests call the
//! main entry points on a 32 KiB thread stack and check each fails closed.
#![cfg(not(feature = "std"))]

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use vouch_core::nesting::TOO_DEEP;
use vouch_core::{
    attenuation, credentials, data_integrity, decision, delegation, grant_chain, hybrid, robotics,
    status_list,
};

const NOW: &str = "2026-05-01T00:00:00Z";
const DEPTH: usize = 120;

/// An intent with a 120-level `extra` member, built without recursion.
fn deep_intent() -> Value {
    let mut inner = json!(1);
    for _ in 0..DEPTH {
        let mut m = Map::new();
        m.insert("a".into(), inner);
        inner = Value::Object(m);
    }
    let mut intent = Map::new();
    intent.insert("action".into(), json!("read"));
    intent.insert("target".into(), json!("did:web:x"));
    intent.insert("resource".into(), json!("https://x/a"));
    intent.insert("extra".into(), inner);
    Value::Object(intent)
}

/// `{"credentialSubject": {"intent": <deep>}, ...}`, built without recursion.
fn deep_credential() -> Value {
    let mut subject = Map::new();
    subject.insert("id".into(), json!("did:example:x"));
    subject.insert("intent".into(), deep_intent());
    let mut cred = Map::new();
    cred.insert("issuer".into(), json!("did:example:x"));
    cred.insert("validFrom".into(), json!("2026-01-01T00:00:00Z"));
    cred.insert("credentialSubject".into(), Value::Object(subject));
    Value::Object(cred)
}

/// `{name: value}` without recursion.
fn wrap(name: &str, value: Value) -> Value {
    let mut m = Map::new();
    m.insert(name.into(), value);
    Value::Object(m)
}

/// Run `call` on a 32 KiB stack and hand back its answer as text. The deep
/// values are left undropped: dropping recurses (serde_json), and the point
/// here is what the core does with them.
fn on_small_stack<F>(call: F) -> String
where
    F: FnOnce() -> String + Send + 'static,
{
    std::thread::Builder::new()
        .stack_size(32 * 1024)
        .spawn(call)
        .unwrap()
        .join()
        .unwrap()
}

fn refused(answer: &str) {
    assert!(answer.contains(TOO_DEEP), "{answer}");
}

#[test]
fn decide_json() {
    refused(&on_small_stack(|| {
        let req = wrap("credential", deep_credential());
        let out = format!("{:?}", decision::decide_json(&req));
        std::mem::forget(req);
        out
    }));
}

#[test]
fn decide_json_with_clock() {
    refused(&on_small_stack(|| {
        let req = wrap("credential", deep_credential());
        let clock = vouch_core::did_webvh::LogClock::At(0);
        let out = format!("{:?}", decision::decide_json_with_clock(&req, clock));
        std::mem::forget(req);
        out
    }));
}

#[test]
fn check_grant_chain() {
    refused(&on_small_stack(|| {
        let (cred, intent) = (deep_credential(), deep_intent());
        let out = format!(
            "{:?}",
            grant_chain::check_grant_chain(std::slice::from_ref(&cred), &intent)
        );
        std::mem::forget((cred, intent));
        out
    }));
}

#[test]
fn grant_chain_and_capability_and_digest() {
    refused(&on_small_stack(|| {
        let cred = deep_credential();
        let out = format!(
            "{:?} {:?} {:?}",
            grant_chain::grant_chain(&cred, &cred).map(|v| v.len()),
            grant_chain::chain_capability(std::slice::from_ref(&cred), true).is_ok(),
            grant_chain::grant_digest(&cred)
        );
        std::mem::forget(cred);
        assert_eq!(out.matches(TOO_DEEP).count(), 2, "{out}");
        out
    }));
}

#[test]
fn non_expansion() {
    let answer = on_small_stack(|| {
        let link = wrap("intent", deep_intent());
        let out = format!("{:?}", attenuation::non_expansion(&link, &link));
        std::mem::forget(link);
        out
    });
    assert_eq!(answer, "Err(Action)");
}

#[test]
fn first_broader_step_and_malformed_dimension() {
    let answer = on_small_stack(|| {
        let link = wrap("intent", deep_intent());
        let out = format!(
            "{:?} {:?}",
            attenuation::first_broader_step(std::slice::from_ref(&link)),
            attenuation::malformed_dimension(&link)
        );
        std::mem::forget(link);
        out
    });
    assert_eq!(answer, "Err(Action) Some(Action)");
}

#[test]
fn validate_chain() {
    refused(&on_small_stack(|| {
        let link = wrap("intent", deep_intent());
        let budget = attenuation::VerifierBudget::default();
        let out = format!(
            "{:?}",
            attenuation::validate_chain(std::slice::from_ref(&link), None, &[], &budget, NOW, 30)
        );
        std::mem::forget(link);
        out
    }));
}

#[test]
fn chain_budget_exceeded_and_rules_json() {
    refused(&on_small_stack(|| {
        let chain = Value::Array(vec![deep_credential()]);
        let req = wrap("chain", deep_credential());
        let out = format!(
            "{:?} {:?}",
            attenuation::chain_budget_exceeded(&chain, Some(4)),
            attenuation::rules_json(&req)
        );
        std::mem::forget((chain, req));
        out
    }));
}

#[test]
fn inherit_effective_capability_and_json_equal() {
    let answer = on_small_stack(|| {
        let link = wrap("intent", deep_intent());
        let out = format!(
            "{} {} {}",
            attenuation::inherit(&link, &link),
            attenuation::effective_capability(&link, true),
            attenuation::json_equal(&link, &link)
        );
        std::mem::forget(link);
        out
    });
    assert_eq!(answer, "null null false");
}

#[test]
fn credential_and_proof_verifiers() {
    refused(&on_small_stack(|| {
        let cred = deep_credential();
        let out = format!(
            "{:?} {:?} {:?} {:?}",
            credentials::verify(&cred, &[0u8; 32], NOW, 30).map(|r| r.proof_valid),
            data_integrity::verify_proof(&cred, &[0u8; 32]),
            hybrid::verify_dual(&cred, &[0u8; 32], &[0u8; 1312]),
            vouch_core::authority_state::verify(&cred, &[0u8; 32], NOW, 30).map(|r| r.proof_valid)
        );
        std::mem::forget(cred);
        assert_eq!(out.matches(TOO_DEEP).count(), 4, "{out}");
        out
    }));
}

#[test]
fn delegation_chain_and_status_check() {
    refused(&on_small_stack(|| {
        let cred = deep_credential();
        let out = format!(
            "{:?} {:?}",
            delegation::verify_delegation_chain(&cred, NOW, 30, &BTreeMap::new(), None),
            status_list::check_credential_status(&cred, &Map::new(), None, None, NOW, 30)
                .map(|s| s.ok)
        );
        std::mem::forget(cred);
        assert_eq!(out.matches(TOO_DEEP).count(), 2, "{out}");
        out
    }));
}

#[test]
fn robot_command_scope() {
    let answer = on_small_stack(|| {
        let scope = wrap("maxForceN", deep_intent());
        let action = robotics::PhysicalAction {
            force_n: Some(1.0),
            speed_mps: None,
            near_humans: false,
            zone: None,
            time_hm: None,
        };
        let result = robotics::check_physical_action(&scope, &action);
        let out = format!("{} {:?}", result.ok, result.reasons);
        std::mem::forget(scope);
        out
    });
    assert!(answer.starts_with("false "), "{answer}");
    refused(&answer);
}

// ---------------------------------------------------------------------------
// Typed entry points, batches and digests. The inputs are built on the test's
// own stack, and only the call runs on the 32 KiB thread.
// ---------------------------------------------------------------------------

/// Run `call` on a 32 KiB stack, borrowing what the test built.
fn call_on_small_stack<'a, F>(call: F) -> String
where
    F: FnOnce() -> String + Send + 'a,
{
    call_on_stack(32 * 1024, call)
}

/// Run `call` on a stack of `bytes`, borrowing what the test built.
fn call_on_stack<'a, F>(bytes: usize, call: F) -> String
where
    F: FnOnce() -> String + Send + 'a,
{
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(bytes)
            .spawn_scoped(s, call)
            .unwrap()
            .join()
            .unwrap()
    })
}

#[test]
fn decide_and_fetch_plan_on_a_typed_input() {
    let input = decision::DecisionInput::new(deep_credential(), NOW);
    let answer = call_on_small_stack(|| {
        format!(
            "{:?} {:?}",
            decision::decide(&input).map(|d| d.valid),
            decision::fetch_plan(&input, decision::FetchPhase::Documents).map(|_| ())
        )
    });
    std::mem::forget(input);
    assert_eq!(answer.matches(TOO_DEEP).count(), 2, "{answer}");
}

#[test]
fn issue_request_functions() {
    let base = json!({"issuer": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "intent": {"action": "read", "target": "did:web:x", "resource": "https://x/a"},
        "now": NOW});
    let mut req = vouch_core::issuance::issue_request_from_json(base.as_object().unwrap()).unwrap();
    req.intent = deep_intent();
    let answer = call_on_small_stack(|| {
        format!(
            "{:?} {:?} {:?}",
            vouch_core::issuance::prepare_credential(&req).is_ok(),
            vouch_core::issuance::issue_credential(&req, &[7u8; 32]).map(|_| ()),
            vouch_core::issuance::prepare_signing(&req).map(|_| ())
        )
    });
    std::mem::forget(req);
    assert!(answer.starts_with("false "), "{answer}");
    assert_eq!(answer.matches(TOO_DEEP).count(), 2, "{answer}");
}

#[test]
fn credential_and_link_builders() {
    let pair = vouch_core::keys::Ed25519KeyPair::from_seed(&[7u8; 32]);
    let did = pair.did_key();
    let opts = credentials::BuildCredentialOptions {
        issuer_did: did.clone(),
        credential_id: "urn:uuid:1".into(),
        intent: deep_intent(),
        valid_from: NOW.into(),
        valid_until: "2026-05-01T00:05:00Z".into(),
        reputation_score: None,
        delegation_chain: None,
        credential_status: None,
    };
    let proof = data_integrity::BuildProofOptions::new(format!("{did}#key-1"), NOW);
    let link = delegation::DelegationLinkInput {
        issuer: did.clone(),
        subject: did.clone(),
        intent: deep_intent(),
        valid_from: None,
        valid_until: None,
        parent_proof_value: None,
    };
    let answer = call_on_small_stack(|| {
        format!(
            "{:?} {}",
            credentials::sign_vouch_credential(&opts, &pair.seed(), &proof).map(|_| ()),
            delegation::build_delegation_link(&link)
        )
    });
    std::mem::forget((opts, link));
    refused(&answer);
    assert!(answer.ends_with(" null"), "{answer}");
}

#[test]
fn robotics_builders_refuse_deep_fields() {
    let seed = [7u8; 32];
    let did = vouch_core::keys::Ed25519KeyPair::from_seed(&seed).did_key();
    let provenance = robotics::BuildProvenance {
        issuer_did: did.clone(),
        robot_did: did.clone(),
        model_name: "m".into(),
        weights_hash: "w".into(),
        safety_policy: "p".into(),
        config: Some(deep_intent()),
        version: None,
        supersedes: None,
        valid_from: NOW.into(),
        valid_until: None,
    };
    let mint = robotics::MintRobotIdentity {
        robot_did: did.clone(),
        make: "a".into(),
        model: "b".into(),
        serial: "c".into(),
        owner: None,
        root_kind: "tpm".into(),
        root_public_multibase: "z".into(),
        attestation: vec![1],
        lifecycle: Some(deep_intent()),
        valid_from: NOW.into(),
        valid_until: None,
    };
    let answer = call_on_small_stack(|| {
        format!(
            "{:?} {:?}",
            robotics::build_provenance_attestation(&seed, &provenance).map(|_| ()),
            robotics::mint_robot_identity(&seed, &mint).map(|_| ())
        )
    });
    std::mem::forget((provenance, mint));
    assert_eq!(answer.matches(TOO_DEEP).count(), 2, "{answer}");
}

/// The digest helpers hash the JCS form, which needs no deep stack, so a deep
/// value gets its true digest (never an empty one) on a small stack.
#[test]
fn digests_of_deep_values_are_real() {
    use sha2::{Digest, Sha256};
    let value = deep_intent();
    let want_hex: String = Sha256::digest(vouch_core::jcs::canonicalize(&value))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let answer = call_on_small_stack(|| {
        let config = robotics::config_hash(&value);
        let report = robotics::report_digest(&value);
        let integrity = vouch_core::robotics_dtn::integrity_attestation_hash(&value);
        format!("{config} {report} {integrity}")
    });
    std::mem::forget(value);
    let parts: Vec<&str> = answer.split(' ').collect();
    assert!(
        parts.iter().all(|d| d.len() > 40 && *d == parts[0]),
        "{answer}"
    );
    // multibase base64url of the SHA-256: decode and compare.
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let raw = URL_SAFE_NO_PAD
        .decode(parts[0].trim_start_matches('u'))
        .unwrap();
    let got_hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    assert!(got_hex.ends_with(&want_hex), "{got_hex} vs {want_hex}");
}

/// One deep credential in a batch is skipped on its own; the others still
/// count. (Before, the whole batch came back empty, which dropped negative
/// evidence such as a quarantine vote.)
#[test]
fn a_deep_element_is_skipped_alone_in_a_batch() {
    let seed = [9u8; 32];
    let did = vouch_core::keys::Ed25519KeyPair::from_seed(&seed).did_key();
    let good = robotics::build_killswitch_credential(
        &seed,
        &robotics::BuildKillswitch {
            issuer_did: did.clone(),
            target: "did:web:robot.example".into(),
            reason: "x".into(),
            command: None,
            scope: None,
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: None,
        },
    )
    .unwrap();
    let mut deep = good.clone();
    deep["credentialSubject"]
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), deep_intent());
    let batch = vec![deep, good];
    let now = vouch_core::time::parse_protocol_time_ns(NOW).unwrap();
    let mut fleet_good = deep_credential();
    fleet_good["issuer"] = json!(did.clone());
    fleet_good["id"] = json!("urn:uuid:9");
    let shallow = json!({"issuer": "did:example:shallow", "id": "urn:uuid:shallow"});
    let fleet_batch = vec![fleet_good, shallow];
    // Verifying the good credential needs more than 32 KiB in this debug
    // build; 256 KiB is still far less than walking the deep one would take.
    let answer = call_on_stack(256 * 1024, || {
        let pairs = vouch_core::robotics_verify::collect_verified(
            &batch,
            vouch_core::robotics_verify::Keys::Pinned(&did),
            robotics::KILLSWITCH_TYPE,
            now,
            vouch_core::robotics_verify::Window::FromRequired,
            None,
            None,
        );
        let n = pairs.len();
        let candidates = vouch_core::fleet::revocation_candidates(&fleet_batch);
        format!("{n} {candidates:?}")
    });
    std::mem::forget((batch, fleet_batch));
    assert_eq!(
        answer, "1 [\"did:example:shallow\", \"urn:uuid:shallow\"]",
        "the shallow element still counts"
    );
}
