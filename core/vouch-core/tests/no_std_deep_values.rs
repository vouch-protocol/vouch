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
