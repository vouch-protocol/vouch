//! A registration made through the Rust SDK is signed at the real time, so a
//! past `opens_at` never shortens its objection window.

#![cfg(feature = "sdk")]

use std::time::{Duration, SystemTime};

use serde_json::{json, Value};
use vouch_core::sdk::*;

#[test]
fn a_past_opening_still_gives_a_full_window() {
    let operator = AgentIdentity::create().unwrap();
    let key =
        Value::from(vouch_core::multikey::encode_ed25519_public(&operator.public_key()).unwrap());
    let now = SystemTime::now();
    let week_ago = now - Duration::from_secs(7 * 86_400);
    let configuration = json!({"model": "m-1"});
    let registration = register_step(
        &operator,
        "step-1",
        &configuration,
        &json!({"evaluations": ["bio"]}),
        86_400,
        &["did:web:auditor.example"],
        &RegisterStepOptions::default(),
        Some(week_ago),
    )
    .unwrap();
    let created = registration["proof"]["created"].as_str().unwrap();
    let opens_at = registration["credentialSubject"]["challengeWindow"]["opensAt"]
        .as_str()
        .unwrap();
    assert!(created > opens_at, "{created} {opens_at}");

    let execution = issue_execution(
        &operator,
        &registration,
        &IssueExecutionOptions::default(),
        None,
    )
    .unwrap();
    let options = DecideStepAdmissionOptions {
        allow_asserted_ordering: Some(true),
        ..Default::default()
    };
    let decision = decide_step_admission(
        &execution,
        &registration,
        &configuration,
        &key,
        now,
        &options,
    )
    .unwrap();
    assert_eq!(decision["admitted"], false, "{decision}");
    assert_eq!(
        decision["reason"], "challenge_window_not_elapsed",
        "{decision}"
    );
}
