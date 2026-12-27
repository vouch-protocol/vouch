//! What an agent's heartbeat timer does about a vitals service's answer
//! (`agentStep` `answer`), as the reference's timer does: a broken chain, a
//! frozen agent or a chain head this agent never signed starts nothing; a
//! lapse starts a new session; a session the service cannot place follows
//! its head only when it named no predecessor.
#![cfg(feature = "std")]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use vouch_core::heartbeat::rules_json;
use vouch_core::keys::Ed25519KeyPair;

const SEED: [u8; 32] = [7; 32];
const VITALS: &str = "did:web:vitals.example.com";

fn sid(n: u32) -> String {
    format!("urn:uuid:00000000-0000-4000-8000-{n:012x}")
}

fn key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_slice(&SEED).unwrap()
}

fn multikey() -> String {
    vouch_core::multikey::encode_ed25519_public(&key().public_key()).unwrap()
}

fn did() -> String {
    format!("did:key:{}", multikey())
}

fn start(session: &str, predecessor: Option<&str>) -> Value {
    let mut request = json!({
        "fn": "agentStart", "did": did(), "publicKey": multikey(),
        "sessionId": session, "audience": VITALS,
    });
    match predecessor {
        Some("genesis") => request["predecessor"] = json!("genesis"),
        Some(p) => request["predecessor"] = json!({"session": p}),
        None => {}
    }
    rules_json(&request).unwrap()["agent"].clone()
}

fn step(agent: &Value, event: Value) -> Value {
    rules_json(&json!({"fn": "agentStep", "agent": agent, "event": event})).unwrap()
}

/// The agent after it built and signed its next heartbeat, and that heartbeat.
fn beat(agent: &Value) -> (Value, Value) {
    let secret = vouch_core::canary::new_secret().unwrap().to_string();
    let commitment = vouch_core::canary::commitment(&secret).unwrap();
    let out = step(agent, json!({"type": "build", "now": "2026-03-01T12:00:00Z", "commitment": commitment}));
    let input = STANDARD.decode(out["sign"]["signingInput"].as_str().unwrap()).unwrap();
    let signature = STANDARD.encode(key().sign(&input));
    let done = step(&out["agent"], json!({"type": "signed", "signature": signature}));
    (done["agent"].clone(), done["request"].clone())
}

fn answer(agent: &Value, given: Value) -> Value {
    step(agent, json!({"type": "answer", "answer": given, "newSessionId": sid(99)}))
}

#[test]
fn an_accepted_heartbeat_is_a_pass() {
    let (agent, _) = beat(&start(&sid(1), None));
    let out = answer(&agent, json!({"ok": true, "livePass": {}}));
    assert_eq!(out["outcome"], "pass");
    assert_eq!(out["resend"], false);
    assert_eq!(out["sessionId"], sid(1));
}

#[test]
fn a_broken_chain_or_a_frozen_agent_starts_nothing() {
    let (agent, _) = beat(&start(&sid(1), None));
    for (reason, outcome) in [("canary_chain_broken", "chainBroken"), ("agent_frozen", "keyCopy")] {
        let out = answer(&agent, json!({"ok": false, "reasons": [reason]}));
        assert_eq!(out["outcome"], outcome, "{reason}");
        assert_eq!(out["resend"], true);
        assert_eq!(out["sessionId"], sid(1));
        assert!(out["problem"].as_str().unwrap().contains(reason));
    }
}

#[test]
fn a_lapse_starts_a_new_session_that_follows_this_one() {
    let (agent, _) = beat(&start(&sid(1), None));
    for reason in ["session_lapsed", "missed_heartbeats:3>2", "missed_heartbeats_unverifiable", "session_superseded"] {
        let out = answer(&agent, json!({"ok": false, "reasons": [reason]}));
        assert_eq!(out["outcome"], "newSession", "{reason}");
        assert_eq!(out["resend"], false);
        assert_eq!(out["sessionId"], sid(99));
        let (_, next) = beat(&out["agent"]);
        assert_eq!(next["predecessor"], json!({"session": sid(1)}));
    }
}

#[test]
fn another_refusal_sends_the_same_heartbeat_again() {
    let (agent, _) = beat(&start(&sid(1), None));
    let out = answer(&agent, json!({"ok": false, "reasons": ["request_too_old"], "words": "Too old."}));
    assert_eq!(out["outcome"], "refused");
    assert_eq!(out["resend"], true);
    assert_eq!(out["problem"], "Too old.");
}

#[test]
fn a_session_with_no_predecessor_follows_the_chain_head() {
    let (agent, _) = beat(&start(&sid(1), None));
    let head = json!({"session": sid(5)});
    let out = answer(&agent, json!({"ok": false, "reasons": ["lineage_required"], "lineageHead": head}));
    assert_eq!(out["outcome"], "newSession");
    let (_, next) = beat(&out["agent"]);
    assert_eq!(next["predecessor"], json!({"session": sid(5)}));
}

#[test]
fn a_session_that_named_its_predecessor_sends_its_openings_instead() {
    let (agent, _) = beat(&start(&sid(2), Some(&sid(1))));
    let head = json!({"session": sid(5)});
    let out = answer(&agent, json!({"ok": false, "reasons": ["lineage_required"], "lineageHead": head}));
    assert_eq!(out["outcome"], "refused");
    assert_eq!(out["resend"], true);
    assert_eq!(out["sessionId"], sid(2));
    assert!(out["agent"]["attachLineage"].as_bool().unwrap());
}

#[test]
fn a_chain_head_this_agent_never_signed_is_a_key_copy() {
    // Another holder of the same key opened a session first.
    let (_, theirs) = beat(&start(&sid(7), Some("genesis")));
    let (agent, _) = beat(&start(&sid(1), Some("genesis")));
    let head = json!({"session": sid(7), "opening": theirs});
    let out = answer(&agent, json!({"ok": false, "reasons": ["predecessor_mismatch"], "lineageHead": head}));
    assert_eq!(out["outcome"], "keyCopy", "{out}");
    assert_eq!(out["sessionId"], sid(1));
    // Its own opening as the head is no key copy.
    let (agent, own) = beat(&start(&sid(8), Some("genesis")));
    let head = json!({"session": sid(8), "opening": own});
    let out = answer(&agent, json!({"ok": false, "reasons": ["predecessor_mismatch"], "lineageHead": head}));
    assert_ne!(out["outcome"], "keyCopy", "{out}");
}
