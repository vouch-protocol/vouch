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
        "fn": "agentStart", "postQuantum": false, "did": did(), "publicKey": multikey(),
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
    let out = step(
        agent,
        json!({"type": "build", "now": "2026-03-01T12:00:00Z", "commitment": commitment}),
    );
    let input = STANDARD
        .decode(out["sign"]["signingInput"].as_str().unwrap())
        .unwrap();
    let signature = STANDARD.encode(key().sign(&input));
    let done = step(
        &out["agent"],
        json!({"type": "signed", "signature": signature}),
    );
    (done["agent"].clone(), done["request"].clone())
}

fn answer(agent: &Value, given: Value) -> Value {
    step(
        agent,
        json!({"type": "answer", "answer": given, "newSessionId": sid(99)}),
    )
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
fn an_ok_answer_with_no_live_pass_is_not_a_pass() {
    let (agent, _) = beat(&start(&sid(1), None));
    for given in [
        json!({"ok": true}),
        json!({"ok": true, "livePass": "pass"}),
        json!({"ok": true, "live_pass": {}}),
    ] {
        let out = answer(&agent, given);
        assert_eq!(out["outcome"], "refused", "{out}");
        assert_eq!(out["resend"], true);
    }
    let out = answer(&agent, json!({"ok": true, "livePass": {}}));
    assert_eq!(out["outcome"], "pass", "{out}");
}

#[test]
fn a_broken_chain_or_a_frozen_agent_starts_nothing() {
    let (agent, _) = beat(&start(&sid(1), None));
    for (reason, outcome) in [
        ("canary_chain_broken", "chainBroken"),
        ("agent_frozen", "frozen"),
    ] {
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
    for reason in [
        "session_lapsed",
        "missed_heartbeats:3>2",
        "missed_heartbeats_unverifiable",
        "session_superseded",
    ] {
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
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["request_too_old"], "words": "Too old."}),
    );
    assert_eq!(out["outcome"], "refused");
    assert_eq!(out["resend"], true);
    assert_eq!(out["problem"], "Too old.");
}

#[test]
fn a_session_with_no_predecessor_follows_the_chain_head() {
    let (agent, _) = beat(&start(&sid(1), None));
    let head = json!({"session": sid(5)});
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["lineage_required"], "lineageHead": head}),
    );
    assert_eq!(out["outcome"], "newSession");
    let (_, next) = beat(&out["agent"]);
    assert_eq!(next["predecessor"], json!({"session": sid(5)}));
}

#[test]
fn a_session_that_named_its_predecessor_sends_its_openings_instead() {
    let (agent, _) = beat(&start(&sid(2), Some(&sid(1))));
    let head = json!({"session": sid(5)});
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["lineage_required"], "lineageHead": head}),
    );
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
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["predecessor_mismatch"], "lineageHead": head}),
    );
    assert_eq!(out["outcome"], "keyCopy", "{out}");
    assert_eq!(out["sessionId"], sid(1));
    // Its own opening as the head is no key copy.
    let (agent, own) = beat(&start(&sid(8), Some("genesis")));
    let head = json!({"session": sid(8), "opening": own});
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["predecessor_mismatch"], "lineageHead": head}),
    );
    assert_ne!(out["outcome"], "keyCopy", "{out}");
}

#[test]
fn a_superseded_session_is_followed_by_a_new_one() {
    let (agent, _) = beat(&start(&sid(1), None));
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["session_superseded"]}),
    );
    assert_eq!(out["outcome"], "newSession");
    assert_eq!(out["sessionId"], sid(99));
    assert!(out["problem"]
        .as_str()
        .unwrap()
        .contains("session_superseded"));
    let (_, next) = beat(&out["agent"]);
    assert_eq!(next["predecessor"], json!({"session": sid(1)}));
}

#[test]
fn a_lineage_refusal_with_no_head_sends_the_openings() {
    for reason in [
        "lineage_required",
        "predecessor_mismatch",
        "predecessor_lapsed",
    ] {
        let (agent, _) = beat(&start(&sid(1), None));
        let out = answer(&agent, json!({"ok": false, "reasons": [reason]}));
        assert_eq!(out["outcome"], "refused", "{reason}");
        assert_eq!(out["resend"], true);
        assert_eq!(out["sessionId"], sid(1));
        assert!(out["agent"]["attachLineage"].as_bool().unwrap());
    }
}

#[test]
fn a_head_signed_by_an_unknown_key_is_no_key_copy() {
    let other = Ed25519KeyPair::from_seed_slice(&[9; 32]).unwrap();
    let other_multikey = vouch_core::multikey::encode_ed25519_public(&other.public_key()).unwrap();
    let stranger = rules_json(&json!({
        "fn": "agentStart", "postQuantum": false, "did": "did:web:agent.example.com", "publicKey": other_multikey,
        "sessionId": sid(7), "audience": VITALS, "predecessor": "genesis",
    }))
    .unwrap()["agent"]
        .clone();
    let out = step(
        &stranger,
        json!({"type": "build", "now": "2026-03-01T12:00:00Z",
        "commitment": vouch_core::canary::commitment(&vouch_core::canary::new_secret().unwrap()).unwrap()}),
    );
    let input = STANDARD
        .decode(out["sign"]["signingInput"].as_str().unwrap())
        .unwrap();
    let theirs = step(
        &out["agent"],
        json!({"type": "signed", "signature": STANDARD.encode(other.sign(&input))}),
    )["request"]
        .clone();
    let (agent, _) = beat(&start(&sid(1), Some("genesis")));
    let head = json!({"session": sid(7), "opening": theirs});
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["predecessor_mismatch"], "lineageHead": head}),
    );
    assert_ne!(out["outcome"], "keyCopy", "{out}");
}

#[test]
fn a_head_signed_under_another_key_name_is_a_key_copy() {
    let (_, mut theirs) = beat(&start(&sid(7), Some("genesis")));
    theirs.as_object_mut().unwrap().remove("proof");
    let options = vouch_core::data_integrity::BuildProofOptions {
        verification_method: format!("{}#second", did()),
        proof_purpose: "assertionMethod".into(),
        created: "2026-03-01T12:00:00Z".into(),
    };
    let theirs = vouch_core::data_integrity::sign(&theirs, &SEED, &options).unwrap();
    let (agent, _) = beat(&start(&sid(1), Some("genesis")));
    let head = json!({"session": sid(7), "opening": theirs});
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["predecessor_mismatch"], "lineageHead": head}),
    );
    assert_eq!(out["outcome"], "keyCopy", "{out}");
}

#[test]
fn only_a_proven_freeze_says_to_rotate_the_key() {
    let proof = |a: &Value, b: &Value| json!({"type": vouch_core::lineage::EQUIVOCATION_TYPE, "agent": did(), "heartbeats": [a, b]});
    let frozen = |agent: &Value, proof: Value| {
        let out = answer(
            agent,
            json!({"ok": false, "reasons": ["agent_frozen"], "equivocation": proof}),
        );
        out["problem"].as_str().unwrap().to_string()
    };
    let (mine, one) = beat(&start(&sid(1), Some(&sid(0))));
    let (_, theirs_a) = beat(&start(&sid(7), Some(&sid(0))));
    let (_, theirs_b) = beat(&start(&sid(8), Some(&sid(0))));
    let said = frozen(&mine, proof(&theirs_a, &theirs_b));
    assert!(said.ends_with("(proven): rotate the key"), "{said}");

    let next = step(
        &mine,
        json!({"type": "newSession", "sessionId": sid(2), "follow": sid(0)}),
    );
    let (mine, two) = beat(&next["agent"]);
    let said = frozen(&mine, proof(&one, &two));
    assert!(
        said.contains("both openings in the proof are this agent's own"),
        "{said}"
    );

    let said = frozen(&start(&sid(3), None), proof(&theirs_a, &theirs_b));
    assert!(said.contains("keeps no record of the openings"), "{said}");
    assert!(!said.contains("rotate"), "{said}");

    for bad in [
        Value::Null,
        proof(&theirs_a, &theirs_a),
        json!({"agent": did()}),
    ] {
        let said = frozen(&mine, bad);
        assert!(
            said.ends_with("shows no proof that holds under this agent's key"),
            "{said}"
        );
    }
}

#[test]
fn a_broken_chain_claim_says_whether_it_was_proven() {
    let (agent, own) = beat(&start(&sid(1), None));
    let (_, theirs) = beat(&start(&sid(1), None));
    let broken = |evidence: Value| {
        let out = answer(
            &agent,
            json!({"ok": false, "reasons": ["canary_chain_broken"], "evidence": evidence}),
        );
        assert_eq!(out["outcome"], "chainBroken");
        out["problem"].as_str().unwrap().to_string()
    };
    let said = broken(json!([theirs]));
    assert!(said.contains("never signed: a second copy"), "{said}");
    let mut changed = own.clone();
    changed["interval_index"] = json!(5);
    for unchecked in [
        json!([own]),
        json!([changed]),
        json!([]),
        Value::Null,
        json!(["x"]),
    ] {
        let said = broken(unchecked);
        assert!(said.contains("could not be checked"), "{said}");
    }
}

#[test]
fn what_a_service_says_is_cut_and_escaped() {
    let (agent, _) = beat(&start(&sid(1), None));
    let long = "x".repeat(500);
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["a\nb\u{202e}"], "words": long}),
    );
    assert_eq!(out["problem"], "x".repeat(200));
    let out = answer(
        &agent,
        json!({"ok": false, "reasons": ["canary_chain_broken", "a\nb\u{202e}"]}),
    );
    assert!(
        out["problem"]
            .as_str()
            .unwrap()
            .ends_with(r"canary_chain_broken, a\nb\u202e"),
        "{out}"
    );
}

/// A session key for tests: the Ed25519 public key of seed `n`, as a Multikey.
fn session_key(n: u8) -> String {
    let pair = Ed25519KeyPair::from_seed_slice(&[n; 32]).unwrap();
    vouch_core::multikey::encode_ed25519_public(&pair.public_key()).unwrap()
}

fn commitment_of(secret: &str) -> String {
    vouch_core::canary::commitment(secret).unwrap()
}

fn new_secret() -> String {
    vouch_core::canary::new_secret().unwrap().to_string()
}

/// `beat`, revealing `reveal` (the secret the last heartbeat committed to);
/// also gives the secret this one commits to.
fn beat_on(agent: &Value, reveal: Option<&str>) -> (Value, Value, String) {
    let secret = new_secret();
    let mut event = json!({"type": "build", "now": "2026-03-01T12:00:00Z",
        "commitment": commitment_of(&secret)});
    if let Some(r) = reveal {
        event["reveal"] = json!(r);
    }
    let out = step(agent, event);
    let input = STANDARD
        .decode(out["sign"]["signingInput"].as_str().unwrap())
        .unwrap();
    let signature = STANDARD.encode(key().sign(&input));
    let done = step(
        &out["agent"],
        json!({"type": "signed", "signature": signature}),
    );
    (done["agent"].clone(), done["request"].clone(), secret)
}

#[test]
fn only_the_opening_names_the_session_key_and_a_new_session_drops_it() {
    let mut request = json!({
        "fn": "agentStart", "postQuantum": false, "did": did(), "publicKey": multikey(),
        "sessionId": sid(1), "audience": VITALS,
        "sessionKey": session_key(1), "restartCommitment": commitment_of(&new_secret()),
    });
    let agent = rules_json(&request).unwrap()["agent"].clone();
    let (agent, opening, secret) = beat_on(&agent, None);
    assert_eq!(opening["sessionKey"], session_key(1));
    assert!(opening["restartCommitment"].is_string());
    // A session that follows none shows no secret.
    assert!(opening.get("predecessorReveal").is_none());
    let (agent, second, _) = beat_on(&agent, Some(&secret));
    assert!(second.get("sessionKey").is_none() && second.get("restartCommitment").is_none());
    // Too late for a key now.
    let late = rules_json(&json!({"fn": "agentStep", "agent": agent, "event": {
        "type": "jobKey", "sessionKey": session_key(2),
        "restartCommitment": commitment_of(&new_secret())}}));
    assert!(late.is_err());
    // A new session has no key until the host gives it one, then shows the
    // restart secret of the session it follows.
    let fresh = step(&agent, json!({"type": "newSession", "sessionId": sid(2)}));
    let (_, bare, _) = beat_on(&fresh["agent"], None);
    assert!(bare.get("sessionKey").is_none());
    let reveal = new_secret();
    let keyed = step(
        &fresh["agent"],
        json!({"type": "jobKey", "sessionKey": session_key(2),
        "restartCommitment": commitment_of(&new_secret()), "predecessorReveal": reveal}),
    );
    let (_, opening, _) = beat_on(&keyed["agent"], None);
    assert_eq!(opening["sessionKey"], session_key(2));
    assert_eq!(opening["predecessorReveal"], json!(reveal));
    assert_eq!(opening["predecessor"], json!({"session": sid(1)}));
    // A key that is not an Ed25519 Multikey, or a commitment with no key, is refused.
    request["sessionKey"] = json!("z6Mk-not-a-key");
    assert!(rules_json(&request).is_err());
    request.as_object_mut().unwrap().remove("sessionKey");
    assert!(rules_json(&request).is_err());
}
