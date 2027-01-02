//! Heartbeats and the vitals service in the Rust SDK, against what an
//! attacker would send: a changed heartbeat, the same heartbeat twice, a
//! heartbeat under another agent's name, a heartbeat to itself, heartbeats
//! out of order. Each refusal is the reference's.
#![cfg(feature = "sdk")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};

use vouch_core::heartbeat::rules_json;
use vouch_core::live_pass::verify_live_pass_with;
use vouch_core::record_proof::SecondProof;
use vouch_core::sdk::{
    AgentIdentity, HeartbeatRefused, HeartbeatSession, HeartbeatTarget, Vitals, VitalsOptions,
};

fn now_us() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as i128
}

fn vitals() -> Vitals {
    Vitals::new(AgentIdentity::create().unwrap()).unwrap()
}

/// A vitals service that knows the agent's ML-DSA key.
fn vitals_for(agent: &AgentIdentity) -> Vitals {
    let v = vitals();
    let key = agent.public_key_mldsa_multikey().unwrap();
    v.trust_agent(agent.did(), &key).unwrap();
    v
}

/// A vitals service that checks and signs with Ed25519 alone.
fn one_signature_vitals() -> Vitals {
    let settings = json!({"requirePostQuantum": false, "postQuantum": false});
    Vitals::with_options(
        AgentIdentity::create().unwrap(),
        VitalsOptions {
            every: None,
            settings: settings.as_object().unwrap().clone(),
        },
    )
    .unwrap()
}

/// How a guard pins a vitals service: both its keys.
fn pin_of(identity: &AgentIdentity) -> Value {
    json!({
        "ed25519": vouch_core::multikey::encode_ed25519_public(&identity.public_key()).unwrap(),
        "mldsa": identity.public_key_mldsa_multikey().unwrap(),
    })
}

#[test]
fn heartbeats_and_live_passes_carry_both_signatures() {
    let agent = AgentIdentity::create().unwrap();
    let service = AgentIdentity::create().unwrap();
    let (did, pin) = (service.did().to_string(), pin_of(&service));
    let v = Vitals::new(service).unwrap();
    let mut session = HeartbeatSession::new(&agent, &[&did]).unwrap();
    let first = session.build().unwrap();
    let sent: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(sent["proof"].as_array().unwrap().len(), 2);
    // No ML-DSA key for the agent: refused, and both fixes are named.
    let e = refused(v.check(&first));
    assert_eq!(e.reasons, vec!["mldsa_key_missing"]);
    assert!(e.message.contains("vouch whoami --mldsa-key"));
    assert!(e.message.contains("requirePostQuantum"));
    // Another agent's key does not check it.
    let other = AgentIdentity::create().unwrap();
    let wrong = other.public_key_mldsa_multikey().unwrap();
    v.trust_agent(agent.did(), &wrong).unwrap();
    assert_eq!(refused(v.check(&first)).reasons, vec!["signature_invalid"]);
    let key = agent.public_key_mldsa_multikey().unwrap();
    v.trust_agent(agent.did(), &key).unwrap();
    // The second signature taken off.
    let one = edit(&first, |b| b["proof"] = b["proof"][0].clone());
    assert_eq!(
        refused(v.check(&one)).reasons,
        vec!["post_quantum_required"]
    );
    let pass: Value = serde_json::from_str(&v.check(&first).unwrap()).unwrap();
    let check = |pass: &Value, second| {
        verify_live_pass_with(pass, Some(&pin), second, now_us(), 30, false, None).unwrap()
    };
    assert_eq!(check(&pass, SecondProof::Required), Ok(()));
    let mut stripped = pass.clone();
    stripped["proof"] = pass["proof"][0].clone();
    let refusal = check(&stripped, SecondProof::Required);
    assert_eq!(refusal, Err("post_quantum_required".into()));
    assert_eq!(check(&stripped, SecondProof::Skipped), Ok(()));
}

#[test]
fn one_signature_is_only_by_choice() {
    let real = AgentIdentity::create().unwrap();
    // The seed alone: this identity has no ML-DSA key.
    let agent = AgentIdentity::load(real.did(), &real.seed().unwrap()).unwrap();
    let v = one_signature_vitals();
    let e = agent.heartbeat(v.did()).unwrap_err().to_string();
    assert!(e.contains("vouch init --add-post-quantum-key"), "{e}");
    assert!(e.contains("open_heartbeats_with"), "{e}");
    let e = Vitals::new(AgentIdentity::load(real.did(), &real.seed().unwrap()).unwrap());
    let e = e.unwrap_err().to_string();
    assert!(e.contains("postQuantum"), "{e}");
    agent.open_heartbeats_with(&[v.did()], false).unwrap();
    let heartbeat = agent.heartbeat(v.did()).unwrap();
    let sent: Value = serde_json::from_str(&heartbeat).unwrap();
    assert!(sent["proof"].is_object());
    let pass: Value = serde_json::from_str(&v.check(&heartbeat).unwrap()).unwrap();
    assert!(pass["proof"].is_object());
    agent.stop_heartbeats();
}

fn refused(result: Result<String, HeartbeatRefused>) -> HeartbeatRefused {
    match result {
        Ok(pass) => panic!("expected a refusal, got a live pass: {pass}"),
        Err(e) => e,
    }
}

fn edit(heartbeat: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(heartbeat).unwrap();
    change(&mut value);
    value.to_string()
}

#[test]
fn a_heartbeat_gets_a_live_pass_that_verifies() {
    let agent = AgentIdentity::create().unwrap();
    let v = vitals_for(&agent);
    let pass = v.check(&agent.heartbeat(v.did()).unwrap()).unwrap();
    let pass: Value = serde_json::from_str(&pass).unwrap();
    assert_eq!(pass["credentialSubject"]["id"], json!(agent.did()));
    let verdict = verify_live_pass_with(
        &pass,
        Some(&json!(v.did())),
        SecondProof::Skipped,
        now_us(),
        30,
        false,
        None,
    )
    .unwrap();
    assert_eq!(verdict, Ok(()));
    // The next heartbeat goes on from it.
    assert!(v.check(&agent.heartbeat(v.did()).unwrap()).is_ok());
    agent.stop_heartbeats();
}

#[test]
fn a_changed_heartbeat_is_refused() {
    let agent = AgentIdentity::create().unwrap();
    let v = vitals_for(&agent);
    let heartbeat = agent.heartbeat(v.did()).unwrap();
    for change in [
        |b: &mut Value| b["behavioralDigest"]["apiCalls"] = json!(99),
        |b: &mut Value| b["session_id"] = json!("urn:uuid:00000000-0000-4000-8000-000000000099"),
        |b: &mut Value| b["proof"][0]["proofValue"] = json!("z3nope"),
    ] {
        let e = refused(v.check(&edit(&heartbeat, change)));
        assert_eq!(e.reasons, vec!["signature_invalid"], "{}", e.message);
    }
    let e = refused(v.check(&edit(&heartbeat, |b| {
        b.as_object_mut().unwrap().remove("proof");
    })));
    assert_eq!(e.reasons, vec!["signature_missing"]);
    agent.stop_heartbeats();
}

#[test]
fn the_same_heartbeat_twice_is_refused() {
    let agent = AgentIdentity::create().unwrap();
    let v = vitals_for(&agent);
    let heartbeat = agent.heartbeat(v.did()).unwrap();
    assert!(v.check(&heartbeat).is_ok());
    let e = refused(v.check(&heartbeat));
    assert!(
        e.reasons[0].starts_with("stale_interval_index"),
        "{:?}",
        e.reasons
    );
    assert!(e.message.contains("already has a later heartbeat"));
    agent.stop_heartbeats();
}

#[test]
fn a_heartbeat_under_another_agents_name_is_refused() {
    let agent = AgentIdentity::create().unwrap();
    let other = AgentIdentity::create().unwrap();
    let v = vitals_for(&agent);
    let heartbeat = agent.heartbeat(v.did()).unwrap();
    let e = refused(v.check(&edit(&heartbeat, |b| b["subject_did"] = json!(other.did()))));
    assert_eq!(e.reasons.len(), 1);
    assert!(e.reasons[0].starts_with("signature_"), "{:?}", e.reasons);
    agent.stop_heartbeats();
}

#[test]
fn a_heartbeat_for_another_vitals_service_is_refused() {
    let agent = AgentIdentity::create().unwrap();
    let (a, b) = (vitals_for(&agent), vitals_for(&agent));
    let e = refused(b.check(&agent.heartbeat(a.did()).unwrap()));
    assert_eq!(e.reasons, vec!["audience_mismatch"]);
    // And the agent keeps to the first service it named.
    let wrong = agent.heartbeat(b.did()).unwrap_err().to_string();
    assert!(wrong.contains("already sends its heartbeats to"), "{wrong}");
    agent.stop_heartbeats();
}

#[test]
fn an_agent_is_never_its_own_vitals_service() {
    let agent = AgentIdentity::create().unwrap();
    let e = agent.heartbeat(agent.did()).unwrap_err().to_string();
    assert!(e.contains("cannot be its own vitals service"), "{e}");

    // A heartbeat made by hand under the service's own DID and key.
    let seed = agent.seed().unwrap();
    let v = Vitals::with_options(
        AgentIdentity::load(agent.did(), &seed).unwrap(),
        VitalsOptions {
            every: None,
            settings: json!({"requirePostQuantum": false, "postQuantum": false})
                .as_object()
                .unwrap()
                .clone(),
        },
    )
    .unwrap();
    let key = vouch_core::keys::Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    let start = rules_json(&json!({
        "fn": "agentStart",
        "postQuantum": false,
        "did": agent.did(),
        "publicKey": vouch_core::multikey::encode_ed25519_public(&key.public_key()).unwrap(),
        "sessionId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "audience": v.did(),
    }))
    .unwrap();
    let step = vouch_core::canary::CanaryChain::new()
        .next_heartbeat()
        .unwrap();
    let now = vouch_core::time::epoch_seconds_to_iso((now_us() / 1_000_000) as i64);
    let built = rules_json(&json!({"fn": "agentStep", "agent": start["agent"],
        "event": {"type": "build", "now": now, "commitment": step.commitment, "reveal": null}}))
    .unwrap();
    let input = base64::engine::general_purpose::STANDARD
        .decode(built["sign"]["signingInput"].as_str().unwrap())
        .unwrap();
    let signature = base64::engine::general_purpose::STANDARD.encode(key.sign(&input));
    let signed = rules_json(&json!({"fn": "agentStep", "agent": built["agent"],
        "event": {"type": "signed", "signature": signature}}))
    .unwrap();
    let e = refused(v.check(&signed["request"].to_string()));
    assert_eq!(e.reasons, vec!["subject_is_vitals"]);
}

#[test]
fn heartbeats_out_of_order_are_refused() {
    let agent = AgentIdentity::create().unwrap();
    let v = vitals_for(&agent);
    let mut session = HeartbeatSession::new(&agent, &[v.did()]).unwrap();
    let first = session.build().unwrap();
    let second = session.build().unwrap();
    let third = session.build().unwrap();
    assert!(v.check(&first).is_ok());
    // A missed heartbeat is covered by the earlier reveals the next carries.
    assert!(v.check(&third).is_ok());
    let e = refused(v.check(&second));
    assert!(
        e.reasons[0].starts_with("stale_interval_index"),
        "{:?}",
        e.reasons
    );
}

#[test]
fn a_session_that_missed_too_many_heartbeats_lapses() {
    let agent = AgentIdentity::create().unwrap();
    let mut settings = serde_json::Map::new();
    settings.insert("maxMissed".into(), json!(0));
    let v = Vitals::with_options(
        AgentIdentity::create().unwrap(),
        VitalsOptions {
            every: None,
            settings,
        },
    )
    .unwrap();
    let mldsa = agent.public_key_mldsa_multikey().unwrap();
    v.trust_agent(agent.did(), &mldsa).unwrap();
    let mut session = HeartbeatSession::new(&agent, &[v.did()]).unwrap();
    let first = session.build().unwrap();
    let _lost = session.build().unwrap();
    let third = session.build().unwrap();
    assert!(v.check(&first).is_ok());
    let e = refused(v.check(&third));
    assert_eq!(e.reasons, vec!["missed_heartbeats:1>0"]);
    assert!(e.message.contains("lapsed"));
    // The lapse holds for that session.
    let e = refused(v.check(&session.build().unwrap()));
    assert_eq!(e.reasons, vec!["session_lapsed"]);
}

#[test]
fn a_retry_is_answered_again() {
    let agent = AgentIdentity::create().unwrap();
    let v = vitals_for(&agent);
    let mut session = HeartbeatSession::new(&agent, &[v.did()]).unwrap();
    let first = session.build().unwrap();
    assert!(v.check(&first).is_ok());
    let again = session.retry().unwrap();
    assert_ne!(again, first);
    assert!(v.check(&again).is_ok());
}

#[test]
fn the_timer_keeps_a_live_pass() {
    let agent = AgentIdentity::create().unwrap();
    let v = Arc::new(vitals_for(&agent));
    agent
        .start_heartbeats(&v, Duration::from_millis(50))
        .unwrap();
    assert!(agent.live_pass().is_some());
    assert!(agent.heartbeat(v.did()).is_err());
    std::thread::sleep(Duration::from_millis(180));
    agent.stop_heartbeats();
    assert!(agent.live_pass().is_none());
    assert!(v.known_sessions().len() == 1);
}

#[test]
fn the_timer_tells_about_problems() {
    let agent = AgentIdentity::create().unwrap();
    let said: Arc<Mutex<Vec<String>>> = Arc::default();
    let heard = said.clone();
    let target = HeartbeatTarget::Send {
        did: "did:web:vitals.example.com".into(),
        send: Arc::new(|_| Err("no network here".into())),
    };
    agent
        .start_heartbeats_with(
            target,
            Duration::from_secs(60),
            Some(Arc::new(move |p: &str| {
                heard.lock().unwrap().push(p.to_string())
            })),
        )
        .unwrap();
    agent.stop_heartbeats();
    let said = said.lock().unwrap();
    assert_eq!(said.len(), 1);
    assert!(said[0].contains("not delivered"), "{said:?}");
}

#[test]
fn a_signer_that_fails_moves_nothing() {
    let real = AgentIdentity::create().unwrap();
    let seed = real.seed().unwrap();
    let key = vouch_core::keys::Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    let fail = Arc::new(Mutex::new(false));
    let failing = fail.clone();
    let agent = AgentIdentity::from_backend(
        real.did(),
        &vouch_core::multikey::encode_ed25519_public(&key.public_key()).unwrap(),
        move |m: &[u8]| {
            if *failing.lock().unwrap() {
                Err("the signer timed out".into())
            } else {
                Ok(key.sign(m).to_vec())
            }
        },
    )
    .unwrap();
    let v = one_signature_vitals();
    let mut session = HeartbeatSession::new_with(&agent, &[v.did()], false).unwrap();
    assert!(v.check(&session.build().unwrap()).is_ok());
    *fail.lock().unwrap() = true;
    assert!(session.build().is_err());
    assert_eq!(session.interval_index(), 1);
    *fail.lock().unwrap() = false;
    // The chain is whole: the next heartbeat is interval 1, and it is taken.
    let next: Value = serde_json::from_str(&session.build().unwrap()).unwrap();
    assert_eq!(next["interval_index"], json!(1));
    assert!(v.check(&next.to_string()).is_ok());
}

#[test]
fn a_signer_that_signs_with_another_key_is_found_before_sending() {
    let real = AgentIdentity::create().unwrap();
    let other = vouch_core::keys::Ed25519KeyPair::from_seed_slice(&[9u8; 32]).unwrap();
    let agent = AgentIdentity::from_backend(
        real.did(),
        &vouch_core::multikey::encode_ed25519_public(&real.public_key()).unwrap(),
        move |m: &[u8]| Ok(other.sign(m).to_vec()),
    )
    .unwrap();
    let v = one_signature_vitals();
    let mut session = HeartbeatSession::new_with(&agent, &[v.did()], false).unwrap();
    let e = session.build().unwrap_err().to_string();
    assert!(e.contains("does not verify under the agent's key"), "{e}");
    assert_eq!(session.interval_index(), 0);
}

/// A timer against a service that always gives `answer`: the session id and
/// interval of each heartbeat it was sent.
fn beats_against(answer: Value) -> Vec<(String, u64)> {
    let agent = AgentIdentity::create().unwrap();
    let seen: Arc<Mutex<Vec<(String, u64)>>> = Arc::default();
    let log = seen.clone();
    let target = HeartbeatTarget::Send {
        did: "did:web:vitals.example.com".into(),
        send: Arc::new(move |heartbeat: &str| {
            let h: Value = serde_json::from_str(heartbeat).unwrap();
            log.lock().unwrap().push((
                h["session_id"].as_str().unwrap().to_string(),
                h["interval_index"].as_u64().unwrap(),
            ));
            Ok(answer.to_string())
        }),
    };
    agent
        .start_heartbeats_with(target, Duration::from_millis(30), None)
        .unwrap();
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(30));
        if seen.lock().unwrap().len() >= 3 {
            break;
        }
    }
    agent.stop_heartbeats();
    let seen = seen.lock().unwrap().clone();
    assert!(seen.len() >= 3, "{seen:?}");
    seen
}

#[test]
fn a_broken_canary_chain_starts_no_new_session() {
    // A second copy of the key may be sending heartbeats: someone must look,
    // so the timer reports it and sends the same heartbeat again.
    let seen = beats_against(json!({"ok": false, "reasons": ["canary_chain_broken"]}));
    assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
}

#[test]
fn a_lapsed_session_is_followed_by_a_new_one() {
    let seen = beats_against(json!({"ok": false, "reasons": ["session_lapsed"]}));
    assert_ne!(seen[0].0, seen[1].0);
    assert!(seen.iter().all(|s| s.1 == 0), "{seen:?}");
}

#[test]
fn a_refused_heartbeat_is_sent_again() {
    let seen = beats_against(json!({"ok": false, "reasons": ["request_too_old"]}));
    assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
}
