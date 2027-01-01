//! Grants that name the post-quantum keys of the agent they are for, through
//! the Rust SDK's identity, guard, replica and job helpers. The shared vector
//! is `test-vectors/delegatee-keys`.
#![cfg(feature = "sdk")]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

use vouch_core::identity::rules_json;
use vouch_core::multikey;
use vouch_core::sdk::{
    AgentIdentity, Call, CheckCallOptions, DelegateOptions, Guard, GuardOptions, HasuraWebhook,
    MemoryJobStore, MemoryReplayStore, Policy, ReplicaOptions, SignOptions,
};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/delegatee-keys/vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A guard that shares nothing with the other tests of this program.
fn guard(document: &Value, options: GuardOptions) -> Guard {
    let policy = Policy::from_json(&document.to_string()).unwrap();
    let options = options.replay_store(MemoryReplayStore::new()).log(|_| {});
    Guard::with_options(policy, options).unwrap()
}

/// Most of these are under a job card, where the core answers without the
/// names: a guard that forgets to send them allows a call it must refuse.
#[test]
fn the_shared_guards_get_the_same_answers() {
    let vector = vector();
    let guards = vector["guards"].as_array().unwrap();
    assert!(!guards.is_empty());
    for case in guards {
        let name = case["name"].as_str().unwrap();
        let now = vouch_core::time::iso_to_epoch_seconds(case["now"].as_str().unwrap()).unwrap();
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(now as u64);
        let store = MemoryJobStore::with_id(case["storeId"].as_str().unwrap()).unwrap();
        let mut options = GuardOptions::new()
            .job_store(Arc::new(store))
            .clock(move || at);
        if let Some(documents) = case.get("documents").cloned() {
            options = options.fetch_document(move |did| Ok(documents[did].to_string()));
        }
        if let Some(bodies) = case.get("bodies").cloned() {
            options = options.fetch_document(move |did| Ok(bodies[did].as_str().unwrap().into()));
        }
        if let Some(logs) = case.get("logs").cloned() {
            options = options.fetch_did_log(move |did| {
                let text = logs[did].as_str().ok_or("offline")?;
                Ok(text.to_string())
            });
        }
        let request = json!({
            "action": case["action"],
            "arguments": case["arguments"],
            "credential": case["credential"],
        });
        let named = case["callersByName"].as_array().unwrap();
        let named = named.iter().map(|did| did.as_str().unwrap().into());
        let decision = guard(&case["policy"], options).check_call(
            &request.to_string(),
            CheckCallOptions {
                callers_by_name: named.collect(),
                ..Default::default()
            },
        );
        let expect = &case["expect"];
        assert_eq!(decision.allowed, expect["allowed"], "{name}: {decision:?}");
        if decision.allowed {
            let passport = decision.passport.unwrap();
            assert_eq!(passport["keyNamedBy"], expect["keyNamedBy"], "{name}");
        } else {
            assert_eq!(
                decision.reason.as_deref(),
                expect["reason"].as_str(),
                "{name}"
            );
        }
    }
}

/// A DID with a role is one the server names itself: the webhook tells the core.
#[test]
fn the_shared_webhooks_get_the_same_answers() {
    let vector = vector();
    let webhooks = vector["webhooks"].as_array().unwrap();
    assert!(!webhooks.is_empty());
    for case in webhooks {
        let name = case["name"].as_str().unwrap();
        let now = vouch_core::time::iso_to_epoch_seconds(case["now"].as_str().unwrap()).unwrap();
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(now as u64);
        let guard = guard(&case["policy"], GuardOptions::new().clock(move || at));
        let resource = case["resource"].as_str().unwrap();
        let hook = HasuraWebhook::new(guard, resource, case["roles"].clone()).unwrap();
        let lines = case["headers"].as_array().unwrap().iter();
        let lines: Vec<(&str, &str)> = lines
            .map(|line| (line[0].as_str().unwrap(), line[1].as_str().unwrap()))
            .collect();
        let got = hook.authenticate(&lines);
        let expect = &case["expect"];
        assert_eq!(got.allowed, expect["allowed"], "{name}: {got:?}");
        let body: Value = serde_json::from_str(&got.body).unwrap();
        assert_eq!(body["X-Hasura-Role"], expect["role"], "{name}");
    }
}

fn pin(of: &AgentIdentity, both: bool) -> Value {
    let mut pin = json!({"ed25519": multikey::encode_ed25519_public(&of.public_key()).unwrap()});
    if both {
        let key = of.mldsa_public_key().unwrap();
        pin["mldsa"] = multikey::encode_mldsa_public(&key).unwrap().into();
    }
    pin
}

/// A policy that trusts `boss` with both keys, and whatever `more` adds.
fn policy(boss: &AgentIdentity, more: &[(&AgentIdentity, bool)], rules: &[&str]) -> Value {
    let mut keys = json!({ boss.did(): pin(boss, true) });
    for (who, both) in more {
        keys[who.did()] = pin(who, *both);
    }
    let block = |did: &str| json!({"did": did, "allow": [{"action": "read", "resource": "**"}]});
    let blocks: Vec<Value> = std::iter::once("*")
        .chain(rules.iter().copied())
        .map(block)
        .collect();
    json!({"version": 1, "target": "acme", "trust": {"roots": [boss.did()], "keys": keys},
           "rules": blocks})
}

fn read(agent: &AgentIdentity, grant: &str, post_quantum: bool) -> String {
    let options = SignOptions {
        parent_credential: Some(grant),
        post_quantum,
        ..Default::default()
    };
    agent.sign_with("read", "acme", "docs/q3", options).unwrap()
}

/// The DID and Ed25519 key of `of`, with another ML-DSA key: the keys as the
/// core takes them, and the line that lends that key to the name.
fn with_another_key(of: &AgentIdentity) -> (Value, String) {
    let made = rules_json(&json!({"fn": "create", "postQuantumSuites": ["mldsa44-jcs-2024"]}));
    let mut keys = made.unwrap()["keys"].take();
    let b64 = |bytes: &[u8]| Value::from(STANDARD.encode(bytes));
    keys["did"] = of.did().into();
    keys["ed25519Seed"] = b64(&of.seed().unwrap());
    keys["ed25519PublicKey"] = b64(&of.public_key());
    let mldsa = STANDARD.decode(keys["mldsaPublicKey"].as_str().unwrap());
    let key = multikey::encode_mldsa_public(&mldsa.unwrap()).unwrap();
    (keys, format!("{}={key}", of.did()))
}

fn read_with(keys: &Value, grant: &str, post_quantum: bool) -> vouch_core::Result<String> {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let now = vouch_core::time::epoch_seconds_to_iso(now.unwrap().as_secs() as i64);
    let grant: Value = serde_json::from_str(grant).unwrap();
    let made = rules_json(&json!({
        "fn": "sign", "keys": keys, "now": now, "postQuantum": post_quantum,
        "sign": {"action": "read", "target": "acme", "resource": "docs/q3",
                 "parentCredential": grant},
    }))?;
    Ok(made["credential"].to_string())
}

#[test]
fn a_grant_that_names_the_key_needs_only_the_owners_pin() {
    let (boss, helper) = (
        AgentIdentity::create().unwrap(),
        AgentIdentity::create().unwrap(),
    );
    let line = helper.agent_line().unwrap();
    let grant = boss.delegate(&line, "read", "acme", "docs").unwrap();
    let intent = &serde_json::from_str::<Value>(&grant).unwrap()["credentialSubject"]["intent"];
    assert_eq!(intent["delegatee"], helper.did());
    assert_eq!(
        format!(
            "{}={}",
            helper.did(),
            intent["delegateeKeys"]["mldsa"].as_str().unwrap()
        ),
        line
    );

    let gate = guard(&policy(&boss, &[], &[]), GuardOptions::new());
    let call = Call::new("read", "docs/q3");
    let decision = gate.check(&read(&helper, &grant, true), &call);
    assert!(decision.allowed, "{decision:?}");
    assert_eq!(decision.passport.unwrap()["keyNamedBy"], boss.did());

    // One proof alone, and a grant that names no key, are both refused.
    assert!(!gate.check(&read(&helper, &grant, false), &call).allowed);
    let bare = boss.delegate(helper.did(), "read", "acme", "docs").unwrap();
    assert!(!gate.check(&read(&helper, &bare, true), &call).allowed);
}

#[test]
fn an_agent_says_at_once_that_its_grant_names_another_key() {
    let boss = AgentIdentity::create().unwrap();
    let helper = AgentIdentity::create().unwrap();
    let (_, line) = with_another_key(&helper);
    let grant = boss.delegate(&line, "read", "acme", "docs").unwrap();
    for post_quantum in [true, false] {
        let options = SignOptions {
            parent_credential: Some(&grant),
            post_quantum,
            ..Default::default()
        };
        let made = helper.sign_with("read", "acme", "docs/q3", options);
        let said = made.unwrap_err().to_string();
        assert!(said.contains("names another post-quantum key"), "{said}");
    }
}

/// A grant below the owner's cannot lend a key to an agent the server names.
#[test]
fn an_agent_the_server_names_needs_its_own_pin() {
    let [boss, lead, named] = [(); 3].map(|()| AgentIdentity::create().unwrap());
    let (keys, borrowed) = with_another_key(&named);
    let chain = |line: &str| {
        let lead_line = lead.agent_line().unwrap();
        let first = boss.delegate(&lead_line, "read", "acme", "docs").unwrap();
        let under = DelegateOptions {
            parent_credential: Some(&first),
            ..Default::default()
        };
        let second = lead.delegate_with(line, "read", "acme", "docs", under);
        vouch_core::sdk::grant_chain(&first, &second.unwrap()).unwrap()
    };
    let lent = || read_with(&keys, &chain(&borrowed), true).unwrap();
    let own = || read(&named, &chain(&named.agent_line().unwrap()), true);
    let call = Call::new("read", "docs/q3");
    let asks = |document: &Value, credential: String, call: &Call| {
        guard(document, GuardOptions::new())
            .check(&credential, call)
            .allowed
    };
    let nobody = policy(&boss, &[], &[]);
    assert!(asks(&nobody, lent(), &call));
    // Rules of its own, an Ed25519 pin, and a name from the server's own code.
    assert!(!asks(&policy(&boss, &[], &[named.did()]), lent(), &call));
    assert!(!asks(
        &policy(&boss, &[(&named, false)], &[]),
        lent(),
        &call
    ));
    let by_code = Call {
        callers_by_name: vec![named.did().into()],
        ..call.clone()
    };
    assert!(!asks(&nobody, lent(), &by_code));
    // Pinned with both keys, the agent itself passes and the other key does not.
    let pinned = policy(&boss, &[(&named, true)], &[named.did()]);
    assert!(asks(&pinned, own(), &call));
    assert!(!asks(&pinned, lent(), &call));
}

#[test]
fn a_replicas_grant_names_its_key() {
    let agent = AgentIdentity::create().unwrap();
    let gate = guard(&policy(&agent, &[], &[]), GuardOptions::new());
    let named = |options: ReplicaOptions, both: bool| {
        let (copy, grant) = agent
            .issue_replica("read", "acme", "docs", options)
            .unwrap();
        let asked = gate.check(&read(&copy, &grant, both), &Call::new("read", "docs/q3"));
        let grant: Value = serde_json::from_str(&grant).unwrap();
        let has = grant["credentialSubject"]["intent"]
            .get("delegateeKeys")
            .is_some();
        (has, asked.allowed)
    };
    assert_eq!(named(ReplicaOptions::default(), true), (true, true));
    let classical = ReplicaOptions {
        post_quantum: false,
        ..Default::default()
    };
    assert_eq!(named(classical, false), (false, false));
}
