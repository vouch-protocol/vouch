//! The agent's side against the shared vectors (test-vectors/heartbeat-agent):
//! every case played step by step through the JSON entry every language
//! calls (`agentStart`, then `agentStep`, with the host signing), giving the
//! same signed heartbeats and the same lineage file as the Python reference.

#![cfg(feature = "std")]

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use std::fs;

use vouch_core::heartbeat::rules_json;
use vouch_core::keys::Ed25519KeyPair;

fn vector() -> Value {
    let path = format!(
        "{}/../../test-vectors/heartbeat-agent/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    vouch_core::jcs::parse_deep(&fs::read_to_string(path).expect("read the vector")).expect("parse")
}

fn seed_of(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v["keys"][name]["seed"].as_str().unwrap()).unwrap()
}

struct Host {
    agent: Value,
    key: Ed25519KeyPair,
    /// The canary secret the next heartbeat shows: the host's chain.
    kept: Option<String>,
}

fn bare(e: String) -> String {
    e.strip_prefix("json error: ")
        .map(str::to_string)
        .unwrap_or(e)
}

impl Host {
    fn step(&self, event: Value) -> Result<Value, String> {
        rules_json(&json!({"fn": "agentStep", "agent": self.agent, "event": event}))
            .map_err(|e| bare(e.to_string()))
    }

    /// A step that may ask for a signature: sign, and keep the session only
    /// when it all worked.
    fn signed_step(&mut self, event: Value, good: bool) -> Result<Option<Value>, String> {
        let out = self.step(event)?;
        let Some(sign) = out["sign"].as_object() else {
            self.agent = out["agent"].clone();
            return Ok(None);
        };
        let input = STANDARD
            .decode(sign["signingInput"].as_str().unwrap())
            .unwrap();
        let signature = if good {
            self.key.sign(&input).to_vec()
        } else {
            vec![0u8; 64]
        };
        let held = Host {
            agent: out["agent"].clone(),
            key: Ed25519KeyPair::from_seed_slice(&self.key.seed()).unwrap(),
            kept: None,
        };
        let done = held.step(json!({"type": "signed", "signature": STANDARD.encode(signature)}))?;
        self.agent = done["agent"].clone();
        Ok(Some(done["request"].clone()))
    }
}

fn build_event(now: &Value, fresh: &str, kept: &Option<String>) -> Value {
    json!({
        "type": "build",
        "now": now,
        "commitment": vouch_core::canary::commitment(fresh).unwrap(),
        "reveal": kept,
    })
}

fn play(v: &Value, case: &Value) -> Result<(), String> {
    let name = case["name"].as_str().unwrap();
    let spec = &case["agent"];
    let seed = seed_of(v, spec["key"].as_str().unwrap());
    let key = Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    let mut start = json!({
        "fn": "agentStart",
        "did": spec["did"],
        "publicKey": v["keys"][spec["key"].as_str().unwrap()]["publicKey"],
        "sessionId": spec["sessionId"],
        "postQuantum": spec["postQuantum"],
        "audience": spec["audience"],
        "earlierReveals": spec["earlierReveals"],
        "predecessor": spec["predecessor"],
        "authorityState": spec["authorityState"],
    });
    match case["lineageStore"].as_str() {
        None => {}
        Some("create") => start["lineage"] = json!({"file": null, "create": true}),
        Some("missing") => start["lineage"] = json!({"file": null, "create": false}),
        Some("file") => {
            start["lineage"] = json!({"file": case["lineageFileAtStart"], "create": false})
        }
        Some(other) => return Err(format!("{name}: store {other}")),
    }
    let started = rules_json(&start).map_err(|e| format!("{name}: start: {e}"))?;
    let mut host = Host {
        agent: started["agent"].clone(),
        key,
        kept: None,
    };
    let secrets: Vec<String> = case["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    let mut used = 0;
    let mut secret = || {
        used += 1;
        secrets[used - 1].clone()
    };
    for (number, step) in case["steps"].as_array().unwrap().iter().enumerate() {
        let do_ = step["do"].as_str().unwrap();
        let mut got = Map::new();
        let result: Result<Value, String> = match do_ {
            "record" => {
                let out = host.step(json!({"type": "record", "actions": step["actions"], "calls": step["calls"], "now": step["now"]}))?;
                host.agent = out["agent"].clone();
                continue;
            }
            "build" => {
                let fresh = secret();
                let event = build_event(&step["now"], &fresh, &host.kept);
                let out = host.signed_step(event, true);
                if out.is_ok() {
                    host.kept = Some(fresh);
                }
                out.map(|r| json!({"request": r}))
            }
            "buildFails" => {
                let fresh = secret();
                let event = build_event(&step["now"], &fresh, &host.kept);
                let failed = host.signed_step(event, false).is_err();
                Ok(json!({"error": failed}))
            }
            "resend" => host
                .signed_step(json!({"type": "resend", "now": step["now"]}), true)
                .map(|r| json!({"request": r})),
            "openingResend" => host
                .signed_step(json!({"type": "openingResend", "now": step["now"]}), true)
                .map(|r| json!({"request": r})),
            "newSession" => {
                let mut event = json!({"type": "newSession", "sessionId": step["sessionId"]});
                if let Some(f) = step.get("follow") {
                    event["follow"] = f.clone();
                }
                host.step(event).map(|out| {
                    host.agent = out["agent"].clone();
                    host.kept = None;
                    json!({"sessionId": out["sessionId"]})
                })
            }
            "follow" | "confirm" => host
                .step(json!({"type": do_, "sessionId": step["sessionId"]}))
                .map(|out| {
                    host.agent = out["agent"].clone();
                    json!({"error": false})
                }),
            "dropAudience" | "adoptAudience" => host
                .step(json!({"type": do_, "audience": step["audience"]}))
                .map(|out| {
                    host.agent = out["agent"].clone();
                    json!({"changed": out["changed"]})
                }),
            "authorityState" => host
                .step(json!({"type": "authorityState", "state": step["state"]}))
                .map(|out| {
                    host.agent = out["agent"].clone();
                    json!({"error": false})
                }),
            other => return Err(format!("{name}: unknown step {other}")),
        };
        got.insert(
            "expect".into(),
            result.unwrap_or_else(|message| json!({"error": true, "message": message})),
        );
        if case["lineageStore"].is_string() {
            let file = host.agent["lineage"]["text"].clone();
            got.insert("lineageFile".into(), file);
        }
        got.insert("intervalIndex".into(), host.agent["intervalIndex"].clone());
        let mut want = Map::new();
        for k in ["expect", "lineageFile", "intervalIndex"] {
            if let Some(v) = step.get(k) {
                want.insert(k.into(), v.clone());
            }
        }
        if Value::Object(got.clone()) != Value::Object(want.clone()) {
            return Err(format!(
                "{name}, step {number} ({do_})\n got: {}\nwant: {}",
                Value::Object(got),
                Value::Object(want)
            ));
        }
    }
    if used != secrets.len() {
        return Err(format!("{name}: used {used} of {} secrets", secrets.len()));
    }
    Ok(())
}

#[test]
fn every_agent_case_signs_as_the_reference() {
    let v = vector();
    let cases = v["cases"].as_array().unwrap();
    let failed: Vec<String> = cases.iter().filter_map(|c| play(&v, c).err()).collect();
    assert!(
        failed.is_empty(),
        "{} of {} cases differ:\n{}",
        failed.len(),
        cases.len(),
        failed.join("\n\n")
    );
}

#[test]
fn the_host_canary_step_must_follow_the_chain() {
    let v = vector();
    let seed = seed_of(&v, "agent-1");
    let key = Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    let started = rules_json(&json!({
        "fn": "agentStart",
        "did": v["keys"]["agent-1"]["did"],
        "publicKey": v["keys"]["agent-1"]["publicKey"],
        "postQuantum": false,
        "sessionId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "audience": v["keys"]["vitals-1"]["did"],
    }))
    .unwrap();
    let mut host = Host {
        agent: started["agent"].clone(),
        key,
        kept: None,
    };
    let first = vouch_core::canary::new_secret().unwrap().to_string();
    let other = vouch_core::canary::new_secret().unwrap().to_string();
    let now = json!("2026-03-01T12:00:00Z");
    // The first heartbeat shows no secret.
    let e = host
        .signed_step(build_event(&now, &first, &Some(other.clone())), true)
        .unwrap_err();
    assert!(e.contains("shows no canary secret"), "{e}");
    host.signed_step(build_event(&now, &first, &None), true)
        .unwrap();
    // Later ones show the secret the last one promised, and no other.
    let next = vouch_core::canary::new_secret().unwrap().to_string();
    let e = host
        .signed_step(build_event(&now, &next, &None), true)
        .unwrap_err();
    assert!(e.contains("must show the canary secret"), "{e}");
    let e = host
        .signed_step(build_event(&now, &next, &Some(other)), true)
        .unwrap_err();
    assert!(e.contains("does not open the commitment"), "{e}");
    let sent = host
        .signed_step(build_event(&now, &next, &Some(first.clone())), true)
        .unwrap();
    assert_eq!(sent.unwrap()["canaryReveal"], json!(first));
    // A signature by another key is refused before anything is sent.
    let after = vouch_core::canary::new_secret().unwrap().to_string();
    host.key = Ed25519KeyPair::from_seed_slice(&[3u8; 32]).unwrap();
    let e = host
        .signed_step(build_event(&now, &after, &Some(next)), true)
        .unwrap_err();
    assert!(e.contains("does not verify"), "{e}");
}
