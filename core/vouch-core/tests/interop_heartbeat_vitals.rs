//! The vitals service against the shared vectors
//! (test-vectors/heartbeat-vitals): every case of `vector.json` and
//! `random.json`, played step by step through the JSON entry every language
//! calls (`vitalsStart`, then `vitalsStep`), with the same answers, the same
//! stored sessions and the same lineage records as the Python reference.

#![cfg(feature = "std")]

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fs;

use vouch_core::heartbeat::rules_json;

fn file(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/heartbeat-vitals/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    vouch_core::jcs::parse_deep(&fs::read_to_string(path).expect("read the vector"))
        .expect("parse it")
}

fn sha(value: &Value) -> Value {
    match value.as_str() {
        Some(text) => Value::from(hex(&Sha256::digest(text.as_bytes()))),
        None => value.clone(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn rule(request: Value) -> Value {
    rules_json(&request).unwrap_or_else(|e| panic!("the rule refused: {e}"))
}

/// A reason as compared: words after a `schema_invalid:`,
/// `canary_chain_error:` or `behavioral_digest_invalid:` are the reference's
/// own.
fn reason_kind(reason: &Value) -> Value {
    let text = reason.as_str().unwrap_or_default();
    for prefix in [
        "schema_invalid:",
        "canary_chain_error:",
        "behavioral_digest_invalid:",
    ] {
        if text.starts_with(prefix) {
            return Value::from(prefix);
        }
    }
    Value::from(text)
}

fn reasons(list: &Value) -> Value {
    Value::Array(list.as_array().unwrap().iter().map(reason_kind).collect())
}

fn session_view(state: &Value) -> Value {
    let Some(state) = state.as_object() else {
        return Value::Null;
    };
    let mut out = Map::new();
    for (k, v) in state {
        match k.as_str() {
            "last_heartbeat" => {
                out.insert("last_heartbeat_sha256".into(), sha(v));
            }
            "evidence" => {
                let list = v
                    .as_array()
                    .map(|l| l.iter().map(sha).collect())
                    .unwrap_or_default();
                out.insert("evidence_sha256".into(), Value::Array(list));
            }
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(out)
}

fn lineage_view(view: &Value) -> Value {
    let head = match view["head"].as_object() {
        Some(h) => json!({
            "session": h["session"],
            "key": h["key"],
            "opening_sha256": sha(h.get("opening").unwrap_or(&Value::Null)),
        }),
        None => Value::Null,
    };
    let mut out = json!({"head": head, "frozenKeys": view["frozenKeys"]});
    if view["authority"].as_array().is_some_and(|a| !a.is_empty()) {
        out["authority"] = view["authority"].clone();
    }
    out
}

/// When the chain head's session started and last beat, as kept with
/// lapseRequiresReset (checked here only: the SDKs leave it out).
fn lineage_times(view: &Value) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(h) = view["head"].as_object() {
        for k in ["at", "seen"] {
            if let Some(v) = h.get(k) {
                out.insert(k.into(), v.clone());
            }
        }
    }
    out
}

fn answer_view(answer: &Value, quorum: bool) -> Value {
    let evidence: Vec<Value> = answer["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| Value::from(String::from_utf8(vouch_core::jcs::canonicalize(e)).unwrap()))
        .collect();
    let mut pass = answer["livePass"].clone();
    if !quorum {
        if let Some(p) = pass.as_object_mut() {
            p.remove("id");
        }
    }
    json!({
        "ok": answer["ok"],
        "reasons": reasons(&answer["reasons"]),
        "warnings": answer["warnings"],
        "evidence": evidence,
        "equivocation": answer["equivocation"],
        "lineageHead": answer["lineageHead"],
        "livePass": pass,
    })
}

fn expect_view(expect: &Value, quorum: bool) -> Value {
    let mut want = expect.clone();
    want["reasons"] = reasons(&expect["reasons"]);
    if !quorum {
        if let Some(p) = want["livePass"].as_object_mut() {
            p.remove("id");
        }
    }
    want
}

struct Played {
    vitals: Value,
}

impl Played {
    fn step(&mut self, now: &str, event: Value) -> Value {
        let out =
            rule(json!({"fn": "vitalsStep", "vitals": self.vitals, "now": now, "event": event}));
        self.vitals = out["vitals"].clone();
        out["answer"].clone()
    }
}

fn play(case: &Value) -> Result<(), String> {
    let name = case["name"].as_str().unwrap();
    let quorum = case["settings"]["quorumMembers"]
        .as_array()
        .is_some_and(|m| !m.is_empty());
    let mut settings = case["settings"].clone();
    settings["agentKeys"] = case["agentKeys"].clone();
    settings["revoked"] = case["revoked"].clone();
    let steps = case["steps"].as_array().unwrap();
    let mut start = json!({"fn": "vitalsStart", "settings": settings, "now": steps[0]["now"]});
    if let Some(journal) = case.get("journal") {
        start["journal"] = journal.clone();
    }
    let mut played = Played {
        vitals: rule(start)["vitals"].clone(),
    };
    for (number, step) in steps.iter().enumerate() {
        let now = step["now"].as_str().unwrap();
        let event = &step["event"];
        let mut got = Map::new();
        match event["type"].as_str().unwrap() {
            "heartbeat" => {
                let answer = played.step(now, event.clone());
                got.insert("expect".into(), answer_view(&answer, quorum));
                let body: Value = vouch_core::jcs::parse_deep(event["request"].as_str().unwrap())
                    .unwrap_or(Value::Null);
                if let (Some(did), Some(sid)) =
                    (body["subject_did"].as_str(), body["session_id"].as_str())
                {
                    let state = played.step(
                        now,
                        json!({"type": "session", "did": did, "sessionId": sid}),
                    );
                    got.insert("session".into(), session_view(&state["session"]));
                    let view = played.step(now, json!({"type": "lineage", "did": did}));
                    got.insert("lineage".into(), lineage_view(&view));
                    let times = lineage_times(&view);
                    if !times.is_empty() {
                        got.insert("lineageTimes".into(), Value::Object(times));
                    }
                }
            }
            "authorityState" => {
                got.insert("expect".into(), played.step(now, event.clone()));
            }
            "reset" => {
                got.insert("expect".into(), played.step(now, event.clone()));
                let did = event["did"].as_str().unwrap();
                if let Some(sid) = event["sessionId"].as_str() {
                    let state = played.step(
                        now,
                        json!({"type": "session", "did": did, "sessionId": sid}),
                    );
                    got.insert("session".into(), session_view(&state["session"]));
                }
                let view = played.step(now, json!({"type": "lineage", "did": did}));
                got.insert("lineage".into(), lineage_view(&view));
            }
            other => return Err(format!("{name}: unknown event {other}")),
        }
        let mut want = Map::new();
        for k in ["expect", "session", "lineage", "lineageTimes"] {
            if let Some(v) = step.get(k) {
                want.insert(k.into(), v.clone());
            }
        }
        if event["type"] == "heartbeat" {
            want.insert("expect".into(), expect_view(&step["expect"], quorum));
        }
        let (got, want) = (Value::Object(got), Value::Object(want));
        if got != want {
            return Err(format!(
                "{name}, step {number}\n got: {}\nwant: {}",
                serde_json::to_string(&got).unwrap(),
                serde_json::to_string(&want).unwrap()
            ));
        }
    }
    Ok(())
}

fn play_file(name: &str) {
    let data = file(name);
    let mut failed = Vec::new();
    let cases = data["cases"].as_array().unwrap();
    for case in cases {
        if let Err(e) = play(case) {
            failed.push(e);
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} cases differ:\n{}",
        failed.len(),
        cases.len(),
        failed.join("\n\n")
    );
}

#[test]
fn every_scripted_case_answers_as_the_reference() {
    play_file("vector.json");
}

#[test]
fn every_random_walk_answers_as_the_reference() {
    play_file("random.json");
}
