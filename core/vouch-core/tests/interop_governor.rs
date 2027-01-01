//! The governor of the core against Python (`vouch/profiles/governor`), from
//! `test-vectors/governor/vector.json`, made by
//! `scripts/gen_governor_vectors.py`. The tests play the host: they sign what
//! the core leaves to sign, keep the store, and stand in for the tools.

#![cfg(feature = "std")]

mod common;
use common::ed25519_only;
use std::collections::{HashMap, HashSet};

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};

use vouch_core::limits::rules_json;

fn vector() -> Value {
    serde_json::from_str(include_str!("../../../test-vectors/governor/vector.json")).unwrap()
}

fn rule(request: Value) -> Value {
    rules_json(&ed25519_only(&request)).unwrap_or_else(|e| panic!("{}: {e}", request["fn"]))
}

fn key_of(vector: &Value, name: &str) -> SigningKey {
    let seed = hex::decode(vector["people"][name]["seed"].as_str().unwrap()).unwrap();
    SigningKey::from_bytes(&seed.try_into().unwrap())
}

fn did(vector: &Value, name: &str) -> String {
    vector["people"][name]["did"].as_str().unwrap().into()
}

/// Sign what a rule left to sign, with the identity rule `attach`.
fn attach(made: &Value, key: &SigningKey) -> vouch_core::error::Result<Value> {
    let input = STANDARD
        .decode(made["signingInput"].as_str().unwrap())
        .unwrap();
    let out = vouch_core::identity::rules_json(&json!({
        "fn": "attach",
        "prepared": made["prepared"],
        "publicKey": STANDARD.encode(key.verifying_key().to_bytes()),
        "signature": STANDARD.encode(key.sign(&input).to_bytes()),
    }))?;
    Ok(out["credential"].clone())
}

/// The check at the tool, as a wrapper runs it: the resource for the guard,
/// then the rule in the guard's hook, then the replay store.
fn check_at_tool(mut request: Value, used: &mut HashSet<String>) -> Value {
    let call = rule(json!({
        "fn": "governor.task", "tool": request["tool"], "arguments": request["arguments"],
    }));
    if call["next"] == "done" {
        return call["answer"].clone();
    }
    let known = request.as_object_mut().unwrap().remove("source");
    if known.is_some() {
        request["epochs"] = json!({});
    }
    let mut out = rule(request.clone());
    if out["next"] == "epochs" {
        for did in out["dids"].as_array().unwrap() {
            let did = did.as_str().unwrap();
            let epoch = known.as_ref().unwrap().get(did).cloned();
            request["epochs"][did] = epoch.unwrap_or(Value::Null);
        }
        out = rule(request);
    }
    if out["next"] == "done" {
        return out["answer"].clone();
    }
    assert_eq!(out["next"], "mark");
    let mut mark = |slot: &Value| used.insert(slot["key"].as_str().unwrap().into());
    if !mark(&out["counted"]) {
        return out["ifReplayed"].clone();
    }
    for slot in out["slots"].as_array().unwrap() {
        if mark(slot) {
            return out["ifAllowed"].clone();
        }
    }
    out["ifUsedUp"].clone()
}

#[test]
fn the_check_at_the_tool_answers_as_python_does() {
    let v = vector();
    let cases = v["task"].as_array().unwrap();
    assert!(cases.len() >= 18);
    for case in cases {
        let mut used = HashSet::new();
        for step in case["steps"].as_array().unwrap() {
            let mut request = json!({
                "fn": "governor.task",
                "tool": step["tool"],
                "arguments": step["arguments"],
                "credential": step["credential"],
                "governor": did(&v, "governor"),
                "now": step["now"],
                "maxTaskSeconds": case["maxTaskSeconds"],
            });
            if let Some(amounts) = case.get("amounts") {
                request["amounts"] = amounts.clone();
            }
            if let Some(epochs) = case.get("epochs") {
                request["source"] = epochs.clone();
            }
            let got = check_at_tool(request, &mut used);
            let want = &step["expect"];
            let name = &case["name"];
            assert_eq!(got["allowed"], want["allowed"], "{name}: {got}");
            if want["allowed"] == false {
                assert_eq!(got["reason"], want["reason"], "{name}");
                if !want["detail"].is_null() {
                    assert_eq!(got["detail"], want["detail"], "{name}");
                }
                // The core names no error type of the host's source.
                let note = want["note"]
                    .as_str()
                    .map(|n| n.trim_end_matches(":OSError"));
                assert_eq!(got["note"].as_str(), note, "{name}");
            }
        }
    }
}

#[test]
fn an_ended_task_or_a_changed_call_is_refused() {
    let v = vector();
    let step = &v["task"][0]["steps"][0];
    let base = json!({
        "fn": "governor.task", "tool": step["tool"], "arguments": step["arguments"],
        "credential": step["credential"], "governor": did(&v, "governor"), "now": step["now"],
    });
    assert_eq!(rule(base.clone())["next"], "mark");
    for (name, value) in [
        ("now", json!("2099-01-01T00:00:00Z")),
        ("governor", json!(did(&v, "mallory"))),
        ("tool", json!("transfer")),
        ("arguments", json!("{\"to\": \"eve@evil.example\"}")),
        ("arguments", json!("{\"to\": \"a\", \"to\": \"b\"}")),
        ("arguments", json!("{\"credential\": \"x\"}")),
        ("arguments", json!("[1]")),
        ("arguments", json!("{\"n\": 100000000000000000000}")),
        ("arguments", json!("{\"n\": 1.2345678901234567e19}")),
        ("credential", json!("not json")),
    ] {
        let mut request = base.clone();
        request[name] = value.clone();
        let out = rule(request);
        assert_eq!(out["next"], "done", "{name} {value}");
        assert_eq!(out["answer"]["allowed"], false, "{name} {value}");
    }
}

#[test]
fn a_task_policy_compiles_to_pythons_grants() {
    let v = vector();
    let c = &v["compile"];
    let mut request = c["request"].clone();
    request["fn"] = json!("governor.compile");
    let out = rule(request.clone());
    assert_eq!(out["sources"], c["sources"]);
    assert_eq!(out["policyHash"], c["policyHash"]);
    let governor = key_of(&v, "governor");
    for (tool, intent) in c["intents"].as_object().unwrap() {
        assert_eq!(&out["grants"][tool]["intent"], intent, "{tool}");
        let grant = attach(&out["grants"][tool], &governor).unwrap();
        assert_eq!(grant["credentialSubject"]["intent"], *intent);
        // A grant signed with another key is not attached.
        assert!(attach(&out["grants"][tool], &key_of(&v, "mallory")).is_err());
    }
    for case in c["refused"].as_array().unwrap() {
        let mut bad = request.clone();
        for (name, value) in case["change"].as_object().unwrap() {
            bad[name] = value.clone();
        }
        assert!(rules_json(&bad).is_err(), "{}", case["name"]);
    }

    // The worker's own line names its post-quantum key in every task grant.
    let worker = request["worker"].as_str().unwrap();
    let key = vouch_core::multikey::encode_mldsa_public(&[7u8; 1312]).unwrap();
    let mut lined = request.clone();
    lined["worker"] = json!(format!("{worker}={key}"));
    for (tool, made) in rule(lined.clone())["grants"].as_object().unwrap() {
        assert_eq!(made["intent"]["delegatee"], worker, "{tool}");
        assert_eq!(made["intent"]["delegateeKeys"], json!({"mldsa": key}));
    }
    lined["worker"] = json!(format!("{worker}={}", &key[..key.len() - 8]));
    assert!(rules_json(&lined).is_err());

    // A call made and checked by the core alone, under the grant it compiled.
    let grant = attach(&out["grants"]["transfer"], &governor).unwrap();
    let standing: Value = serde_json::from_str(request["standing"].as_str().unwrap()).unwrap();
    let chain = json!([standing, grant]).to_string();
    let arguments = r#"{"to_account": "LANDLORD-7", "amount": 1200}"#;
    let call = rule(json!({
        "fn": "governor.prepareCall", "grant": chain, "tool": "transfer",
        "arguments": arguments, "target": "bank-tool",
        "anchors": v["signing"]["call"]["anchors"],
        "did": did(&v, "worker"), "now": request["now"],
    }));
    assert_eq!(call["intent"]["amount"], 1200);
    let credential = attach(&call, &key_of(&v, "worker")).unwrap();
    attach(&call["reasonedAction"], &key_of(&v, "worker")).unwrap();
    let answer = check_at_tool(
        json!({
            "fn": "governor.task", "tool": "transfer", "arguments": arguments,
            "credential": credential.to_string(), "governor": did(&v, "governor"),
            "now": request["now"],
        }),
        &mut HashSet::new(),
    );
    assert_eq!(answer["allowed"], true, "{answer}");
    // Over the cap, the worker's side refuses before signing.
    assert!(rules_json(&json!({
        "fn": "governor.prepareCall", "grant": chain, "tool": "transfer",
        "arguments": r#"{"to_account": "LANDLORD-7", "amount": 1201}"#, "target": "bank-tool",
        "anchors": v["signing"]["call"]["anchors"],
        "did": did(&v, "worker"), "now": request["now"],
    }))
    .is_err());
}

#[test]
fn the_worker_and_the_peer_sign_what_python_signs() {
    let v = vector();
    let c = &v["signing"]["call"];
    let call = rule(json!({
        "fn": "governor.prepareCall", "grant": c["grant"], "tool": c["tool"],
        "arguments": c["arguments"], "target": c["target"], "anchors": c["anchors"],
        "did": did(&v, "worker"), "now": c["now"],
    }));
    assert_eq!(
        call["prepared"]["credential"]["credentialSubject"],
        c["credentialSubject"]
    );
    assert_eq!(
        call["reasonedAction"]["prepared"]["credential"]["credentialSubject"],
        c["reasonedSubject"]
    );

    let p = &v["signing"]["peerMessage"];
    let message = rule(json!({
        "fn": "governor.request", "kind": "peerMessage", "content": p["content"],
        "scope": "data", "governor": did(&v, "governor"), "anchors": p["anchors"],
        "grant": p["grant"], "did": did(&v, "peer"), "now": p["now"],
    }));
    assert_eq!(
        message["prepared"]["credential"]["credentialSubject"],
        p["credentialSubject"]
    );
    attach(&message, &key_of(&v, "peer")).unwrap();
}

#[test]
fn a_critical_call_is_sealed_before_it_is_signed() {
    let v = vector();
    let c = &v["signing"]["call"];
    let mut request = json!({
        "fn": "governor.prepareCall", "grant": c["grant"], "tool": c["tool"],
        "arguments": c["arguments"], "target": c["target"], "anchors": c["anchors"],
        "did": did(&v, "worker"), "now": c["now"], "sealed": true,
    });
    let seal = rule(request.clone());
    assert_eq!(seal["next"], "seal");
    assert!(seal["committedDigest"].as_str().unwrap().starts_with('u'));
    request["escrowReceipt"] =
        json!(json!({"credentialSubject": {"depositedAt": c["now"]}}).to_string());
    let call = rule(request);
    let block = &call["prepared"]["credential"]["credentialSubject"]["justification"];
    assert_eq!(block["sealedAt"], c["now"]);
    assert_eq!(block["commitment"]["digest"], seal["committedDigest"]);
}

#[test]
fn every_input_gets_pythons_level() {
    let v = vector();
    let cases = v["levels"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for case in cases {
        let name = &case["name"];
        let results = case["results"].as_array().unwrap();
        let mut given: Vec<Value> = Vec::new();
        loop {
            let request = json!({
                "fn": "governor.levels", "request": case["request"],
                "owner": did(&v, "owner"), "worker": did(&v, "worker"), "results": given,
            });
            let out = rule(request.clone());
            if out["next"] == "done" {
                assert_eq!(out["assignment"], case["assignment"], "{name}");
                break;
            }
            assert_eq!(out["next"], "check", "{name}");
            assert!(out["resource"]
                .as_str()
                .unwrap()
                .starts_with("tool-governor:input/sha256:"));
            let result = results[given.len()].clone();
            if let Some(passport) = result.get("passport") {
                let mut judge = request;
                judge["judge"] = json!({ "passport": passport });
                let judged = rule(judge);
                // The hook refuses exactly what the guard was told to refuse.
                let refused = result["reason"] == "not a trusted input";
                assert_eq!(judged["allowed"], !refused, "{name}: {judged}");
                if refused {
                    assert_eq!(judged["reason"], result["detail"], "{name}");
                }
            }
            given.push(result);
        }
        assert_eq!(given.len(), results.len(), "{name}");
    }
}

// -- the worker's epoch -------------------------------------------------------

/// The governor's program and one tool, as a wrapper and `AuthorityEpochs`
/// would be.
struct Governor<'a> {
    v: &'a Value,
    store: HashMap<String, String>,
    held: Option<u64>,
    seen: Option<u64>,
    unsure: bool,
    mode: String,
    published: Vec<u64>,
}

impl Governor<'_> {
    fn publish(&mut self, made: &Value) -> Value {
        let state = attach(made, &key_of(self.v, "governor")).unwrap();
        let epoch = made["epoch"].as_u64().unwrap();
        self.published.push(epoch);
        match self.mode.as_str() {
            "fail" => return json!({"failed": true}),
            "deaf" => return json!({ "told": null }),
            "stuck" => return json!({"told": [self.held]}),
            _ => {}
        }
        let key = key_of(self.v, "governor").verifying_key().to_bytes();
        let ok = vouch_core::authority_state::verify_with(
            &state,
            &key,
            // The state in this file has the Ed25519 signature alone.
            vouch_core::record_proof::SecondProof::Skipped.with_key(None),
            state["validFrom"].as_str().unwrap(),
            30,
        )
        .unwrap();
        assert!(ok.proof_valid && ok.time_valid);
        self.held = Some(self.held.unwrap_or(0).max(epoch));
        json!({"told": [self.held]})
    }

    /// The loop a wrapper runs. Returns the finished answer.
    fn run(&mut self, op: &str) -> Value {
        let mut base = json!({
            "fn": "governor.epoch", "op": op, "governor": did(self.v, "governor"),
            "worker": did(self.v, "worker"), "now": "2026-12-27T00:00:00Z",
            "cancelUnsure": self.unsure,
        });
        let mut state = Value::Null;
        let mut published = Value::Null;
        let mut stored = None;
        for _ in 0..40 {
            let mut request = base.clone();
            if let Some(seen) = self.seen {
                request["seen"] = json!(seen);
            }
            for (name, value) in [("state", &state), ("published", &published)] {
                if !value.is_null() {
                    request[name] = value.clone();
                }
            }
            if let Some(stored) = &stored {
                request["stored"] = Value::clone(stored);
            }
            let out = rule(request);
            match out["next"].as_str().unwrap() {
                "read" => {
                    let key = out["key"].as_str().unwrap();
                    stored = Some(json!({ key: self.store.get(key) }));
                }
                "publish" => {
                    // Stored before it is published.
                    let epoch = out["epoch"].as_u64().unwrap();
                    let record: Value =
                        serde_json::from_str(self.store.values().next().unwrap()).unwrap();
                    assert!(record["epoch"].as_u64().unwrap() >= epoch);
                    state = out["state"].clone();
                    published = self.publish(&out);
                    stored = None;
                }
                "swap" => {
                    let key = out["key"].as_str().unwrap().to_string();
                    assert_eq!(
                        self.store.get(&key).map(String::as_str),
                        out["old"].as_str()
                    );
                    self.store.insert(key, out["new"].as_str().unwrap().into());
                    stored = None;
                    self.hear(&published);
                    match out.get("then") {
                        Some(then) => {
                            state = then.clone();
                            published = Value::Null;
                        }
                        None => return out["ifSwapped"].clone(),
                    }
                }
                "done" => {
                    self.hear(&published);
                    base["op"] = Value::Null;
                    return out["answer"].clone();
                }
                other => panic!("{other}"),
            }
        }
        panic!("the loop did not end");
    }

    fn hear(&mut self, published: &Value) {
        let told = published["told"].as_array().into_iter().flatten();
        if let Some(high) = told.filter_map(Value::as_u64).max() {
            self.seen = Some(self.seen.unwrap_or(0).max(high));
        }
    }
}

#[test]
fn start_cancel_and_restart_go_as_pythons_do() {
    let v = vector();
    let cases = v["epoch"].as_array().unwrap();
    assert!(cases.len() >= 9);
    for case in cases {
        let name = &case["name"];
        let mut governor = Governor {
            v: &v,
            store: HashMap::new(),
            held: None,
            seen: None,
            unsure: false,
            mode: "ok".into(),
            published: Vec::new(),
        };
        let mut saved = None;
        for (at, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let op = step["op"].as_str().unwrap();
            match op {
                "new" => governor.seen = None,
                "mode" => governor.mode = step["mode"].as_str().unwrap().into(),
                "save" => saved = Some(governor.store.clone()),
                "restore" => governor.store = saved.clone().unwrap(),
                "wipe" => governor.store.clear(),
                _ => {
                    let before = governor.published.len();
                    let answer = governor.run(op);
                    let at = format!("{name}, step {at} ({op}): {answer}");
                    assert_eq!(answer["allowed"], step["ok"], "{at}");
                    if step["ok"] == true {
                        assert_eq!(answer["numbers"]["epoch"], step["epoch"], "{at}");
                    }
                    assert_eq!(
                        json!(governor.published[before..]),
                        step["published"],
                        "{at}"
                    );
                    let stored = governor.store.values().next().map(String::as_str);
                    assert_eq!(stored, step["stored"].as_str(), "{at}");
                }
            }
        }
    }
}

#[test]
fn a_cancel_that_was_not_stored_is_finished_before_a_start() {
    let v = vector();
    let mut governor = Governor {
        v: &v,
        store: HashMap::new(),
        held: None,
        seen: None,
        unsure: false,
        mode: "ok".into(),
        published: Vec::new(),
    };
    assert_eq!(governor.run("start")["numbers"]["epoch"], 0);
    // The store did not answer the cancel: the wrapper is told to remember.
    let first = rule(json!({
        "fn": "governor.epoch", "op": "cancel", "governor": did(&v, "governor"),
        "worker": did(&v, "worker"), "now": "2026-12-27T00:00:00Z",
    }));
    assert_eq!(first["next"], "read");
    assert_eq!(first["ifFailed"]["unstored"], true);
    governor.unsure = true;
    assert_eq!(governor.run("read")["allowed"], false);
    assert_eq!(governor.run("start")["numbers"]["epoch"], 1);
    governor.unsure = false;
    assert_eq!(governor.run("read")["numbers"]["epoch"], 1);
}

#[test]
fn a_record_that_cannot_be_read_and_a_wild_tool_are_refused() {
    let v = vector();
    let mut governor = Governor {
        v: &v,
        store: HashMap::new(),
        held: None,
        seen: None,
        unsure: false,
        mode: "ok".into(),
        published: Vec::new(),
    };
    governor.run("start");
    governor.held = Some(5_000_000);
    governor.mode = "ok".into();
    let answer = governor.run("cancel");
    assert_eq!(
        answer["reasons"],
        json!(["epoch_not_confirmed"]),
        "{answer}"
    );
    assert_eq!(governor.run("read")["allowed"], false);
    for value in governor.store.values_mut() {
        *value = value.replace("\"open\":false", "\"open\":0");
    }
    let answer = governor.run("cancel");
    assert_eq!(answer["reasons"], json!(["limit_record_unreadable"]));
}

// -- the decision record ------------------------------------------------------

#[test]
fn the_decision_record_is_pythons_and_only_its_signature_verifies() {
    let v = vector();
    let c = &v["record"];
    let mut request = c["request"].clone();
    request["fn"] = json!("governor.record");
    assert_eq!(rule(request.clone())["record"], c["record"]);
    // An allow needs grants.
    request["grants"] = json!({});
    assert!(rules_json(&request).is_err());
    for case in c["verify"].as_array().unwrap() {
        let out = rule(json!({
            "fn": "governor.verifyRecord", "record": case["record"],
            "governor": did(&v, "governor"),
        }));
        assert_eq!(out["ok"], case["ok"], "{}", case["name"]);
        assert_eq!(out["reason"], case["reason"], "{}", case["name"]);
    }
}

/// The guard policies the governor writes keep the default rule, so a
/// credential needs both proofs, and carry the pins in `trust.keys`: a
/// did:key names only its Ed25519 key, so its ML-DSA key comes from its pin.
#[test]
fn the_governor_policies_keep_the_default_rule_and_carry_the_pins() {
    let v = vector();
    let owner = did(&v, "owner");
    let input = rule(json!({
        "fn": "governor.request", "kind": "inputPolicy", "owner": owner,
        "governor": did(&v, "governor"), "keys": v["pins"],
    }));
    let tool = rule(json!({
        "fn": "governor.request", "kind": "toolPolicy", "owner": owner, "target": "mail",
        "tools": {"send_email": "routine"}, "keys": v["pins"],
    }));
    for policy in [&input["policy"], &tool["policy"]] {
        assert!(
            policy["credential"].get("requirePostQuantum").is_none(),
            "{policy}"
        );
        assert_eq!(
            policy["trust"],
            json!({"roots": [owner], "keys": v["pins"]})
        );
    }
    assert_eq!(input["policy"]["credential"]["maxLifetime"], json!("10m"));
    let bare = rule(json!({
        "fn": "governor.request", "kind": "toolPolicy", "owner": owner, "target": "mail",
        "tools": {"send_email": "routine"},
    }));
    assert_eq!(bare["policy"]["trust"], json!({"roots": [owner]}));
    for keys in [json!([]), json!("z6Mk"), json!(7)] {
        assert!(rules_json(&json!({
            "fn": "governor.request", "kind": "toolPolicy", "owner": owner, "target": "mail",
            "tools": {"send_email": "routine"}, "keys": keys,
        }))
        .is_err());
    }
}

/// The identity rule `attach` adds the ML-DSA proof beside the host's
/// Ed25519 one when it is handed the signer's ML-DSA keys, and refuses
/// `postQuantum` with no keys.
#[test]
fn attach_adds_the_ml_dsa_proof_with_the_keys() {
    let v = vector();
    let c = &v["signing"]["call"];
    let call = rule(json!({
        "fn": "governor.prepareCall", "grant": c["grant"], "tool": c["tool"],
        "arguments": c["arguments"], "target": c["target"], "anchors": c["anchors"],
        "did": did(&v, "worker"), "now": c["now"],
    }));
    let key = key_of(&v, "worker");
    let input = STANDARD
        .decode(call["signingInput"].as_str().unwrap())
        .unwrap();
    let base = json!({
        "fn": "attach",
        "prepared": call["prepared"],
        "publicKey": STANDARD.encode(key.verifying_key().to_bytes()),
        "signature": STANDARD.encode(key.sign(&input).to_bytes()),
    });
    let person = &v["people"]["worker"];
    let mut both = base.clone();
    both["mldsaSecretKey"] = person["mldsaSecretKey"].clone();
    both["mldsaPublicKey"] = person["mldsaPublicKey"].clone();
    let out = vouch_core::identity::rules_json(&both).unwrap();
    let proofs = out["credential"]["proof"].as_array().unwrap();
    let suites: Vec<&str> = proofs
        .iter()
        .map(|p| p["cryptosuite"].as_str().unwrap())
        .collect();
    assert_eq!(suites, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    assert!(proofs[1]["verificationMethod"]
        .as_str()
        .unwrap()
        .ends_with("#key-2"));
    let mut no_keys = base.clone();
    no_keys["postQuantum"] = json!(true);
    assert!(vouch_core::identity::rules_json(&no_keys).is_err());
    let mut wrong = both.clone();
    wrong["mldsaPublicKey"] = v["people"]["peer"]["mldsaPublicKey"].clone();
    assert!(vouch_core::identity::rules_json(&wrong).is_err());
    let alone = vouch_core::identity::rules_json(&base).unwrap();
    assert!(alone["credential"]["proof"].is_object());
}
