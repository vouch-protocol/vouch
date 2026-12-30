//! verifyStep: verifying a credential in rounds, the host fetching what it is
//! asked for. The tests attack the rounds: a stranger that would make us
//! fetch, a failed fetch, an answer nobody asked for, a request that names
//! secrets. With `VOUCH_VERIFY_CASES` set to a file of cases the Python
//! reference answered, no case is valid here that Python refused.

#![cfg(feature = "std")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::identity::rules_json;
use vouch_core::keys::Ed25519KeyPair;

const NOW: &str = "2026-12-24T12:00:00.123456Z";
const WEB: &str = "did:web:agent.example";

fn call(request: &Value) -> Result<Value, String> {
    rules_json(request).map_err(|e| e.to_string())
}

fn keys(seed: u8, did: Option<&str>) -> Value {
    let pair = Ed25519KeyPair::from_seed(&[seed; 32]);
    json!({
        "did": did.map_or_else(|| pair.did_key(), String::from),
        "ed25519Seed": STANDARD.encode([seed; 32]),
        "ed25519PublicKey": STANDARD.encode(pair.public_key()),
    })
}

fn public(k: &Value) -> Value {
    json!({"did": k["did"], "ed25519PublicKey": k["ed25519PublicKey"]})
}

/// These identities hold an Ed25519 key alone, so they sign with that proof
/// alone.
fn sign(k: &Value, s: Value) -> String {
    let answer =
        call(&json!({"fn": "sign", "keys": k, "now": NOW, "sign": s, "postQuantum": false}))
            .unwrap();
    answer["credential"].to_string()
}

/// The DID document of a did:web identity, as `vouch init` writes it.
fn document(k: &Value) -> Value {
    let did = k["did"].as_str().unwrap();
    let raw = STANDARD
        .decode(k["ed25519PublicKey"].as_str().unwrap())
        .unwrap();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"],
        "id": did,
        "verificationMethod": [{"id": format!("{did}#key-1"), "type": "JsonWebKey2020", "controller": did,
                                "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": x}}],
        "authentication": [format!("{did}#key-1")],
        "assertionMethod": [format!("{did}#key-1")],
    })
}

/// A verifyStep request. The credentials here carry the Ed25519 proof alone,
/// so the request opts out of requiring the post-quantum proof unless `more`
/// says otherwise.
fn step(credential: &str, more: Value) -> Value {
    let mut request = json!({"fn": "verifyStep", "credential": credential, "now": NOW, "own": null,
                             "trusted": {}, "checkStatus": false, "can": ["documents", "logs", "statusLists"],
                             "answers": {}, "requirePostQuantum": false});
    for (name, value) in more.as_object().unwrap() {
        request[name] = value.clone();
    }
    request
}

/// Runs the rounds; `host` answers each fetch and `store` the mark. Returns
/// the outcome and how many rounds fetched.
fn run(mut request: Value, host: &Value, store: &str) -> (Value, usize) {
    let mut fetches = 0;
    for _ in 0..=64 {
        let answer = call(&request).unwrap();
        match answer["next"].as_str().unwrap() {
            "fetch" => {
                fetches += 1;
                for (kind, names) in answer["fetch"].as_object().unwrap() {
                    for name in names.as_array().unwrap() {
                        let name = name.as_str().unwrap();
                        assert!(
                            request["answers"]
                                .get(kind)
                                .and_then(|k| k.get(name))
                                .is_none(),
                            "asked twice"
                        );
                        request["answers"][kind][name] =
                            host[kind].get(name).cloned().unwrap_or(Value::Null);
                    }
                }
            }
            "mark" => {
                assert!(answer["seen"].is_object());
                let pick = match store {
                    "used" => "ifUsed",
                    "fails" => "ifFailed",
                    _ => "ifFirst",
                };
                return (answer[pick].clone(), fetches);
            }
            "done" => {
                assert!(answer["seen"].is_object());
                return (answer["outcome"].clone(), fetches);
            }
            other => panic!("next is {other}"),
        }
    }
    panic!("more than 64 rounds")
}

/// A root, a grant from it to a did:web agent, and a credential the agent
/// signed under the grant.
fn chained() -> (Value, Value, String) {
    let root = keys(3, None);
    let agent = keys(2, Some(WEB));
    let grant = sign(
        &root,
        json!({"action": "read", "target": "files", "resource": "reports", "delegatee": WEB}),
    );
    let grant: Value = serde_json::from_str(&grant).unwrap();
    let s = json!({"action": "read", "target": "files", "resource": "reports/q3", "parentCredential": grant});
    (root, agent.clone(), sign(&agent, s))
}

#[test]
fn a_stranger_is_refused_before_anything_is_fetched() {
    let stranger = keys(4, Some("did:web:stranger.example"));
    let credential = sign(
        &stranger,
        json!({"action": "read", "target": "files", "resource": "x"}),
    );
    let me = keys(1, None);
    let (outcome, fetches) = run(
        step(&credential, json!({"own": public(&me)})),
        &json!({}),
        "fresh",
    );
    assert_eq!(fetches, 0);
    assert_eq!(
        outcome["reason"],
        "the issuer is not one of the trusted keys"
    );
    assert_eq!(
        (outcome["issuer"].clone(), outcome["passport"].clone()),
        (Value::Null, Value::Null)
    );
}

#[test]
fn a_chain_is_followed_one_document_at_a_time() {
    let (root, agent, credential) = chained();
    let host = json!({"documents": {WEB: document(&agent)}});
    let request = step(
        &credential,
        json!({"own": public(&root), "trustedRoot": root["did"]}),
    );
    let (outcome, fetches) = run(request.clone(), &host, "fresh");
    assert_eq!(outcome["valid"], true, "{outcome}");
    assert_eq!(fetches, 1);
    assert_eq!(outcome["passport"]["issuer"], WEB);

    // A failed fetch, or the wrong key in the document, is a refusal.
    let (failed, _) = run(request.clone(), &json!({"documents": {WEB: null}}), "fresh");
    assert_eq!(failed["valid"], false);
    let wrong = json!({"documents": {WEB: document(&keys(5, Some(WEB)))}});
    assert_eq!(run(request.clone(), &wrong, "fresh").0["valid"], false);
    for junk in [json!("{not json"), json!(5), json!([])] {
        assert_eq!(
            run(request.clone(), &json!({"documents": {WEB: junk}}), "fresh").0["valid"],
            false
        );
    }
    // An answer nobody asked for is not taken.
    let mut extra = request.clone();
    extra["answers"] =
        json!({"documents": {WEB: document(&agent), "did:web:other.example": document(&agent)}});
    let refused = call(&extra);
    assert!(refused.is_err() || refused.unwrap()["outcome"]["valid"] == false);
    // A root nobody trusts: the chain does not start anywhere.
    let me = keys(1, None);
    let (untrusted, _) = run(
        step(
            &credential,
            json!({"own": public(&me), "trustedRoot": me["did"]}),
        ),
        &host,
        "fresh",
    );
    assert_eq!(untrusted["valid"], false);
}

#[test]
fn a_trusted_issuer_is_checked_with_the_key_it_was_given() {
    let agent = keys(2, Some(WEB));
    let credential = sign(
        &agent,
        json!({"action": "read", "target": "files", "resource": "x"}),
    );
    let trusted = |k: &Value| json!({WEB: {"ed25519": k["ed25519PublicKey"]}});
    // Its document is read too, and it still verifies when the fetch fails.
    let (ok, fetches) = run(
        step(&credential, json!({"trusted": trusted(&agent)})),
        &json!({}),
        "fresh",
    );
    assert_eq!((ok["valid"].clone(), fetches), (json!(true), 1), "{ok}");
    // The trusted key is the only key: a document that names the signer's key
    // does not help when the trusted key is another.
    let other = keys(6, Some(WEB));
    let host = json!({"documents": {WEB: document(&agent)}});
    let (refused, _) = run(
        step(&credential, json!({"trusted": trusted(&other)})),
        &host,
        "fresh",
    );
    assert_eq!(refused["valid"], false);
    // Its post-quantum key, when given, is required.
    let ml = call(&json!({"fn": "create", "postQuantumSuites": ["mldsa44-jcs-2024"]})).unwrap()
        ["keys"]
        .clone();
    let with_ml =
        json!({WEB: {"ed25519": agent["ed25519PublicKey"], "mldsa": ml["mldsaPublicKey"]}});
    assert_eq!(
        run(
            step(&credential, json!({"trusted": with_ml})),
            &json!({}),
            "fresh"
        )
        .0["valid"],
        false
    );
}

#[test]
fn settings_are_checked_before_the_credential() {
    let me = keys(1, None);
    let credential = sign(
        &me,
        json!({"action": "read", "target": "files", "resource": "x"}),
    );
    let base = json!({"own": public(&me)});
    let wrong = |more: Value| {
        let mut request = step(&credential, base.clone());
        for (name, value) in more.as_object().unwrap() {
            request[name] = value.clone();
        }
        call(&request).expect_err(&more.to_string())
    };
    wrong(json!({"own": me}));
    wrong(json!({"trusted": {me["did"].as_str().unwrap(): {"ed25519": me["ed25519PublicKey"]}}}));
    wrong(json!({"trustedRoots": [me["did"]]}));
    wrong(json!({"trustedRoot": null}));
    wrong(json!({"checkStatus": "yes"}));
    wrong(json!({"can": ["documents", "everything"]}));
    wrong(json!({"requirePostQuantum": 1}));
    wrong(json!({"requireSuites": ["rsa"]}));
    wrong(json!({"expectedResource": 5}));
    wrong(json!({"fetchHosts": ["a.example/path"]}));
    wrong(json!({"colour": "red"}));
    wrong(json!({"credential": {"a": 1}}));
    wrong(json!({"now": "soon"}));
    wrong(json!({"trusted": {"did:web:x.example": {"ed25519": "AAAA"}}}));
    let mut request = step(&credential, base);
    request.as_object_mut().unwrap().remove("answers");
    assert!(call(&request).is_err());
}

#[test]
fn what_the_credential_says_decides_the_outcome() {
    let me = keys(1, None);
    let own = json!({"own": public(&me)});
    let s =
        json!({"action": "read", "target": "files", "resource": "reports/q3", "validSeconds": 60});
    let credential = sign(&me, s);
    let check = |text: &str, more: Value| {
        let mut request = step(text, own.clone());
        for (name, value) in more.as_object().unwrap() {
            request[name] = value.clone();
        }
        run(request, &json!({}), "fresh").0
    };
    assert_eq!(check(&credential, json!({}))["valid"], true);
    assert_eq!(
        check(&credential, json!({"now": "2026-12-24T12:05:00Z"}))["reason"],
        "the credential expired"
    );
    assert_eq!(
        check(&credential, json!({"expectedResource": "reports/q3"}))["valid"],
        true
    );
    assert_eq!(
        check(&credential, json!({"expectedResource": "reports/q4"}))["valid"],
        false
    );
    assert_eq!(
        check(&credential, json!({"requirePostQuantum": true}))["valid"],
        false
    );
    // Left out, the post-quantum proof is required.
    assert_eq!(
        check(&credential, json!({"requirePostQuantum": null}))["reason"],
        "a post-quantum proof is required"
    );
    let deep = format!("{}{}", "[".repeat(70), "]".repeat(70));
    assert_eq!(
        check(&deep, json!({}))["reason"],
        "the credential is not a JSON object"
    );
    // A credential that lives for days is shown many times, so it is not marked.
    let long = sign(
        &me,
        json!({"action": "read", "target": "files", "resource": "x", "validSeconds": 172800}),
    );
    let answer = call(&step(&long, own.clone())).unwrap();
    assert_eq!(answer["next"], "done");
    assert_eq!(answer["outcome"]["valid"], true);
}

#[test]
fn every_python_verify_case_comes_out_no_looser() {
    let Ok(path) = std::env::var("VOUCH_VERIFY_CASES") else {
        eprintln!("VOUCH_VERIFY_CASES is not set: the Python cases are not run");
        return;
    };
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (mut same, mut same_reason) = (0, 0);
    let (mut looser, mut stricter, mut other_words) = (Vec::new(), Vec::new(), Vec::new());
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut request = case["request"].clone();
        request["answers"] = json!({});
        let (outcome, _) = run(request, &case["host"], case["store"].as_str().unwrap());
        let python = &case["python"];
        match (
            python["valid"].as_bool().unwrap(),
            outcome["valid"].as_bool().unwrap(),
        ) {
            (false, true) => looser.push(format!("{name}: Python said {python}")),
            (true, false) => stricter.push(format!("{name}: {}", outcome["reason"])),
            (theirs, _) => {
                same += 1;
                if !theirs && python["reason"] != outcome["reason"] {
                    other_words.push(format!(
                        "{name}: Python {} / here {}",
                        python["reason"], outcome["reason"]
                    ));
                } else {
                    same_reason += 1;
                }
            }
        }
    }
    eprintln!(
        "{same} the same ({same_reason} in the same words), {} refused here only",
        stricter.len()
    );
    for s in stricter.iter().chain(&other_words) {
        eprintln!("  {s}");
    }
    assert!(
        looser.is_empty(),
        "valid here, refused by Python:\n{}",
        looser.join("\n")
    );
}

/// `reply` without the help of its outcomes, once each help is found to be
/// the help table's for its reason. The shared cases hold no help: it lives
/// in test-vectors/refusal-help.
fn without_help(mut reply: Value) -> Value {
    for name in ["outcome", "ifFirst", "ifUsed", "ifFailed"] {
        let one = match name {
            "outcome" if reply.get("valid").is_some() => &mut reply,
            _ => match reply.get_mut(name) {
                Some(one) => one,
                None => continue,
            },
        };
        let Some(outcome) = one.as_object_mut() else {
            continue;
        };
        let help = outcome.remove("help").expect("an outcome has help");
        let want = outcome["reason"]
            .as_str()
            .and_then(|reason| vouch_core::help::help_for(reason, None));
        assert_eq!(help, json!(want), "{}", outcome["reason"]);
    }
    reply
}

fn shared(file: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/verify-steps/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The request of one round of a shared case.
fn shared_request(case: &Value, answers: &Value) -> Value {
    let mut request = json!({"fn": "verifyStep", "answers": answers});
    for name in [
        "credential",
        "now",
        "own",
        "trusted",
        "trustedRoot",
        "checkStatus",
        "requirePostQuantum",
        "requireSuites",
        "expectedResource",
        "clockSkewSeconds",
        "fetchHosts",
        "can",
    ] {
        if let Some(v) = case.get(name) {
            request[name] = v.clone();
        }
    }
    request
}

#[test]
fn every_shared_round_gets_the_same_reply() {
    let cases = shared("vector.json");
    let by_name = |name: &str| {
        cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()
            .clone()
    };
    let steps = shared("steps.json");
    let (mut rounds, mut wrong) = (0, Vec::new());
    for steps in steps["cases"].as_array().unwrap() {
        let case = by_name(steps["case"].as_str().unwrap());
        for (i, round) in steps["rounds"].as_array().unwrap().iter().enumerate() {
            let reply = call(&shared_request(&case, &round["answers"])).map(without_help);
            if reply.as_ref() != Ok(&round["reply"]) {
                wrong.push(format!(
                    "{} (round {i}): {reply:?}\n  want {}",
                    case["name"], round["reply"]
                ));
            }
            rounds += 1;
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {rounds} rounds differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(rounds >= 94, "only {rounds} rounds");
}

#[test]
fn every_shared_case_ends_as_written() {
    let cases = shared("vector.json");
    let mut wrong = Vec::new();
    for case in cases["cases"].as_array().unwrap() {
        let store = match case["store"].as_str().unwrap() {
            "used" => "used",
            "error" => "fails",
            _ => "fresh",
        };
        let (outcome, _) = run(shared_request(case, &json!({})), &case["answers"], store);
        let outcome = without_help(outcome);
        if outcome != case["expect"] {
            wrong.push(format!("{}: {}", case["name"], outcome["reason"]));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} cases differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn an_answer_nobody_asked_for_is_a_host_fault_on_a_no_too() {
    let cases = shared("vector.json");
    let case = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "a status list that says revoked")
        .unwrap();
    let answers = &case["answers"];
    let as_given = call(&shared_request(case, answers)).unwrap();
    assert_eq!(as_given["outcome"]["reason"], "revoked", "{as_given}");
    // The same list again, under an address the core never asked for.
    let list = answers["statusLists"]["https://agent.example/status/1"].clone();
    let mut more = answers.clone();
    more["statusLists"]["https://x.example/l"] = list;
    let reply = call(&shared_request(case, &more)).unwrap();
    assert_eq!(reply["next"], "done", "{reply}");
    assert_eq!(reply["outcome"]["valid"], false);
    assert_eq!(reply["outcome"]["reason"], "the credential did not verify");
    assert_eq!(reply["outcome"]["keep"], json!([]));
}

fn shared_case(name: &str) -> Value {
    shared("vector.json")["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
        .clone()
}

#[test]
fn a_trusted_name_is_a_did_as_written() {
    let case = shared_case("its own credential");
    let key = case["own"]["ed25519PublicKey"].clone();
    for name in ["root.example", "root.example:8443", "localhost"] {
        let mut request = shared_request(&case, &json!({}));
        request["trusted"] = json!({ name: {"ed25519": key} });
        let error = call(&request).unwrap_err();
        assert!(
            error.contains("trusted names something that is not a DID"),
            "{name}: {error}"
        );
    }
    let mut request = shared_request(&case, &json!({}));
    request["trusted"] = json!({"did:web:root.example": {"ed25519": key}});
    assert!(call(&request).is_ok());
}

#[test]
fn its_own_credential_takes_a_document_of_another_did_as_one_not_fetched() {
    let case = shared_case("post-quantum: it holds nothing, its credential carries nothing");
    let did = "did:web:agent.example";
    let given = case["answers"]["documents"][did].clone();
    let mut wrong = Vec::new();
    for id in [json!([did]), json!("did:web:evil.example"), Value::Null] {
        let mut document = given.clone();
        match &id {
            Value::Null => {
                document.as_object_mut().unwrap().remove("id");
            }
            id => document["id"] = id.clone(),
        }
        for answer in [document.clone(), json!(document.to_string()), Value::Null] {
            let host = json!({"documents": { did: answer }});
            let (outcome, _) = run(shared_request(&case, &json!({})), &host, "first");
            let outcome = without_help(outcome);
            if outcome != case["expect"] {
                wrong.push(format!("id {id}, answer {answer}: {}", outcome["reason"]));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_kept_list_is_only_one_that_says_kept_true() {
    let case = shared_case("a status list that says active");
    let url = "https://agent.example/status/1";
    let list = case["answers"]["statusLists"][url].clone();
    let with = |answer: Value| {
        let mut host = case["answers"].clone();
        host["statusLists"][url] = answer;
        without_help(run(shared_request(&case, &json!({})), &host, "first").0)
    };
    assert_eq!(with(list.clone()), case["expect"]);
    assert_eq!(with(json!({"kept": true, "list": list}))["valid"], true);
    assert_eq!(
        with(json!({"kept": true, "list": list.to_string()}))["valid"],
        true
    );
    let failed = with(Value::Null);
    assert_eq!(failed["valid"], false);
    let mut odd_list = list.clone();
    odd_list["kept"] = json!(true);
    for answer in [
        json!({"kept": "yes", "list": list}),
        json!({"kept": false, "list": list}),
        json!({"kept": 1, "list": list}),
        json!({"kept": null, "list": list}),
        json!({"kept": true, "list": list, "more": 1}),
        json!({"kept": true, "lists": list}),
        json!({"kept": true}),
        odd_list,
    ] {
        let outcome = with(answer.clone());
        assert_eq!(outcome["valid"], false, "{answer}");
        assert_eq!(outcome["reason"], failed["reason"], "{answer}");
    }
}

#[test]
fn a_list_that_says_kept_is_never_one_to_keep() {
    let case = shared_case("a status list that says active");
    let url = "https://agent.example/status/1";
    let list = case["answers"]["statusLists"][url].clone();
    for answer in [
        json!({"kept": false, "list": list}),
        json!({"kept": false, "list": list.to_string()}),
        json!({"kept": "no", "list": list}),
    ] {
        let mut host = case["answers"].clone();
        host["statusLists"][url] = answer.clone();
        let (outcome, _) = run(shared_request(&case, &json!({})), &host, "first");
        assert_eq!(outcome["valid"], false, "{answer}");
        assert_eq!(outcome["keep"], json!([]), "{answer}");
    }
}

#[test]
fn a_list_asked_for_again_must_be_fetched_just_now() {
    let case = shared_case("a status list that says active");
    let url = "https://agent.example/status/1";
    let list = case["answers"]["statusLists"][url].clone();
    let mut changed = list.clone();
    changed["validFrom"] = json!("2020-01-01T00:00:00Z");
    let with = |fresh: Value| {
        let mut host = case["answers"].clone();
        host["statusLists"][url] = json!({"kept": true, "list": changed});
        host["freshStatusLists"] = json!({ url: fresh });
        run(shared_request(&case, &json!({})), &host, "first")
    };
    let (outcome, fetches) = with(list.clone());
    assert_eq!(outcome["valid"], true, "{outcome}");
    assert!(fetches >= 2);
    for fresh in [
        json!({"kept": true, "list": list}),
        json!({"kept": true, "list": list.to_string()}),
        json!({"kept": false, "list": list}),
        Value::Null,
    ] {
        let (outcome, _) = with(fresh.clone());
        assert_eq!(outcome["valid"], false, "{fresh}");
    }
}

#[test]
fn a_document_that_cannot_be_read_refuses() {
    let case =
        shared_case("post-quantum: its document publishes ML-DSA-44, its credential has none");
    let did = "did:web:agent.example";
    let text = case["answers"]["documents"][did].to_string();
    let open = &text[..text.len() - 1];
    let deep = format!("{open},\"x\":{}{}}}", "[".repeat(130), "]".repeat(130));
    let mut wrong = Vec::new();
    for answer in [
        json!(format!("{open},\"x\":1,\"x\":2}}")),
        json!(format!("{open},\"x\":NaN}}")),
        json!(format!("{open},\"x\":{}}}", "9".repeat(400))),
        json!(deep),
        json!(format!("{open},\"x\":\"\\ud800\"}}")),
        json!(open),
        json!("[]"),
        json!(5),
        json!([text]),
        json!(true),
    ] {
        // Its own credential, a trusted issuer, and a root pinned by key.
        let key = case["own"]["ed25519PublicKey"].clone();
        let mut trusted = shared_request(&case, &json!({}));
        trusted["own"] = Value::Null;
        trusted["trusted"] = json!({ did: {"ed25519": key} });
        let mut root = shared_request(&case, &json!({}));
        root["own"] = Value::Null;
        root["trustedRoot"] = json!({ did: key });
        for request in [shared_request(&case, &json!({})), trusted, root] {
            let host = json!({"documents": { did: answer }});
            let (outcome, _) = run(request, &host, "first");
            if outcome["reason"] != "the DID document could not be read" {
                wrong.push(format!("{answer:.60}: {}", outcome["reason"]));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
