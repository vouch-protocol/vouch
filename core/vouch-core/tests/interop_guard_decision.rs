//! The guard against the shared vectors of `test-vectors/guard-decision`, made
//! by the Python guard: the whole decision of every case, and what the guard
//! says in every round. Then what a host may not do to it.
#![cfg(feature = "std")]

use serde_json::{json, Map, Value};
use std::fs;

use vouch_core::authority_state::parse_json_no_duplicates;
use vouch_core::delegation::KnownGrantKeys;
use vouch_core::guard::{rules_json, MAX_ROUNDS};
use vouch_core::issuance::{issue_credential, IssueRequest};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::time::parse_protocol_time_ns;

fn vector(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/guard-decision/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read the vector")).expect("a vector")
}

fn case(cases: &Value, name: &str) -> Value {
    let cases = cases["cases"].as_array().unwrap();
    let found = cases.iter().find(|c| c["name"] == name);
    found.unwrap_or_else(|| panic!("no case {name}")).clone()
}

/// Whether a case, or a policy to start with, is for the core.
fn is_ours(case: &Value) -> bool {
    match case.get("languages").and_then(Value::as_array) {
        None => true,
        Some(languages) => languages.contains(&json!("rust")),
    }
}

/// The request of one round.
fn request(case: &Value, answers: &Value) -> Value {
    let mut out = json!({ "fn": "step", "answers": answers });
    for name in ["policy", "credential", "call", "now", "revokedList", "can"] {
        out[name] = case[name].clone();
    }
    if let Some(key) = case.get("escrowKey") {
        out["escrowKey"] = key.clone();
    }
    out
}

/// What the guard says, as a binding sees it: the request goes in as text.
fn step(request: &Value) -> Value {
    let request = parse_json_no_duplicates(&request.to_string()).expect("a readable request");
    rules_json(&request).expect("an answer")
}

/// The end of one check, with a host that does its part.
struct End {
    decision: Value,
    replay: Value,
    asked: Value,
    seen: Value,
    rounds: usize,
}

fn run(case: &Value) -> End {
    let mut answers = json!({});
    let mut asked = json!({});
    for rounds in 1..=MAX_ROUNDS {
        let reply = step(&request(case, &answers));
        match reply["next"].as_str().unwrap() {
            "fetch" => {
                for (kind, names) in reply["fetch"].as_object().unwrap() {
                    let names = names.as_array().unwrap();
                    assert!(!names.is_empty());
                    for name in names {
                        let name = name.as_str().unwrap();
                        assert!(answers[kind].get(name).is_none(), "asked twice: {name}");
                        let given = case["answers"][kind].get(name);
                        let given = given.unwrap_or_else(|| panic!("no answer for {name}"));
                        answers[kind][name] = given.clone();
                        match asked.get_mut(kind) {
                            Some(names) => names.as_array_mut().unwrap().push(json!(name)),
                            None => asked[kind] = json!([name]),
                        }
                    }
                }
            }
            "mark" => {
                let pick = match case["store"].as_str().unwrap() {
                    "first" => "ifFirst",
                    "used" => "ifUsed",
                    _ => "ifFailed",
                };
                assert_eq!(reply["ifUsed"]["allowed"], false);
                assert_eq!(reply["ifFailed"]["allowed"], false);
                return End {
                    decision: reply[pick].clone(),
                    replay: reply["replay"].clone(),
                    asked,
                    seen: reply["seen"].clone(),
                    rounds,
                };
            }
            "done" => {
                return End {
                    decision: reply["decision"].clone(),
                    replay: Value::Null,
                    asked,
                    seen: reply["seen"].clone(),
                    rounds,
                }
            }
            other => panic!("next is {other}"),
        }
    }
    panic!("too many rounds");
}

/// A decision without the words a language may choose itself.
fn compared(decision: &Value, case: &Value) -> Value {
    let mut out = decision.clone();
    // The help is not in the vector: it comes from the shared table.
    if let Some(help) = out.as_object_mut().unwrap().remove("help") {
        let table = decision["reason"]
            .as_str()
            .and_then(|reason| vouch_core::help::help_for(reason, decision["detail"].as_str()));
        assert_eq!(help, json!(table), "{}: help", case["name"]);
    }
    if case["freeNote"] == true || case["store"] == "error" {
        out["note"] = Value::Null;
        out["log"] = Value::Null;
    }
    out
}

/// The store keeps a key until no guard accepts its credential any more: its
/// end, and the 120 seconds that are the largest clock skew there is, whatever
/// the skew of this policy.
fn kept_long_enough(replay: &Value, decision: &Value) {
    if replay.is_null() {
        return;
    }
    let end = decision["passport"]["validUntil"].as_str().unwrap();
    let end = parse_protocol_time_ns(end).unwrap() as f64 / 1e9;
    assert_eq!(replay["expiresAt"].as_f64(), Some(end + 120.0));
}

#[test]
fn every_case_gets_the_decision_of_the_vector() {
    let all = vector("vector.json");
    let mut wrong = Vec::new();
    let (mut ran, mut left_out) = (0, 0);
    for case in all["cases"].as_array().unwrap() {
        if !is_ours(case) {
            assert!(case["why"].is_string());
            left_out += 1;
            continue;
        }
        ran += 1;
        let end = run(case);
        let got = json!({
            "expect": compared(&end.decision, case),
            "key": end.replay["key"],
            "asked": end.asked,
            "seen": end.seen,
        });
        let want = json!({
            "expect": compared(&case["expect"], case),
            "key": case["replay"]["key"],
            "asked": case["asked"],
            "seen": case["seen"],
        });
        kept_long_enough(&end.replay, &end.decision);
        if got != want {
            wrong.push(format!("{}\n  got  {got}\n  want {want}", case["name"]));
        }
    }
    println!("{ran} cases ran, {left_out} are for other languages");
    assert!(ran > 250);
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn every_round_gets_the_reply_of_the_vector() {
    let all = vector("vector.json");
    let steps = vector("steps.json");
    for cut in steps["cases"].as_array().unwrap() {
        let case = case(&all, cut["case"].as_str().unwrap());
        for round in cut["rounds"].as_array().unwrap() {
            let mut got = step(&request(&case, &round["answers"]));
            if got["next"] == "mark" {
                kept_long_enough(&got["replay"], &got["ifFirst"]);
            }
            let mut want = round["reply"].clone();
            for side in [&mut got, &mut want] {
                for name in ["decision", "ifFirst", "ifUsed", "ifFailed"] {
                    if let Some(decision) = side.get_mut(name) {
                        *decision = compared(decision, &case);
                    }
                }
                if let Some(replay) = side.get_mut("replay") {
                    replay.as_object_mut().unwrap().remove("expiresAt");
                }
            }
            assert_eq!(got, want, "{}", cut["case"]);
        }
    }
}

#[test]
fn a_guard_is_made_for_the_policies_of_the_vector() {
    for start in vector("vector.json")["start"].as_array().unwrap() {
        if !is_ours(start) {
            continue;
        }
        let got = rules_json(&json!({
            "fn": "start", "policy": start["policy"], "revokedList": null, "can": start["can"],
        }))
        .unwrap();
        let want: Vec<String> = match start["error"].as_str() {
            None => Vec::new(),
            Some(text) => text
                .lines()
                .map(|l| l.replace("<vector>:", "policy:"))
                .collect(),
        };
        assert_eq!(got["errors"], json!(want), "{}", start["name"]);
    }
}

#[test]
fn a_policy_no_guard_is_made_for_never_allows() {
    // A host that did not ask at the start hears it with every call.
    let all = vector("vector.json");
    let good = case(&all, "a good credential");
    let mut refused = 0;
    for start in all["start"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| is_ours(s))
    {
        for tier in ["routine", "sensitive", "critical"] {
            let mut request = request(&good, &json!({}));
            request["policy"] = start["policy"].clone();
            request["can"] = start["can"].clone();
            request["call"]["tier"] = json!(tier);
            let reply = rules_json(&request);
            if start["error"].is_null() {
                continue;
            }
            // An error, or a refusal that says so in the log.
            if let Ok(reply) = reply {
                refused_with(&reply, start["error"].as_str().unwrap());
                refused += 1;
            }
        }
    }
    assert!(refused >= 12, "{refused}");
}

#[test]
fn a_guard_is_not_made_with_a_revoked_list_that_cannot_be_used() {
    let good = case(&vector("vector.json"), "a good credential");
    let start = |list: Value| {
        let request = json!({"fn": "start", "policy": good["policy"], "revokedList": list});
        rules_json(&request).map(|answer| answer["errors"].as_array().unwrap().len())
    };
    assert_eq!(start(Value::Null).unwrap(), 0);
    assert_eq!(start(json!("{\"version\":1,\"revoked\":[]}")).unwrap(), 0);
    for bad in ["", "{}", "{\"version\":2,\"revoked\":[]}", "nothing"] {
        assert_eq!(start(json!(bad)).unwrap(), 1, "{bad:?}");
    }
    assert!(start(json!([])).is_err());
    let missing = json!({"fn": "start", "policy": good["policy"]});
    assert!(rules_json(&missing).is_err());
}

#[test]
fn the_fixed_words_are_the_ones_of_the_vector() {
    let all = vector("vector.json");
    let got = rules_json(&json!({ "fn": "reasons" })).unwrap();
    assert_eq!(got["reasons"], all["reasons"]);
    // The core does not check SPIFFE IDs, so it gives none of those details.
    let details = all["details"].as_array().unwrap().iter();
    let ours: Vec<&Value> = details
        .filter(|d| {
            !["SPIFFE", "mTLS"]
                .iter()
                .any(|w| d.as_str().unwrap().contains(w))
        })
        .collect();
    assert_eq!(got["details"], json!(ours));
}

// ---------------------------------------------------------------------------
// What a host may not do
// ---------------------------------------------------------------------------

/// Whether any decision in a reply allows the call.
fn allows(reply: &Value) -> bool {
    ["decision", "ifFirst", "ifUsed", "ifFailed"]
        .iter()
        .any(|name| reply[*name]["allowed"] != false && !reply[*name].is_null())
}

fn refused_with(reply: &Value, note: &str) {
    assert_eq!(reply["next"], "done", "{reply}");
    assert_eq!(reply["decision"]["allowed"], false);
    assert_eq!(reply["decision"]["reason"], "credential did not verify");
    assert_eq!(reply["decision"]["note"], note);
}

#[test]
fn a_member_that_is_missing_or_unknown_is_an_error() {
    let good = request(
        &case(&vector("vector.json"), "a good credential"),
        &json!({}),
    );
    assert!(allows(&step(&good)));
    for name in [
        "policy",
        "credential",
        "call",
        "now",
        "revokedList",
        "can",
        "answers",
    ] {
        let mut request = good.clone();
        request.as_object_mut().unwrap().remove(name);
        assert!(rules_json(&request).is_err(), "without {name}");
    }
    for (name, value) in [
        ("round", json!(1)),
        ("answer", json!({})),
        ("policy", json!(null)),
        ("policy", json!({})),
        ("policy", json!("{}")),
        ("policy", json!("{")),
        ("call", json!(null)),
        ("call", json!([])),
        ("now", json!(null)),
        ("now", json!("today")),
        ("now", json!(1796119260)),
        ("revokedList", json!([])),
        ("revokedList", json!(false)),
        ("can", json!(null)),
        ("can", json!("documents")),
        ("can", json!(["documents", "secrets"])),
        ("can", json!([1])),
        ("answers", json!(null)),
        ("answers", json!([])),
        ("answers", json!({"documents": null})),
        ("answers", json!({"documents": []})),
        ("answers", json!({"secrets": {}})),
    ] {
        let mut request = good.clone();
        request[name] = value.clone();
        assert!(rules_json(&request).is_err(), "{name} is {value}");
    }
    for (name, value) in [
        ("action", json!(null)),
        ("action", json!(["read"])),
        ("resource", json!(["reports/q3"])),
        ("consume", json!(null)),
        ("consume", json!("true")),
        ("consume", json!(0)),
        ("target", json!(1)),
        ("tier", json!(["routine"])),
        ("peerSpiffeId", json!({})),
        ("resourceError", json!(true)),
        ("spiffe_binding", json!({})),
        ("peerRead", json!("true")),
        ("laterRound", json!(null)),
        ("laterRound", json!("true")),
        ("allowed", json!(true)),
    ] {
        let mut request = good.clone();
        request["call"][name] = value.clone();
        assert!(rules_json(&request).is_err(), "call.{name} is {value}");
    }
    for name in ["action", "resource"] {
        let mut request = good.clone();
        request["call"].as_object_mut().unwrap().remove(name);
        assert!(rules_json(&request).is_err(), "call without {name}");
    }
}

#[test]
fn guards_with_other_clock_skews_give_the_store_one_answer() {
    // One store, two guards. What one marks, the other must still find there
    // for as long as it would accept the credential.
    let good = case(&vector("vector.json"), "a good credential");
    let mark = |skew: u64| {
        let mut policy: Value = serde_json::from_str(good["policy"].as_str().unwrap()).unwrap();
        // Only the skew changes: the vector's other credential settings stay.
        policy["credential"]["clockSkew"] = json!(format!("{skew}s"));
        let mut case = good.clone();
        case["policy"] = json!(policy.to_string());
        let accepts = |now: &str| {
            let mut late = case.clone();
            late["now"] = json!(now);
            step(&request(&late, &json!({})))
        };
        (
            accepts("2026-12-01T10:01:00Z"),
            accepts("2026-12-01T10:06:59Z"),
        )
    };
    let ((strict, strict_late), (loose, loose_late)) = (mark(0), mark(120));
    assert_eq!(strict["replay"], loose["replay"]);
    assert_eq!(strict_late["next"], "done");
    // Two minutes after its end, less a second: the store still has the key.
    assert_eq!(loose_late["replay"], strict["replay"]);
    let late = parse_protocol_time_ns("2026-12-01T10:06:59Z").unwrap() as f64 / 1e9;
    assert!(strict["replay"]["expiresAt"].as_f64().unwrap() > late);
}

#[test]
fn a_credential_that_is_not_text_is_refused() {
    let good = case(&vector("vector.json"), "a good credential");
    let object: Value = serde_json::from_str(good["credential"].as_str().unwrap()).unwrap();
    for credential in [object, json!([]), json!(1), json!(true)] {
        let mut request = request(&good, &json!({}));
        request["credential"] = credential;
        let decision = &step(&request)["decision"];
        assert_eq!(decision["reason"], "credential not readable");
        assert_eq!(decision["detail"], "credential must be a JSON object");
    }
}

#[test]
fn an_amount_that_is_there_and_no_number_is_refused() {
    let good = case(&vector("vector.json"), "amount: the same amount");
    assert_eq!(run(&good).decision["allowed"], true);
    for amount in [
        json!(null),
        json!("12"),
        json!("NaN"),
        json!(true),
        json!([12]),
        json!({}),
    ] {
        let mut case = good.clone();
        case["call"]["amount"] = amount.clone();
        let decision = run(&case).decision;
        assert_eq!(
            decision["reason"], "credential does not match request",
            "{amount}"
        );
        assert_eq!(
            decision["detail"],
            "the call's amount is not a finite number the guard can compare"
        );
    }
}

#[test]
fn an_answer_nobody_asked_for_is_a_refusal() {
    let all = vector("vector.json");
    let note = "the host gave an answer that was not asked for";
    let good = case(&all, "a good credential");
    for kind in [
        "documents",
        "logs",
        "statusLists",
        "authority",
        "lastPulse",
        "epochs",
    ] {
        for answer in [json!(null), json!({}), json!("")] {
            let answers = json!({ kind: { "did:web:nobody.example": answer } });
            refused_with(&step(&request(&good, &answers)), note);
        }
    }
    // A kind with nothing in it is no answer.
    assert!(allows(&step(&request(&good, &json!({"documents": {}})))));
    // In a round that asks for more, and in the last one.
    let fetched = case(&all, "documents: the key is in the DID document");
    let mut answers = json!({"statusLists": {"https://nobody.example/1": null}});
    refused_with(&step(&request(&fetched, &answers)), note);
    answers["documents"] = fetched["answers"]["documents"].clone();
    refused_with(&step(&request(&fetched, &answers)), note);
}

#[test]
fn answers_out_of_order_or_given_twice_are_a_refusal() {
    let all = vector("vector.json");
    let everything = case(&all, "everything a host can be asked for");
    // The status lists and the facts, before the keys that say whose they are.
    for kind in ["statusLists", "authority", "epochs"] {
        let early = json!({ kind: everything["answers"][kind] });
        refused_with(
            &step(&request(&everything, &early)),
            "the host gave an answer that was not asked for",
        );
    }
    let twice = request(&everything, &json!({ "documents": {} })).to_string();
    for (one, two) in [
        ("\"documents\":{}", "\"documents\":{},\"documents\":{}"),
        ("\"documents\":{}", "\"documents\":{\"a\":null,\"a\":{}}"),
        ("\"fn\":\"step\"", "\"fn\":\"step\",\"fn\":\"step\""),
    ] {
        assert!(twice.contains(one));
        assert!(parse_json_no_duplicates(&twice.replace(one, two)).is_err());
    }
}

#[test]
fn an_answer_that_was_left_out_is_a_refusal() {
    let all = vector("vector.json");
    let two = case(&all, "order: the credential and its grant are both revoked");
    let lists = two["answers"]["statusLists"].as_object().unwrap();
    assert_eq!(lists.len(), 2);
    for left_out in lists.keys() {
        let mut answers = lists.clone();
        answers.remove(left_out);
        let reply = step(&request(&two, &json!({ "statusLists": answers })));
        refused_with(&reply, "the host left out an answer");
    }
}

#[test]
fn a_host_that_brings_no_answers_hears_the_same_question_and_never_a_yes() {
    let all = vector("vector.json");
    let everything = case(&all, "everything a host can be asked for");
    let first = step(&request(&everything, &json!({})));
    assert_eq!(first["next"], "fetch");
    for _ in 0..MAX_ROUNDS {
        assert_eq!(step(&request(&everything, &json!({}))), first);
    }
}

#[test]
fn answers_brought_all_at_once_give_the_decision_the_rounds_give() {
    // The last round decides alone. Nothing it says rests on an earlier one.
    let all = vector("vector.json");
    for case in all["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| is_ours(c))
    {
        let end = run(case);
        if end.rounds == 1 {
            continue;
        }
        let mut answers = Map::new();
        for (kind, names) in end.asked.as_object().unwrap() {
            let names = names
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap());
            let given = names.map(|n| (n.to_string(), case["answers"][kind][n].clone()));
            answers.insert(kind.clone(), Value::Object(given.collect()));
        }
        let reply = step(&request(case, &Value::Object(answers)));
        let pick = match (reply["next"].as_str(), case["store"].as_str()) {
            (Some("done"), _) => "decision",
            (Some("mark"), Some("first")) => "ifFirst",
            (Some("mark"), Some("used")) => "ifUsed",
            _ => "ifFailed",
        };
        assert_eq!(reply[pick], end.decision, "{}", case["name"]);
    }
}

#[test]
fn a_credential_swapped_between_two_rounds_is_judged_on_its_own() {
    let all = vector("vector.json");
    let fetched = case(&all, "documents: the key is in the DID document");
    let answers = fetched["answers"].clone();
    assert!(allows(&step(&request(&fetched, &answers))));
    // Another credential, from a caller who needs no document: the answers
    // brought for the first one were not asked for now.
    let good = case(&all, "a good credential");
    let mut swapped = request(&good, &answers);
    let reply = step(&swapped);
    refused_with(&reply, "the host gave an answer that was not asked for");
    // The same issuer, another resource: the signature is for the first text.
    let text = fetched["credential"].as_str().unwrap();
    swapped = request(&fetched, &answers);
    swapped["credential"] = json!(text.replace("reports/q3", "reports/q4"));
    swapped["call"]["resource"] = json!("reports/q4");
    let decision = &step(&swapped)["decision"];
    assert_eq!(decision["allowed"], false);
    assert_eq!(decision["reason"], "credential did not verify");
}

#[test]
fn no_rules_reason_before_the_signature() {
    let all = vector("vector.json");
    let mut seen = 0;
    for case in all["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| is_ours(c))
    {
        let reason = case["expect"]["reason"].as_str().unwrap_or("");
        let by_the_rules = ["unknown did", "no matching rule", "resource outside scope"];
        if !by_the_rules.contains(&reason) && reason != "invalid resource" {
            continue;
        }
        let Ok(mut credential) =
            serde_json::from_str::<Value>(case["credential"].as_str().unwrap_or(""))
        else {
            continue;
        };
        // The same claims, with no good signature.
        for forged in [json!("z1111"), json!(""), json!(null)] {
            credential["proof"]["proofValue"] = forged;
            let mut forged = case.clone();
            forged["credential"] = json!(credential.to_string());
            let decision = run(&forged).decision;
            assert_eq!(
                decision["reason"], "credential did not verify",
                "{}",
                case["name"]
            );
            assert_eq!(decision["passport"], Value::Null);
            let note = decision["note"].as_str().unwrap();
            assert!(note.starts_with("rules before verification: "));
            for told in ["reason", "detail", "help"] {
                assert!(!decision[told].as_str().unwrap().contains(reason));
            }
            seen += 1;
        }
    }
    assert!(seen > 10, "{seen}");
}

#[test]
fn nothing_is_asked_for_before_the_issuer_is_accepted() {
    let all = vector("vector.json");
    for case in all["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| is_ours(c))
    {
        let step_number = case["step"].as_u64().unwrap();
        if step_number < 6 && case["expect"]["reason"] != "resource outside scope" {
            assert_eq!(
                step(&request(case, &json!({})))["next"],
                "done",
                "{}",
                case["name"]
            );
        }
    }
    // A stranger with a did:web of their own, and a grant from nobody.
    let fetched = case(&all, "documents: the key is in the DID document");
    let text = fetched["credential"].as_str().unwrap();
    for stranger in [
        "did:web:stranger.example",
        "did:web:127.0.0.1",
        "https://stranger.example",
    ] {
        let mut request = request(&fetched, &json!({}));
        request["credential"] = json!(text.replace("did:web:agent.example", stranger));
        let reply = step(&request);
        assert_eq!(reply["next"], "done");
        assert_eq!(reply["decision"]["reason"], "untrusted issuer");
    }
}

#[test]
fn no_changed_letter_in_a_credential_gets_a_yes() {
    let good = case(&vector("vector.json"), "a good credential");
    let text = good["credential"].as_str().unwrap();
    assert!(text.is_ascii());
    for at in (0..text.len()).step_by(5) {
        for other in ["B", "7", "\"", "{", "\\ud800"] {
            if text[at..].starts_with(other) {
                continue;
            }
            let mut request = request(&good, &json!({}));
            request["credential"] = json!(format!("{}{other}{}", &text[..at], &text[at + 1..]));
            assert!(!allows(&step(&request)), "{other} at {at}");
        }
    }
}

#[test]
fn a_fetched_body_may_be_handed_over_as_its_text() {
    let all = vector("vector.json");
    for name in [
        "documents: the key is in the DID document",
        "status: not revoked",
        "everything a host can be asked for",
    ] {
        let good = case(&all, name);
        let mut texts = good.clone();
        for kind in ["documents", "statusLists"] {
            for (_, body) in texts["answers"][kind].as_object_mut().into_iter().flatten() {
                *body = json!(body.to_string());
            }
        }
        assert_eq!(run(&texts).decision, run(&good).decision, "{name}");
        assert_eq!(run(&good).decision["allowed"], true);
        // A body with a member named twice, one with more after it, and one
        // that tries to end the request early.
        for spoil in [
            |t: &str| t.replacen('{', "{\"id\":1,", 1),
            |t: &str| format!("{t}{{}}"),
            |t: &str| format!("null}}}},\"escrowKey\":{t}"),
            |_: &str| String::new(),
        ] {
            let mut bad = texts.clone();
            for kind in ["documents", "statusLists"] {
                for (_, body) in bad["answers"][kind].as_object_mut().into_iter().flatten() {
                    *body = json!(spoil(body.as_str().unwrap()));
                }
            }
            assert_eq!(run(&bad).decision["allowed"], false, "{name}");
        }
    }
}

#[test]
fn a_fetch_that_gives_something_else_never_helps_a_caller() {
    let all = vector("vector.json");
    let mut tried = 0;
    for case in all["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| is_ours(c))
    {
        // With a pinned key the document may be missing: then the call goes on
        // with the pinned key.
        let pinned = case["policy"].as_str().unwrap().contains("\"keys\"");
        if case["expect"]["allowed"] == true || pinned {
            continue;
        }
        for kind in ["documents", "logs", "statusLists"] {
            let names: Vec<String> = match case["answers"][kind].as_object() {
                Some(answers) => answers.keys().cloned().collect(),
                None => continue,
            };
            for name in names {
                for other in [
                    json!(null),
                    json!({}),
                    json!([]),
                    json!("x"),
                    json!(7),
                    json!(true),
                ] {
                    let mut case = case.clone();
                    case["answers"][kind][&name] = other;
                    assert_eq!(run_gently(&case)["allowed"], false, "{}", case["name"]);
                    tried += 1;
                }
            }
        }
    }
    assert!(tried > 100, "{tried}");
}

/// The decision, with a null for whatever the case has no answer to.
fn run_gently(case: &Value) -> Value {
    let mut answers = json!({});
    for _ in 0..MAX_ROUNDS {
        let reply = step(&request(case, &answers));
        match reply["next"].as_str() {
            Some("fetch") => {
                for (kind, names) in reply["fetch"].as_object().unwrap() {
                    for name in names.as_array().unwrap() {
                        let name = name.as_str().unwrap();
                        answers[kind][name] = case["answers"][kind][name].clone();
                    }
                }
            }
            Some("mark") => return reply["ifFirst"].clone(),
            _ => return reply["decision"].clone(),
        }
    }
    panic!("too many rounds");
}

// ---------------------------------------------------------------------------
// What the host remembers: did:webvh logs, epochs, status lists
// ---------------------------------------------------------------------------

/// A DID with three versions: made, given another key, given up. The
/// credentials are signed with the first key and with the second.
struct History {
    did: String,
    logs: [Value; 3],
    versions: [Value; 3],
    calls: [Value; 2],
}

fn history() -> History {
    let all = vector("vector.json");
    let made = case(
        &all,
        "logs: the key is in the DID's log, which is seen for the first time",
    );
    let grown = case(&all, "logs: the log has grown, and holds a new key");
    let ended = case(&all, "logs: the DID was given up");
    let did = made["seen"].as_object().unwrap().keys().next().unwrap();
    let cases = [&made, &grown, &ended];
    History {
        did: did.clone(),
        logs: cases.map(|c| c["answers"]["logs"][did]["text"].clone()),
        versions: cases.map(|c| c["seen"][did].clone()),
        calls: [made.clone(), grown.clone()],
    }
}

/// A call signed with key `key`, for a host that fetched the log as it was at
/// version `log` and says it has seen `seen`.
fn with_log(key: usize, log: usize, seen: Value) -> End {
    let history = history();
    let mut case = history.calls[key].clone();
    case["answers"]["logs"][&history.did] = json!({ "text": history.logs[log], "seen": seen });
    run(&case)
}

#[test]
fn an_old_log_from_before_a_key_change_is_refused_once_the_change_was_seen() {
    let history = history();
    let did = &history.did;
    let version = |n: usize| history.versions[n].clone();
    let remembered = |n: usize| json!({ did: version(n) });
    let (first, second) = (0, 1);

    // The host has seen nothing. Whatever log is served counts, and is
    // remembered.
    let end = with_log(first, 0, Value::Null);
    assert_eq!(end.decision["allowed"], true);
    assert_eq!(end.seen, remembered(0));
    // The key change arrives. The new key signs, the old one does not.
    for seen in [Value::Null, version(0), version(1)] {
        let end = with_log(second, 1, seen.clone());
        assert_eq!(end.decision["allowed"], true);
        assert_eq!(end.seen, remembered(1));
        let end = with_log(first, 1, seen);
        assert_eq!(end.decision["reason"], "credential did not verify");
        assert_eq!(end.seen, remembered(1));
    }
    // From now on the log from before it gives no key, and is not remembered.
    for key in [first, second] {
        let end = with_log(key, 0, version(1));
        assert_eq!(end.decision["reason"], "credential did not verify");
        assert_eq!(end.decision["passport"], Value::Null);
        assert_eq!(end.seen, json!({}));
    }
    // So does a log that went another way at the version seen.
    let other = version(1).as_str().unwrap().replace("2-Qm", "2-Qn");
    assert_eq!(with_log(second, 1, json!(other)).decision["allowed"], false);
}

#[test]
fn an_ended_did_stays_ended() {
    let history = history();
    let did = &history.did;
    let version = |n: usize| history.versions[n].clone();
    for seen in [Value::Null, version(0), version(1), version(2)] {
        for key in [0, 1] {
            let end = with_log(key, 2, seen.clone());
            assert_eq!(end.decision["reason"], "credential did not verify");
            // The host learns that it ended.
            assert_eq!(end.seen, json!({ did: version(2) }));
        }
    }
    // A log from before the end is then of no use.
    for (key, log) in [(0, 0), (1, 1)] {
        assert_eq!(with_log(key, log, Value::Null).decision["allowed"], true);
        assert_eq!(with_log(key, log, version(2)).decision["allowed"], false);
    }
}

#[test]
fn a_log_without_a_word_on_what_was_seen_is_no_answer() {
    let seen = history().versions[1].clone();
    for wrong in [
        json!(""),
        json!("2"),
        json!("x-y"),
        json!(2),
        json!({}),
        json!([seen]),
    ] {
        assert_eq!(
            with_log(1, 1, wrong.clone()).decision["allowed"],
            false,
            "{wrong}"
        );
    }
    let history = history();
    let (did, good) = (&history.did, &history.calls[0]);
    let log = good["answers"]["logs"][did].clone();
    let judge = |given: Value| step(&request(good, &json!({ "logs": { did: given } })));
    assert!(allows(&judge(log.clone())));
    for wrong in [
        log["text"].clone(),
        json!({ "text": log["text"] }),
        json!({ "seen": null }),
        json!({ "text": log["text"], "seen": null, "more": 1 }),
        json!({ "text": null, "seen": null }),
    ] {
        assert!(!allows(&judge(wrong)));
    }
}

/// This server's revoked list, with one agent on it.
fn revoked(did: &str) -> Value {
    json!(json!({ "version": 1, "revoked": [{ "did": did }] }).to_string())
}

const GONE: &str = "did:web:gone.example";
const OTHER: &str = "did:web:authority.example";

#[test]
fn an_epoch_only_a_revoked_authority_said_does_not_count() {
    let good = case(&vector("vector.json"), "epoch: the current one");
    let epochs = good["answers"]["epochs"].as_object().unwrap();
    let (did, now) = epochs.iter().next().unwrap();
    let said = now["by"].as_object().unwrap().values().next();
    let now = said.unwrap().as_u64().unwrap();
    let judge = |said: Value, list: Value| {
        let mut case = good.clone();
        case["answers"]["epochs"][did] = said;
        case["revokedList"] = list;
        run(&case).decision
    };
    let nobody = revoked("did:web:somebody.example");
    let gone = revoked(GONE);
    for (said, list, note) in [
        (json!({"by": {GONE: now}}), Value::Null, None),
        (json!({"by": {GONE: now}}), nobody.clone(), None),
        (json!({"epoch": now}), gone.clone(), None),
        // Said only by an authority that was revoked here.
        (
            json!({"by": {GONE: now}}),
            gone.clone(),
            Some("authority_epoch_unknown"),
        ),
        // The highest of the rest.
        (
            json!({"by": {GONE: now + 5, OTHER: now}}),
            gone.clone(),
            None,
        ),
        (
            json!({"by": {GONE: now + 5, OTHER: now}}),
            Value::Null,
            Some("grant_epoch_stale"),
        ),
        (
            json!({"by": {GONE: now, OTHER: now + 1}}),
            gone.clone(),
            Some("grant_epoch_stale"),
        ),
        (
            json!({"by": {GONE: now, OTHER: now - 1}}),
            gone.clone(),
            Some("grant_epoch_ahead"),
        ),
        (
            json!({"by": {GONE: now, OTHER: now - 1}}),
            Value::Null,
            None,
        ),
        // Nothing that can be compared.
        (
            json!({"by": {}}),
            Value::Null,
            Some("authority_epoch_unknown"),
        ),
        (
            json!({"by": null}),
            Value::Null,
            Some("authority_epoch_unknown"),
        ),
        (
            json!({"by": now}),
            Value::Null,
            Some("authority_epoch_unknown"),
        ),
        (
            json!({"by": {OTHER: "3"}}),
            Value::Null,
            Some("authority_epoch_unknown"),
        ),
        (
            json!({"by": {OTHER: now, GONE: null}}),
            Value::Null,
            Some("authority_epoch_unknown"),
        ),
        (
            json!({"epoch": {"by": {OTHER: now}}}),
            Value::Null,
            Some("authority_epoch_unknown"),
        ),
        // No answer at all.
        (json!({}), Value::Null, Some("epoch_source_failed")),
        (json!(now), Value::Null, Some("epoch_source_failed")),
        (
            json!({"epoch": now, "by": {}}),
            Value::Null,
            Some("epoch_source_failed"),
        ),
        (
            json!({"said": now}),
            Value::Null,
            Some("epoch_source_failed"),
        ),
    ] {
        let decision = judge(said.clone(), list);
        assert_eq!(decision["allowed"], note.is_none(), "{said}: {decision}");
        if let Some(note) = note {
            assert_eq!(decision["reason"], "authority not fresh");
            assert!(
                decision["note"].as_str().unwrap().starts_with(note),
                "{said}: {decision}"
            );
        }
    }
}

#[test]
fn a_last_seen_epoch_only_a_revoked_authority_said_does_not_count() {
    let all = vector("vector.json");
    for name in [
        "authority: the epoch is the current one",
        "epoch: the current one, as the authority says, since a tier of this policy checks it",
    ] {
        let good = case(&all, name);
        let facts = good["answers"]["authority"].as_object().unwrap();
        let (did, facts) = facts.iter().next().unwrap();
        let now = &facts["lastSeenEpoch"];
        let said = |by: &Value| by.as_object()?.values().next()?.as_u64();
        let now = now.as_u64().or_else(|| said(&now["by"])).unwrap();
        let judge = |said: Value, list: Value| {
            let mut case = good.clone();
            case["answers"]["authority"][did]["lastSeenEpoch"] = said;
            case["revokedList"] = list;
            run(&case).decision["allowed"].clone()
        };
        let gone = revoked(GONE);
        assert_eq!(
            judge(json!({"by": {OTHER: now}}), Value::Null),
            true,
            "{name}"
        );
        assert_eq!(
            judge(json!({"by": {OTHER: now, GONE: now + 1}}), gone.clone()),
            true
        );
        assert_eq!(
            judge(json!({"by": {OTHER: now, GONE: now + 1}}), Value::Null),
            false
        );
        assert_eq!(judge(json!({"by": {GONE: now}}), gone), false, "{name}");
        for wrong in [
            json!({}),
            json!({"by": {OTHER: now}, "epoch": now}),
            json!([now]),
        ] {
            assert_eq!(judge(wrong, Value::Null), false);
        }
    }
}

#[test]
fn authority_facts_that_cannot_be_read_are_no_answer() {
    let good = case(
        &vector("vector.json"),
        "authority: the epoch is the current one",
    );
    let facts = good["answers"]["authority"].as_object().unwrap();
    let (did, facts) = facts.iter().next().unwrap();
    let judge = |facts: Value| {
        let mut case = good.clone();
        case["answers"]["authority"][did] = facts;
        run(&case).decision
    };
    let with = |name: &str, value: Value| {
        let mut facts = facts.clone();
        facts[name] = value;
        judge(facts)
    };
    assert_eq!(judge(facts.clone())["allowed"], true);
    assert_eq!(with("currentStatus", Value::Null)["allowed"], true);
    for decision in [
        // A name the core does not know may be a no that was spelled wrong.
        with("currentstatus", json!("revoked")),
        with("status", json!("revoked")),
        with("currentStatus", json!(["revoked"])),
        with("liveCosignOk", json!("false")),
        with("equivocationKeys", json!([])),
        judge(json!([])),
        judge(json!("active")),
        judge(Value::Null),
    ] {
        assert_eq!(decision["allowed"], false, "{decision}");
        assert_eq!(decision["reason"], "authority not fresh", "{decision}");
        assert_eq!(decision["note"], "the authority source gave no answer");
    }
}

#[test]
fn a_status_list_the_host_kept_is_asked_for_again_once() {
    let all = vector("vector.json");
    let good = case(&all, "status: not revoked");
    let lists = good["answers"]["statusLists"].as_object().unwrap();
    let (url, fine) = lists.iter().next().unwrap();
    let of = |name: &str| {
        let lists = case(&all, name)["answers"]["statusLists"].clone();
        lists.as_object().unwrap().values().next().unwrap().clone()
    };
    let old = of("status: the list is no good, 31 days old");
    let forged = of("status: the list is no good, signed by somebody else");
    let revoked = of("status: revoked");
    let kept = |list: &Value| json!({ "kept": true, "list": list });
    let judge = |first: Value, again: Value| {
        let mut case = good.clone();
        case["answers"] = json!({
            "statusLists": { url: first }, "freshStatusLists": { url: again },
        });
        let end = run(&case);
        let asked_again = end.asked.get("freshStatusLists").is_some();
        (
            end.decision["reason"].as_str().map(String::from),
            asked_again,
        )
    };
    let unavailable = Some("revocation status unavailable".to_string());
    // A kept list that is fine is used, also when it is handed over as text.
    assert_eq!(judge(kept(fine), json!("never asked for")), (None, false));
    assert_eq!(
        judge(kept(&json!(fine.to_string())), Value::Null),
        (None, false)
    );
    // One that is not is asked for again, and the new one decides.
    for bad in [&old, &forged, &json!("{"), &Value::Null, &json!([])] {
        assert_eq!(judge(kept(bad), fine.clone()), (None, true), "{bad}");
        assert_eq!(
            judge(kept(bad), revoked.clone()),
            (Some("credential revoked".into()), true)
        );
        for no_good in [
            Value::Null,
            json!("{"),
            old.clone(),
            forged.clone(),
            kept(&old),
        ] {
            assert_eq!(judge(kept(bad), no_good), (unavailable.clone(), true));
        }
    }
    // A kept list that says revoked stands.
    assert_eq!(
        judge(kept(&revoked), fine.clone()),
        (Some("credential revoked".into()), false)
    );
    // A list the host did not keep is never asked for twice.
    for bad in [&old, &forged, &Value::Null] {
        assert_eq!(
            judge(bad.clone(), fine.clone()),
            (unavailable.clone(), false)
        );
        let fetched = json!({ "kept": false, "list": bad });
        assert_eq!(judge(fetched, fine.clone()), (unavailable.clone(), false));
    }
}

#[test]
fn only_the_kept_list_at_fault_is_asked_for_again() {
    let all = vector("vector.json");
    let both = case(
        &all,
        "kept list: of two, only the one that is too old is fetched again",
    );
    let again = both["answers"]["freshStatusLists"].as_object().unwrap();
    let (of_the_grant, fresh) = again.iter().next().unwrap();
    let forged = {
        let mut list = fresh.clone();
        list["validUntil"] = json!("2026-12-30T10:00:00Z");
        list
    };
    let judge = |kept: Option<&Value>, fresh: &Value| {
        let mut case = both.clone();
        if let Some(list) = kept {
            case["answers"]["statusLists"][of_the_grant]["list"] = list.clone();
        }
        case["answers"]["freshStatusLists"] = json!({ of_the_grant: fresh });
        // `run` stops when anything else is asked for.
        run(&case).decision["reason"].clone()
    };
    for kept in [None, Some(&forged)] {
        assert_eq!(judge(kept, fresh), Value::Null);
        for bad in [&Value::Null, &forged] {
            assert_eq!(judge(kept, bad), "grant status unavailable");
        }
    }
}

// ---------------------------------------------------------------------------
// From an MCP tools/call to a decision
// ---------------------------------------------------------------------------

/// The decision for a `tools/call` to a tool "read" with one argument, `path`,
/// signed for "reports/q3". `change` edits the toolCall request first.
fn tool_call(change: impl Fn(&mut Value, &str)) -> Value {
    let good = case(&vector("vector.json"), "a good credential");
    let credential = good["credential"].as_str().unwrap();
    let mut asked = json!({
        "fn": "toolCall",
        "params": {
            "name": "read", "arguments": { "path": "q3" },
            "_meta": { "com.vouch-protocol/credential": credential },
        },
        "resource": "reports/{path}",
        "inputSchema": { "properties": { "path": { "type": "string" } } },
    });
    change(&mut asked, credential);
    let read = rules_json(&asked).expect("a tool call");
    let mut case = good.clone();
    case["credential"] = read["credential"].clone();
    case["call"] = read["call"].clone();
    run(&case).decision
}

#[test]
fn a_tool_call_is_decided_on_what_the_tool_reads() {
    assert_eq!(tool_call(|_, _| {})["allowed"], true);
    // The caller writes the signed place into an argument the tool does not
    // have, and another place into the one it reads.
    for resource in ["reports/{folder}", "reports/{path}"] {
        let decision = tool_call(|asked, _| {
            asked["resource"] = json!(resource);
            asked["params"]["arguments"] = json!({ "path": "salaries", "folder": "q3" });
        });
        assert_eq!(decision["reason"], "credential does not match request");
    }
}

#[test]
fn a_tool_with_a_credential_of_its_own_is_not_protected() {
    let own = |asked: &mut Value, _: &str| {
        asked["inputSchema"]["properties"]["credential"] = json!({ "type": "string" });
        asked["params"]["arguments"]["credential"] = json!("the tool's own");
    };
    let decision = tool_call(own);
    assert_eq!(decision["allowed"], false);
    assert_eq!(decision["reason"], "tool is not protected");
    assert!(decision["detail"]
        .as_str()
        .unwrap()
        .contains("a `credential` argument of its own"));
    assert!(decision["help"].is_string());
    // With one credential only, there is no doubt whose it is.
    let decision = tool_call(|asked, credential| {
        own(asked, "");
        asked["params"]["arguments"]["credential"] = json!(credential);
        asked["params"]["_meta"] = json!({});
    });
    assert_eq!(decision["allowed"], true);
}

#[test]
fn a_later_round_needs_a_credential_of_its_own() {
    let detail = "each round of a call needs a new credential";
    let answers = |asked: &mut Value, _: &str| {
        asked["params"]["inputResponses"] = json!({ "sure": "yes" });
    };
    // A new credential is a yes, and once more is not.
    assert_eq!(tool_call(answers)["allowed"], true);
    let none = tool_call(|asked, _| {
        answers(asked, "");
        asked["params"]["_meta"] = json!({});
    });
    assert_eq!(
        (&none["reason"], &none["detail"]),
        (&json!("no credential"), &json!(detail))
    );
    let first = tool_call(|asked, _| asked["params"]["_meta"] = json!({}));
    assert_eq!(
        (&first["reason"], &first["detail"]),
        (&json!("no credential"), &Value::Null)
    );
    // Used before, in this round or an earlier one.
    let mut used = case(&vector("vector.json"), "a good credential, used before");
    assert_eq!(run(&used).decision["detail"], Value::Null);
    used["call"]["laterRound"] = json!(true);
    let used = run(&used).decision;
    assert_eq!(
        (&used["reason"], &used["detail"]),
        (&json!("credential already used"), &json!(detail))
    );
    // Any other refusal says what it always says.
    let other = tool_call(|asked, _| {
        answers(asked, "");
        asked["params"]["arguments"]["path"] = json!("q4");
    });
    assert_eq!(
        other["detail"],
        "intent.resource does not match these arguments"
    );
}

// ---------------------------------------------------------------------------
// A long chain
// ---------------------------------------------------------------------------

/// A chain of `count` signers, each with a did:web of its own. Signer 0 is the
/// trusted root, and the last one makes the call. Grant `forged` is signed
/// with a key that is not its issuer's.
fn long_chain(count: usize, forged: Option<usize>) -> Value {
    let did = |i: usize| format!("did:web:signer-{i}.example");
    let pair = |i: usize| Ed25519KeyPair::from_seed(&[i as u8 + 1; 32]);
    let now = "2026-12-01T10:01:00Z";
    let mut known = KnownGrantKeys::default();
    let mut grants: Vec<Value> = Vec::new();
    let mut credential = Value::Null;
    for i in 0..count {
        let last = i + 1 == count;
        let signer = pair(if forged == Some(i) { 200 } else { i });
        known.ed25519.insert(did(i), signer.public_key().to_vec());
        let mut intent = json!({ "action": "read", "target": "files", "resource": "reports" });
        match last {
            true => intent["resource"] = json!("reports/q3"),
            false => intent["delegatee"] = json!(did(i + 1)),
        }
        credential = issue_credential(
            &IssueRequest {
                issuer_did: did(i),
                intent,
                now: now.into(),
                valid_seconds: Some(300),
                parent_credential: (i > 0).then(|| json!(grants)),
                known_keys: known.clone(),
                ..Default::default()
            },
            &signer.seed(),
        )
        .expect("a credential");
        grants.push(credential.clone());
    }
    let documents: Map<String, Value> = (0..count)
        .map(|i| {
            let method = format!("{}#key-1", did(i));
            let document = json!({
                "id": did(i),
                "verificationMethod": [{
                    "id": method, "type": "Multikey", "controller": did(i),
                    "publicKeyMultibase": pair(i).public_multikey(),
                }],
                "assertionMethod": [method],
            });
            (did(i), document)
        })
        .collect();
    // Every signer is Ed25519 only, so the policy opts out of the
    // post-quantum default.
    let policy = json!({
        "version": 1, "target": "files", "trust": { "roots": [did(0)] },
        "rules": [{ "did": "*", "allow": [{ "action": "read", "resource": "reports/**" }] }],
        "credential": { "requirePostQuantum": false },
    });
    json!({
        "name": "a long chain", "store": "first", "now": now, "revokedList": null,
        "policy": policy.to_string(), "credential": credential.to_string(),
        "call": { "action": "read", "resource": "reports/q3" },
        "can": ["documents"], "answers": { "documents": documents },
    })
}

#[test]
fn a_long_chain_is_followed_one_grant_at_a_time() {
    let count = 9;
    let end = run(&long_chain(count, None));
    assert_eq!(end.decision["allowed"], true, "{}", end.decision);
    let names = |n: usize| (0..n).map(|i| format!("did:web:signer-{i}.example"));
    let all: Vec<String> = names(count).collect();
    assert_eq!(end.asked, json!({ "documents": all }));
    assert_eq!(end.rounds, count + 1);
    // Under the default policy the same Ed25519-only chain is refused.
    let mut strict = long_chain(count, None);
    let mut policy: Value = serde_json::from_str(strict["policy"].as_str().unwrap()).unwrap();
    policy.as_object_mut().unwrap().remove("credential");
    strict["policy"] = json!(policy.to_string());
    assert_eq!(run(&strict).decision["allowed"], false);
}

#[test]
fn nobody_below_a_forged_grant_is_looked_up() {
    // Whoever forges a grant chooses every name below it, so asking for one
    // would let a stranger choose where this server goes.
    for forged in [0, 3] {
        let case = long_chain(6, Some(forged));
        let end = run(&case);
        assert_eq!(end.decision["reason"], "credential did not verify");
        let asked: Vec<String> = (0..=forged)
            .map(|i| format!("did:web:signer-{i}.example"))
            .collect();
        assert_eq!(end.asked, json!({ "documents": asked }));
        // A host that brings them all at once does not help.
        let reply = step(&request(&case, &case["answers"]));
        assert_eq!(reply["decision"]["allowed"], false);
    }
}
