//! OpenAI tool calls, the Hasura webhook, agent cards, and what an MCP server
//! tells agents to sign: the shared vectors made by the Python guard
//! (`test-vectors/{other-calls,agent-card,tool-listing}`), and then what a
//! caller may try.
#![cfg(feature = "std")]

use serde_json::{json, Map, Value};
use std::fs;

use vouch_core::agent_card::{AgentCard, CardProblem};
use vouch_core::authority_state::parse_json_no_duplicates;
use vouch_core::guard;
use vouch_core::other_calls::{hasura_call_json, hasura_session_json, openai_call_json};
use vouch_core::policy::{self, PinnedKey, TrustPolicy};
use vouch_core::tool_listing::{instructions, instructions_json, tool_listing_json};

const SIGNER: &str = "did:web:a.example";

// ---------------------------------------------------------------------------
// The shared vectors
// ---------------------------------------------------------------------------

fn vector(folder: &str) -> Value {
    let root = env!("CARGO_MANIFEST_DIR");
    let path = format!("{root}/../../test-vectors/{folder}/vector.json");
    serde_json::from_str(&fs::read_to_string(path).expect("read the vector")).expect("a vector")
}

fn cases<'a>(vector: &'a Value, name: &str) -> &'a [Value] {
    let cases = vector[name].as_array().expect("a list of cases");
    assert!(!cases.is_empty());
    cases
}

/// Runs every case, and says at the end which ones went wrong.
fn each(cases: &[Value], check: impl Fn(&Value) -> Result<(), String>) {
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|c| check(c).err().map(|why| format!("{}: {why}", c["name"])))
        .collect();
    let all = cases.len();
    assert!(
        wrong.is_empty(),
        "{} of {all}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

fn same(got: &Value, want: &Value, what: &str) -> Result<(), String> {
    match got == want {
        true => Ok(()),
        false => Err(format!("{what}\n  got  {got}\n  want {want}")),
    }
}

/// The guard's decision, with a host that does its part. `last` is what a caller
/// checks on top, after everything else and before the credential is used up.
fn decide(
    case: &Value,
    credential: &Value,
    call: &Value,
    last: impl Fn(&Value) -> Option<Value>,
) -> Value {
    let mut answers = json!({});
    for _ in 0..guard::MAX_ROUNDS {
        let request = json!({
            "fn": "step", "policy": case["policy"], "credential": credential, "call": call,
            "now": case["now"], "revokedList": case["revokedList"],
            "can": case.get("can").cloned().unwrap_or(json!([])), "answers": answers,
        });
        let request = parse_json_no_duplicates(&request.to_string()).expect("a request");
        let reply = guard::rules_json(&request).expect("an answer");
        match reply["next"].as_str().unwrap() {
            "fetch" => {
                for (kind, names) in reply["fetch"].as_object().unwrap() {
                    for name in names.as_array().unwrap() {
                        let name = name.as_str().unwrap();
                        answers[kind][name] = case["answers"][kind][name].clone();
                    }
                }
            }
            "mark" => {
                let refused = last(&reply["ifFirst"]);
                return refused.unwrap_or_else(|| match case["store"].as_str() {
                    None | Some("first") => reply["ifFirst"].clone(),
                    Some("used") => reply["ifUsed"].clone(),
                    _ => reply["ifFailed"].clone(),
                });
            }
            _ => {
                let decision = &reply["decision"];
                let refused = decision["allowed"]
                    .as_bool()
                    .unwrap()
                    .then(|| last(decision));
                return refused.flatten().unwrap_or_else(|| decision.clone());
            }
        }
    }
    panic!("the guard goes on asking");
}

/// What a decision says to a caller, against the part of it a case gives.
fn same_decision(got: &Value, want: &Value) -> Result<(), String> {
    for name in ["allowed", "reason", "detail", "issuer", "ruleId"] {
        if let Some(value) = want.get(name) {
            same(&got[name], value, name)?;
        }
    }
    // The help is not in the vector: it comes from the shared table.
    if let (Some(help), Some(reason)) = (got.get("help"), got["reason"].as_str()) {
        let table = vouch_core::help::help_for(reason, got["detail"].as_str());
        same(help, &json!(table), "help")?;
    }
    Ok(())
}

/// A request goes in as text, as a binding sends it.
fn ask(rule: fn(&Value) -> vouch_core::error::Result<Value>, request: Value) -> Value {
    rule(&parse_json_no_duplicates(&request.to_string()).unwrap()).expect("an answer")
}

#[test]
fn openai_calls_match_the_shared_vector() {
    let file = vector("other-calls");
    each(cases(&file, "openai"), |case| {
        let answer = ask(
            openai_call_json,
            json!({
                "fn": "openaiCall", "toolCall": case["toolCall"], "resource": case["resource"],
                "amount": case["amount"],
            }),
        );
        same(&answer["arguments"], &case["arguments"], "arguments")?;
        if case["call"].is_object() {
            for name in ["action", "resource"] {
                same(&answer["call"][name], &case["call"][name], name)?;
            }
            let amount = answer["call"].get("amount");
            let amount = amount.map(|a| {
                if a.is_number() {
                    a.clone()
                } else {
                    Value::Null
                }
            });
            same(&json!(amount), &json!(case["call"].get("amount")), "amount")?;
        }
        let got = decide(case, &case["credential"], &answer["call"], |_| None);
        same_decision(&got, &case["expect"])
    });
    each(cases(&file, "noFunction"), |case| {
        let request = json!({"fn": "openaiCall", "toolCall": case["toolCall"]});
        let answer = ask(openai_call_json, request);
        same(&answer["arguments"], &Value::Null, "arguments")?;
        let got = decide(case, &case["credential"], &answer["call"], |_| None);
        same(&got["allowed"], &json!(false), "allowed")
    });
}

#[test]
fn hasura_answers_match_the_shared_vector() {
    let file = vector("other-calls");
    each(cases(&file, "hasura"), |case| {
        let answer = ask(
            hasura_call_json,
            json!({
                "fn": "hasuraCall", "headers": case["headers"], "header": case["header"],
                "resource": case["resource"],
            }),
        );
        let decision = decide(case, &answer["credential"], &answer["call"], |_| None);
        same_decision(&decision, &case["expect"])?;
        let request = json!({"fn": "hasuraSession", "decision": decision, "roles": case["roles"]});
        let out = ask(hasura_session_json, request);
        same(&out["status"], &case["status"], "status")?;
        let body: Value = serde_json::from_str(out["body"].as_str().unwrap()).unwrap();
        same(&body, &case["body"], "body")
    });
    each(cases(&file, "sessions"), |case| {
        let passport = parse_json_no_duplicates(case["passport"].as_str().unwrap()).unwrap();
        same(
            &session(passport, case["roles"].clone()),
            &case["session"],
            "session",
        )
    });
}

/// The whole check of an agent card, in the order the guard keeps.
fn check_card(case: &Value) -> Value {
    let refused = |problem: CardProblem, issuer: &Value| {
        let (reason, detail, note) = problem.refusal();
        let detail = detail.map_or(issuer.clone(), |d| json!(d));
        json!({"allowed": false, "reason": reason, "detail": detail, "note": note, "issuer": issuer})
    };
    let card = match AgentCard::read(case["card"].as_str().unwrap()) {
        Ok(card) => card,
        Err(problem) => return refused(problem, &Value::Null),
    };
    let policy = policy::load(case["policy"].as_str().unwrap(), "policy").expect("a policy");
    let call = card.call(case["singleUse"] == true);
    decide(case, &json!(card.credential()), &call, |allowed| {
        let problem = card.problem(&allowed["passport"], &policy.trust)?;
        Some(refused(problem, &allowed["issuer"]))
    })
}

#[test]
fn agent_cards_match_the_shared_vector() {
    let file = vector("agent-card");
    assert_eq!(file["extension"], vouch_core::agent_card::A2A_EXTENSION_URI);
    each(cases(&file, "cases"), |case| {
        let mut want = case["expect"].clone();
        let got = check_card(case);
        if got.get("help").is_none() {
            // Made here from the card's problem: the guard adds the help.
            want.as_object_mut().unwrap().remove("ruleId");
        }
        same_decision(&got, &want)
    });
    each(cases(&file, "digests"), |case| {
        let card = AgentCard::read(case["card"].as_str().unwrap()).map_err(|e| format!("{e:?}"))?;
        same(&json!(card.identity()), &case["target"], "target")?;
        same(&json!(card.digest()), &case["digest"], "digest")
    });
    each(cases(&file, "unreadable"), |case| {
        same(&check_card(case)["allowed"], &json!(false), "allowed")
    });
    each(cases(&file, "signing"), |case| {
        let mut request = json!({"fn": "signCard", "card": case["card"], "issuer": case["issuer"]});
        if !case["parentCredential"].is_null() {
            request["parentCredential"] = case["parentCredential"].clone();
        }
        let intent = match guard::rules_json(&request) {
            Err(refused) => {
                let said = refused.to_string();
                let said = said.strip_prefix("json error: ").unwrap_or(&said);
                return same(&json!(said), &case["error"], "error");
            }
            Ok(answer) => answer["intent"].clone(),
        };
        same(&intent, &case["intent"], "intent")?;
        let credential = json!({"id": "urn:example:credential"});
        let request = json!({"fn": "signedCard", "card": case["card"], "credential": credential});
        let signed = guard::rules_json(&request).map_err(|e| e.to_string())?;
        let want: Value = serde_json::from_str(case["signed"].as_str().unwrap()).unwrap();
        same(&signed["card"], &want, "signed")
    });
}

#[test]
fn tool_listings_match_the_shared_vector() {
    let file = vector("tool-listing");
    // A resource or an amount that is a function is for the languages that
    // have one in their own guarded server.
    let has_no_function = |case: &&Value| {
        case["resource"]
            .get("function")
            .or(case["amount"].get("function"))
            .is_none()
    };
    let ours: Vec<Value> = cases(&file, "tools")
        .iter()
        .filter(has_no_function)
        .cloned()
        .collect();
    assert!(ours.len() >= 20);
    each(&ours, |case| {
        let answer = ask(
            tool_listing_json,
            json!({
                "fn": "toolListing", "tool": case["tool"], "resource": case["resource"],
                "amount": case["amount"], "hint": case["hint"],
            }),
        );
        same(&answer["tool"], &case["listed"], "tool")?;
        same(&answer["schemaDefaults"], &case["defaults"], "defaults")
    });
    each(cases(&file, "instructions"), |case| {
        let answer = ask(
            instructions_json,
            json!({"fn": "instructions", "target": case["target"], "roots": case["roots"]}),
        );
        let text = answer["instructions"].as_str().unwrap();
        assert!(json!(text.chars().count()).as_u64() <= file["maxInstructions"].as_u64());
        same(&answer["instructions"], &case["text"], "text")
    });
}

// ---------------------------------------------------------------------------
// OpenAI tool calls
// ---------------------------------------------------------------------------

fn openai(arguments: &str, resource: Value) -> Value {
    let function = json!({"name": "pay", "arguments": arguments});
    let request = json!({
        "fn": "openaiCall", "toolCall": {"function": function}, "resource": resource,
        "amount": "amount",
    });
    openai_call_json(&request).unwrap()
}

/// The call is one that `step` refuses, and nothing is handed over to run.
fn is_refused(answer: &Value) -> bool {
    answer["call"]["resource"].is_null()
        && answer["call"]["resourceError"].is_string()
        && answer["arguments"].is_null()
}

#[test]
fn arguments_that_can_be_read_in_two_ways_are_refused() {
    let deep = format!("{{\"a\":{}{}}}", "[".repeat(300), "]".repeat(300));
    for text in [
        r#"{"amount":1,"amount":1000}"#,
        r#"{"amount":1,"am\u006funt":1000}"#,
        r#"{"a":[{"b":1,"b":2}]}"#,
        r#"{"a":18446744073709551616}"#,
        r#"{"a":-9223372036854775809}"#,
        r#"{"a":1e999}"#,
        r#"{"a":NaN}"#,
        r#"{"a":"\\","b":-Infinity}"#,
        r#"{"a":"\"","b":NaN}"#,
        r#"{"a":"\ud800"}"#,
        &deep,
    ] {
        // Also with a template that does not name what is wrong.
        for resource in [Value::Null, json!("pay/{a}")] {
            let answer = openai(text, resource);
            assert!(is_refused(&answer), "{text}: {answer}");
        }
    }
}

#[test]
fn a_name_that_stands_twice_is_found_in_text_that_is_no_json() {
    let refused = |text: &str| {
        for resource in [Value::Null, json!("pay/{a}")] {
            let answer = openai(text, resource);
            assert!(is_refused(&answer), "{text}: {answer}");
            let why = &answer["call"]["resourceError"];
            assert_eq!(why, "an argument is named twice", "{text}");
        }
    };
    let deep = format!("{}1{}", "[".repeat(300), "]".repeat(300));
    let twice = [
        r#""a":{"b":1,"b":2}"#,
        r#""a":{"b":1,"\u0062" : 2}"#,
        r#""a":[{"x":"}"},{"b\"":1,"c":{"b":1},"b\"":2}]"#,
        r#""a":{"\ud83d\ude00":1,"\ud83d\uDE00":2}"#,
        r#""a":{"\ud800":1,"\ud800":2}"#,
    ];
    for twice in twice {
        // It ends too early, or goes on too long.
        refused(&format!("{{{twice}"));
        refused(&format!("{{{twice}}} x"));
        // Beside it stands something that stops a strict reader first.
        for other in [
            "-",
            "18446744073709551616",
            "-9223372036854775809",
            "1e999",
            "NaN",
            r#""\ud800""#,
            &deep,
        ] {
            refused(&format!("{{\"n\":{other},{twice}"));
            refused(&format!("{{{twice},\"n\":{other}"));
            refused(&format!("{{{twice},\"n\":{other}}}"));
        }
    }
    // The same through the whole guard, for a credential that says just this.
    let file = vector("other-calls");
    let good = &cases(&file, "openai")[0];
    for text in [
        r#"{"a":{"b":1,"b":2}"#,
        r#"{"a":{"b":1,"b":2},"n":-}"#,
        r#"{"a":{"b":1,"b":2},"n":18446744073709551616"#,
    ] {
        let answer = openai(text, Value::Null);
        let decision = decide(good, &good["credential"], &answer["call"], |_| None);
        assert_eq!(decision["reason"], "credential does not match request");
        assert_eq!(decision["detail"], "arguments cannot be canonicalized");
    }
}

#[test]
fn a_name_may_stand_again_in_another_object() {
    for text in [
        r#"{"a":{"b":1},"c":{"b":1}"#,
        r#"{"a":"a","b":["a","a"],"c":"{\"x\":1,\"x\":2}""#,
        r#"{"a":1,"A":2,"a\\":3,"\\u0061":4"#,
        r#"{"a":18446744073709551616"#,
        r#"{"a":-"#,
        r#""a": 1, "a": 2"#,
    ] {
        // Not named twice: refused only as text that is no JSON, as in Python.
        let answer = openai(text, Value::Null);
        assert_eq!(answer["arguments"], Value::Null, "{text}");
        assert_eq!(
            answer["call"]["resourceError"], "arguments are not JSON",
            "{text}"
        );
    }
}

#[test]
fn text_that_is_no_json_has_no_argument_to_read() {
    for text in [
        "amount=5",
        "from a - to b",
        "{\"amount\":5",
        "{'amount':5}",
        "{\"amount\":5,}",
        "{\"a\":\"NaN\"",
    ] {
        // Refused, as in Python: no function runs with text nobody can read.
        let whole = openai(text, Value::Null);
        assert_eq!(whole["arguments"], Value::Null, "{text}");
        assert_eq!(
            whole["call"]["resourceError"], "arguments are not JSON",
            "{text}"
        );
        assert!(!whole["call"]["amount"].is_number());
        let filled = openai(text, json!("pay/{amount}"));
        assert!(is_refused(&filled), "{filled}");
    }
    // Blank text stands for itself.
    for text in ["", "  "] {
        let whole = openai(text, Value::Null);
        assert_eq!(whole["arguments"], json!({ "_raw": text }), "{text:?}");
    }
}

#[test]
fn a_tool_call_with_a_mistake_is_an_error() {
    let tool_call = json!({"function": {"name": "pay", "arguments": "{}"}});
    assert!(openai_call_json(&json!({"toolCall": tool_call.to_string()})).is_ok());
    for request in [
        json!({}),
        json!({"toolCall": null}),
        json!({"toolCall": [tool_call]}),
        json!({"toolCall": "{\"name\":\"a\",\"name\":\"b\"}"}),
        json!({"toolCall": tool_call, "resource": "{a"}),
        json!({"toolCall": tool_call, "resource": 5}),
        json!({"toolCall": tool_call, "amount": ""}),
        json!({"toolCall": tool_call, "credential": "x"}),
    ] {
        assert!(openai_call_json(&request).is_err(), "{request}");
    }
}

// ---------------------------------------------------------------------------
// Hasura
// ---------------------------------------------------------------------------

#[test]
fn headers_with_a_mistake_are_an_error() {
    for request in [
        json!({}),
        json!({"headers": []}),
        json!({"headers": [], "resource": ""}),
        json!({"headers": {}, "resource": "r"}),
        json!({"headers": [["a"]], "resource": "r"}),
        json!({"headers": [["a", "b", "c"]], "resource": "r"}),
        json!({"headers": [["Vouch-Credential", null]], "resource": "r"}),
        json!({"headers": [["Vouch-Credential", ["x"]]], "resource": "r"}),
        json!({"headers": [], "resource": "r", "header": ""}),
        json!({"headers": [], "resource": "r", "headr": "X"}),
    ] {
        assert!(hasura_call_json(&request).is_err(), "{request}");
    }
}

fn passport(signer: &str) -> Value {
    json!({"issuer": signer, "intent": {"action": "hasura.request"}, "delegationChain": []})
}

fn session(passport: Value, roles: Value) -> Value {
    let decision = json!({"allowed": true, "passport": passport});
    let request = json!({"fn": "hasuraSession", "decision": decision, "roles": roles});
    let answer = ask(hasura_session_json, request);
    assert_eq!(answer["status"], 200);
    assert_eq!(answer["contentType"], "application/json");
    serde_json::from_str(answer["body"].as_str().unwrap()).unwrap()
}

#[test]
fn the_order_of_roles_is_the_one_that_was_written() {
    let (wide, narrow) = (
        ("did:web:b.example", "wide"),
        ("did:web:b.example:x", "narrow"),
    );
    for (first, second) in [(wide, narrow), (narrow, wide)] {
        let list = json!([[first.0, first.1], [second.0, second.1]]);
        let object = Map::from_iter([first, second].map(|(k, v)| (k.to_string(), json!(v))));
        for roles in [list, Value::Object(object)] {
            let got = session(
                passport("did:web:b.example:x:y"),
                json!({ "orgPrefixRoles": roles }),
            );
            assert_eq!(got["X-Hasura-Role"], first.1);
        }
    }
}

#[test]
fn only_a_clear_yes_opens_a_session() {
    let ask = |decision: &Value, roles: &Value| {
        hasura_session_json(&json!({"decision": decision, "roles": roles}))
    };
    let good = passport(SIGNER);
    let no = json!({"allowed": false, "reason": "credential revoked", "passport": good});
    let answer = ask(&no, &Value::Null).unwrap();
    assert_eq!(answer["allowed"], false);
    assert_eq!(answer["status"], 401);
    assert_eq!(answer["body"], "{\"error\":\"credential revoked\"}");
    for decision in [
        Value::Null,
        json!({}),
        json!({"allowed": "true", "passport": good}),
        json!({"allowed": 1, "passport": good}),
        json!({"allowed": true}),
        json!({"allowed": true, "passport": null}),
        json!({"allowed": true, "passport": {"issuer": SIGNER}}),
        json!({"allowed": true, "passport": {"intent": {}, "delegationChain": []}}),
    ] {
        assert!(ask(&decision, &Value::Null).is_err(), "{decision}");
    }
    let yes = json!({"allowed": true, "passport": good});
    for roles in [
        json!([]),
        json!({"didRole": {}}),
        json!({"didRoles": {SIGNER: null}}),
        json!({"didRoles": {SIGNER: ["admin"]}}),
        json!({"didRoles": [[SIGNER]]}),
        json!({"didRoles": SIGNER}),
        json!({"defaultRole": 5}),
    ] {
        assert!(ask(&yes, &roles).is_err(), "{roles}");
    }
}

// ---------------------------------------------------------------------------
// Agent cards
// ---------------------------------------------------------------------------

/// A card, and what the guard says about a credential `signer` made for it.
fn signed_card(card: &Value, signer: &str) -> (AgentCard, Value) {
    let card = AgentCard::read(&card.to_string()).unwrap();
    let digest = json!({ "cardDigest": card.digest() });
    let passport = json!({"issuer": signer, "intent": digest, "delegationChain": []});
    (card, passport)
}

fn problem(card: &Value, signer: &str) -> Option<CardProblem> {
    let (card, passport) = signed_card(card, signer);
    card.problem(&passport, &TrustPolicy::default())
}

#[test]
fn a_card_that_can_be_read_in_two_ways_is_not_read() {
    for (text, why) in [
        ("", CardProblem::NotJson),
        (
            "{\"url\":\"https://a.example\",\"url\":\"https://b.example\"}",
            CardProblem::NotJson,
        ),
        (
            "{\"vouchCredential\":{},\"vouchCredential\":{}}",
            CardProblem::NotJson,
        ),
        ("{\"n\":18446744073709551616}", CardProblem::NotJson),
        ("[]", CardProblem::NotAnObject),
        ("null", CardProblem::NotAnObject),
    ] {
        assert_eq!(AgentCard::read(text).err(), Some(why), "{text}");
    }
}

#[test]
fn an_unknown_signer_must_own_every_address_a_program_could_call() {
    let other = "https://b.example/";
    let base = json!({
        "url": "https://a.example/x",
        // These are pages to read, and no place to call the agent.
        "documentationUrl": other, "provider": {"url": other}, "iconUrl": other,
        "securitySchemes": {"o": {"flows": {"tokenUrl": other}}},
        "capabilities": {"streaming": true, "extensions": [{"uri": other}]},
        "skills": [{"id": "pay", "description": other, "examples": [other], "tags": [other]}],
    });
    assert_eq!(problem(&base, SIGNER), None);
    assert_eq!(
        problem(&base, "did:key:z6Mk1"),
        Some(CardProblem::UntrustedIssuer(Some("url".into())))
    );
    for (name, value, place) in [
        (
            "supportedInterfaces",
            json!([{"url": other}]),
            "supportedInterfaces[0].url",
        ),
        (
            "additional_interfaces",
            json!([{"url": "https://a.example/"}, {"url": other}]),
            "additional_interfaces[1].url",
        ),
        ("URL", json!(other), "URL"),
        (
            "\u{17f}upportedInterfaces",
            json!([{"url": other}]),
            "\u{17f}upportedInterfaces[0].url",
        ),
        ("endpoint", json!("b.example"), "endpoint"),
        (
            "mirrors",
            json!(["https://a.example/", other]),
            "mirrors[1]",
        ),
        (
            "gateway",
            json!({"eu": {"at": "\\\\b.example"}}),
            "gateway.eu.at",
        ),
        (
            "skills",
            json!([{"id": "pay", "endpoint": other}]),
            "skills[0].endpoint",
        ),
    ] {
        let https = value.to_string().contains("https://b.example/");
        let mut card = base.clone();
        card[name] = value;
        // An address that is not https shows nobody's ownership.
        let want = match https {
            true => CardProblem::Foreign(place.into()),
            false => CardProblem::NotHttps(place.into()),
        };
        assert_eq!(problem(&card, SIGNER), Some(want), "{card}");
    }
}

#[test]
fn an_address_that_is_not_plain_is_refused_for_every_signer() {
    let trust = |issuers: &[&str]| TrustPolicy {
        issuers: issuers.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    for url in [
        "http://b.example/",
        "https://a.example\\@b.example/",
        "https://a@b.example",
        "b.example",
    ] {
        for card in [
            json!({ "url": url }),
            json!({"url": "https://a.example/", "supportedInterfaces": [{ "url": url }]}),
        ] {
            let (card, passport) = signed_card(&card, SIGNER);
            for policy in [trust(&[SIGNER]), trust(&[])] {
                let got = card.problem(&passport, &policy);
                assert!(
                    matches!(got, Some(CardProblem::Address(_))),
                    "{url}: {got:?}"
                );
            }
        }
    }
    // This computer is for a signer that the policy names.
    let (card, passport) = signed_card(&json!({"url": "http://localhost:8000/"}), SIGNER);
    assert_eq!(card.problem(&passport, &trust(&[SIGNER])), None);
    let place = Some("url".into());
    let nobody = card.problem(&passport, &trust(&[]));
    assert_eq!(nobody, Some(CardProblem::UntrustedIssuer(place)));
}

#[test]
fn a_grant_covers_the_addresses_it_names() {
    let (a, b) = ("https://x.example/a", "https://x.example/b");
    let card = json!({"url": a, "supportedInterfaces": [{ "url": b }]});
    let (card, mut passport) = signed_card(&card, "did:key:z6Mk1");
    let root = "did:web:root.example";
    let link = |issuer: &str, intent: Value| json!({"issuer": issuer, "intent": intent});
    let trust = |accept_delegates| TrustPolicy {
        roots: vec![root.into()],
        accept_delegates,
        ..Default::default()
    };
    let foreign = |place: &str| Some(CardProblem::Foreign(place.into()));
    let stranger = Some(CardProblem::UntrustedIssuer(Some("url".into())));
    for (chain, want) in [
        (vec![link(root, json!({ "target": [a, b] }))], None),
        (
            vec![
                link(root, json!({ "target": [a, b] })),
                link("did:x:y", json!({})),
            ],
            None,
        ),
        (
            vec![link(root, json!({ "target": a }))],
            foreign("supportedInterfaces[0].url"),
        ),
        (vec![link(root, json!({ "target": b }))], foreign("url")),
        (
            vec![link(root, json!({ "target": "https://x.example/" }))],
            foreign("url"),
        ),
        (vec![link(root, json!({ "target": null }))], foreign("url")),
        (vec![link(root, Value::Null)], foreign("url")),
        (
            vec![
                link(root, json!({ "target": [a, b] })),
                link("did:x:y", json!({ "target": a })),
            ],
            foreign("supportedInterfaces[0].url"),
        ),
        (
            vec![link("did:x:y", json!({ "target": [a, b] }))],
            stranger.clone(),
        ),
        (
            vec![
                link("did:x:y", json!({ "target": [a, b] })),
                link(root, json!({ "target": [a, b] })),
            ],
            stranger.clone(),
        ),
    ] {
        passport["delegationChain"] = json!(chain);
        assert_eq!(card.problem(&passport, &trust(None)), want, "{chain:?}");
        assert_eq!(card.problem(&passport, &trust(Some(false))), stranger);
    }
}

#[test]
fn a_signer_the_policy_names_may_sign_any_plain_card() {
    let (card, passport) = signed_card(&json!({"url": "https://b.example/"}), SIGNER);
    let me = || vec![SIGNER.to_string()];
    let key = (SIGNER.to_string(), PinnedKey::default());
    let default = TrustPolicy::default;
    for (trust, allowed) in [
        (
            TrustPolicy {
                issuers: me(),
                ..default()
            },
            true,
        ),
        (
            TrustPolicy {
                roots: me(),
                ..default()
            },
            true,
        ),
        (
            TrustPolicy {
                keys: vec![key],
                ..default()
            },
            true,
        ),
        (
            TrustPolicy {
                allow_any_issuer: true,
                ..default()
            },
            false,
        ),
        (
            TrustPolicy {
                issuers: vec!["*".into()],
                ..default()
            },
            false,
        ),
    ] {
        assert_eq!(
            card.problem(&passport, &trust).is_none(),
            allowed,
            "{trust:?}"
        );
    }
}

#[test]
fn a_card_with_long_names_and_many_addresses_is_read_in_one_pass() {
    let mirrors: Vec<String> = (0..20_000)
        .map(|i| format!("https://a.example/{i}"))
        .collect();
    let mut card = json!({"url": "https://a.example/"});
    card["m".repeat(200_000)] = json!(mirrors);
    assert_eq!(problem(&card, SIGNER), None);
}

// ---------------------------------------------------------------------------
// What an MCP server tells agents
// ---------------------------------------------------------------------------

fn tool() -> Value {
    json!({
        "name": "pay",
        "description": "Pays a bill.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "note": {"type": "string"}, "id": {"type": "integer"},
                "tags": {"type": "array"}, "limit": {"type": "integer", "default": 5},
            },
            "required": ["note", "id"],
        },
    })
}

fn listing(tool: Value, settings: Value) -> Value {
    let mut request = settings;
    request["tool"] = tool;
    tool_listing_json(&request).unwrap()
}

#[test]
fn the_owner_hears_what_a_signature_or_a_grant_leaves_out() {
    assert_eq!(listing(tool(), json!({}))["advice"], json!([]));
    assert_eq!(
        listing(tool(), json!({"roots": true}))["advice"],
        json!([
            "a grant for a path does not cover calls to pay. Say what each call acts on, for \
             example resource = \"pay/{id}/{limit}/{note}\", which a grant for pay covers"
        ])
    );
    let settings = json!({"resource": "pay/{tags}", "amount": "id"});
    assert_eq!(
        listing(tool(), settings)["advice"],
        json!([
            "the resource of pay names tags, so a call that leaves tags out, or gives a list or \
             an object for it, is refused",
            "a signature for pay does not cover note, limit: its resource is \"pay/{tags}\". Name \
             an argument there to have it signed"
        ])
    );
}

#[test]
fn a_tool_that_no_call_can_reach_is_reported() {
    let said = |settings| listing(tool(), settings)["problem"].clone();
    assert_eq!(
        said(json!({"resource": "pay/{id}", "amount": "id"})),
        Value::Null
    );
    assert_eq!(
        said(json!({"resource": "pay/{who}"})),
        "'pay': the resource template 'pay/{who}' names {who}, which is not one of its arguments"
    );
    assert_eq!(
        said(json!({"amount": "cost"})),
        "'pay': amount names 'cost', which is not one of its arguments"
    );
    let mut own = tool();
    assert_eq!(listing(own.clone(), json!({}))["takesCredential"], false);
    own["inputSchema"]["properties"]["credential"] = json!({"type": "string"});
    assert_eq!(listing(own, json!({}))["takesCredential"], true);
}

#[test]
fn a_listing_with_a_mistake_is_an_error() {
    assert!(tool_listing_json(&json!({"tool": tool().to_string()})).is_ok());
    for request in [
        json!({}),
        json!({"tool": null}),
        json!({"tool": {}}),
        json!({"tool": {"name": 5}}),
        json!({"tool": {"name": "a", "_meta": []}}),
        json!({"tool": {"name": "a", "description": 5}, "amount": "x"}),
        json!({"tool": "{\"name\":\"a\",\"name\":\"b\"}"}),
        json!({"tool": tool(), "resource": "{a}{b}"}),
        json!({"tool": tool(), "resource": ""}),
        json!({"tool": tool(), "amount": 5}),
        json!({"tool": tool(), "roots": ["did:web:a"]}),
        json!({"tool": tool(), "hints": false}),
    ] {
        assert!(tool_listing_json(&request).is_err(), "{request}");
    }
}

#[test]
fn the_owners_own_instructions_come_first() {
    let ask = |own: Value| instructions_json(&json!({"target": "files", "own": own}));
    let added = instructions("files", &[]);
    for nothing in [Value::Null, json!("")] {
        assert_eq!(ask(nothing).unwrap()["instructions"], json!(added));
    }
    let both = format!("Reads files.\n\n{added}");
    assert_eq!(
        ask(json!("Reads files.")).unwrap()["instructions"],
        json!(both)
    );
    assert!(ask(json!(5)).is_err());
    for request in [
        json!({}),
        json!({"target": 5}),
        json!({"target": "a", "roots": [5]}),
    ] {
        assert!(instructions_json(&request).is_err(), "{request}");
    }
}
