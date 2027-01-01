//! Reputation: the core answers as the Python reference does.
//!
//! `test-vectors/reputation/vector.json` holds requests and what their answers
//! must hold, made by `scripts/gen_reputation_vectors.py`. Cases that name a
//! `store` run the loop of a kept record, with this test playing the store.

#![cfg(feature = "std")]

mod common;
use common::ed25519_only;
use std::collections::HashMap;

use serde_json::{json, Value};
use vouch_core::limits::rules_json;

const VECTOR: &str = include_str!("../../../test-vectors/reputation/vector.json");

/// Run one request on a store, as a wrapper does.
fn run(request: &Value, store: &mut HashMap<String, String>) -> Value {
    let mut request = request.clone();
    let mut answer = rules_json(&ed25519_only(&request)).expect("the request is taken");
    if answer["next"] == "read" {
        let key = answer["key"].as_str().expect("a key").to_string();
        request["stored"] = json!({ key.clone(): store.get(&key) });
        answer = rules_json(&ed25519_only(&request)).expect("the request is taken");
    }
    match answer["next"].as_str() {
        Some("done") => answer["answer"].clone(),
        Some("swap") => {
            let key = answer["key"].as_str().expect("a key").to_string();
            assert_eq!(answer["old"].as_str(), store.get(&key).map(String::as_str));
            let new = answer["new"].as_str().expect("new text").to_string();
            store.insert(key, new);
            answer["ifSwapped"].clone()
        }
        other => panic!("unexpected next: {other:?}"),
    }
}

/// Every member `want` names is in `got`; numbers agree within 1e-12.
fn holds(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::Number(a), Value::Number(b)) => {
            (a.as_f64().unwrap() - b.as_f64().unwrap()).abs() <= 1e-12
        }
        (Value::Object(a), Value::Object(b)) => a
            .iter()
            .all(|(name, v)| b.get(name).is_some_and(|got| holds(v, got))),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| holds(a, b))
        }
        _ => want == got,
    }
}

#[test]
fn reputation_answers_as_python_does() {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    let cases = vector["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    let mut stores: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut failures = Vec::new();
    for case in cases {
        let request = &case["request"];
        let got = match case["store"].as_str() {
            Some(name) => run(request, stores.entry(name.to_string()).or_default()),
            None => match rules_json(&ed25519_only(request)) {
                Ok(answer) => answer,
                Err(error) => json!({ "error": error.to_string() }),
            },
        };
        if !holds(&case["expect"], &got) {
            failures.push(format!(
                "{}: want {} got {got}",
                case["name"], case["expect"]
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn standing(op: &str, stored: Option<Value>) -> Value {
    let mut request = json!({
        "fn": "reputation.standing", "op": op, "did": "did:web:a.example",
        "now": "2026-06-01T00:00:00Z",
    });
    if let Some(stored) = stored {
        request["stored"] = stored;
    }
    rules_json(&ed25519_only(&request)).unwrap()
}

#[test]
fn a_store_that_cannot_answer_is_never_a_middle_score() {
    let first = standing("read", None);
    assert_eq!(first["next"], "read");
    assert_eq!(first["ifFailed"]["allowed"], false);
    assert_eq!(first["ifFailed"]["numbers"], Value::Null);
    let key = first["key"].as_str().unwrap().to_string();
    for bad in [json!("50"), json!("{}"), json!(50)] {
        let answer = standing("success", Some(json!({ key.clone(): bad })));
        assert_eq!(
            answer["answer"]["reasons"],
            json!(["limit_record_unreadable"])
        );
    }
    let swap = standing("success", Some(json!({ key: null })));
    assert_eq!(swap["next"], "swap");
    assert_eq!(swap["ifFailed"]["allowed"], false);
    assert_eq!(swap["ifBusy"]["reasons"], json!(["limit_store_busy"]));
}

#[test]
fn a_clock_set_back_does_not_move_the_last_action_back() {
    let mut store = HashMap::new();
    let mut request = json!({
        "fn": "reputation.standing", "op": "success", "did": "did:web:a.example",
        "now": "2026-06-01T00:00:00Z",
    });
    let first = run(&request, &mut store);
    request["now"] = json!("2020-01-01T00:00:00Z");
    let second = run(&request, &mut store);
    assert_eq!(
        second["numbers"]["lastActionAt"],
        first["numbers"]["lastActionAt"]
    );
    assert_eq!(second["numbers"]["score"], 52);
}

#[test]
fn a_change_that_is_not_a_number_is_refused() {
    for amount in [json!(null), json!("5"), json!(true)] {
        let request = json!({
            "fn": "reputation.standing", "op": "slash", "did": "did:web:a.example",
            "now": "2026-06-01T00:00:00Z", "amount": amount,
        });
        assert!(rules_json(&request).is_err(), "{request}");
    }
}
