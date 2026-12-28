use super::*;
use serde_json::json;

fn body() -> Value {
    json!({
        "title": "Fix the login bug and email Asha when done",
        "endsIn": 3600,
        "lines": [
            {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
            {"action": "run_tests"},
            {"action": "crm_lookup", "different": "customer_id", "max": 20},
            {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
            {"action": "pay", "total": {"argument": "amount", "max": 500}},
            {"action": "deploy", "ask": true}
        ]
    })
}

const YAML: &str = "job: Fix the login bug and email Asha when done
ends_in: 1h
target: acme-dev
free:
  - read_file: { path: acme-app/ }
  - run_tests
limited:
  - crm_lookup: { different: customer_id, max: 20 }
  - send_email: { max: 1, to: asha@acme.com }
  - pay: { total: amount, max: 500 }
ask_first:
  - deploy
";

#[test]
fn the_yaml_is_the_one_of_the_design() {
    assert_eq!(to_text(&body(), Some("acme-dev")).unwrap(), YAML);
    let back = from_text(YAML).unwrap();
    assert_eq!(back["body"], body());
    assert_eq!(back["target"], json!("acme-dev"));
}

#[test]
fn tricky_values_round_trip() {
    let body = json!({
        "title": "Say: \"hi\" # not a comment",
        "endsIn": 5430,
        "lines": [
            {"action": "a", "where": {"n": {"value": "20"}, "p": {"value": "x/"},
                                      "q": {"within": "plain"}, "r": {"value": 7},
                                      "s": {"oneOf": ["x", 2, true]}, "t": {"value": {"k": [1]}},
                                      "u": {"value": "true"}, "v": {"value": " padded"}}},
            {"action": "odd: name", "max": 3},
            {"action": "b", "ask": true, "where": {"env": {"value": "prod"}}}
        ]
    });
    let text = to_text(&body, None).unwrap();
    assert_eq!(from_text(&text).unwrap()["body"], body, "{text}");
}

#[test]
fn an_unknown_key_is_refused_with_its_line() {
    let text = YAML.replace("target: acme-dev", "target: acme-dev\nwatched_by: x");
    let err = from_text(&text).unwrap_err().to_string();
    assert!(
        err.contains("line 4") && err.contains("watched_by"),
        "{err}"
    );
    let err = from_text("job: x\nends_in: 1h\nlimited:\n  - send_email\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("line 4"), "{err}");
    let err = from_text("job: x\nends_in: 1h\nfree:\n  - a: { max: 2 }\n")
        .unwrap_err()
        .to_string();
    assert!(err.contains("line 4"), "{err}");
    assert!(from_text("job: x\nends_in: 1 hour\nfree:\n  - a\n").is_err());
    assert!(from_text("job: x\nends_in: 1h\nfree:\n  - a: { path: ../etc/ }\n").is_err());
}

#[test]
fn the_screen_names_every_line_and_flags_look_alikes() {
    let mut body = body();
    body["lines"][3]["where"]["to"]["value"] = json!("asha@acme.com.evil.io");
    let shown = show(&json!({"fn": "job.show", "body": body, "agentDid": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "labels": {"crm_lookup": "look up customers"}, "fence": "on", "keyLocked": false}))
    .unwrap();
    let text = shown["text"].as_str().unwrap();
    assert!(text.contains("ends in 1 hour"), "{text}");
    assert!(text.contains("look up customers"), "{text}");
    assert!(text.contains("20 different customers"), "{text}");
    assert!(text.contains("ASK ME FIRST"), "{text}");
    assert!(text.contains("Everything else is refused."), "{text}");
    // Fenced, the agent cannot reach the key: no warning about it.
    assert!(!text.contains("Your key is not locked"), "{text}");
    assert!(text.contains("only starts like a familiar one"), "{text}");
    let unfenced = show(&json!({"fn": "job.show", "body": body, "agentDid": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "fence": "off", "keyLocked": false}))
    .unwrap();
    assert!(unfenced["text"]
        .as_str()
        .unwrap()
        .contains("Your key is not locked"));
    assert!(look_alike("аsha@acme.com").is_some());
    assert!(look_alike("asha@acme.com").is_none());
}

#[test]
fn the_family_tree_and_its_growth_note() {
    let mut members = vec![json!({"did": "lead"})];
    for i in 0..10 {
        let parent = if i == 0 {
            "lead".to_string()
        } else {
            format!("h{}", i - 1)
        };
        members.push(json!({"did": format!("h{i}"), "parent": parent}));
    }
    let out = family(
        &json!({"fn": "job.family", "members": members, "last": 4, "lastAt": 0, "now": 1000}),
    )
    .unwrap();
    assert_eq!(out["helpers"], json!(10));
    assert_eq!(out["depth"], json!(10));
    assert_eq!(
        out["note"],
        json!("Your agent now has 10 helpers, 10 levels deep.")
    );
    let quiet = family(&json!({"fn": "job.family", "members": out["members"], "last": 4, "lastAt": 900, "now": 1000})).unwrap();
    assert_eq!(quiet["note"], Value::Null);
    let not_doubled = family(&json!({"fn": "job.family", "members": members, "last": 6})).unwrap();
    assert_eq!(not_doubled["note"], Value::Null);
}

fn vector(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/job/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_text_vector_holds() {
    let v = vector("text.json");
    for case in v["cases"].as_array().unwrap() {
        let target = case.get("target").and_then(Value::as_str);
        assert_eq!(
            to_text(&case["body"], target).unwrap(),
            case["text"].as_str().unwrap()
        );
        let back = from_text(case["text"].as_str().unwrap()).unwrap();
        assert_eq!(back["body"], case["body"]);
    }
    for case in v["refused"].as_array().unwrap() {
        let err = from_text(case["text"].as_str().unwrap())
            .unwrap_err()
            .to_string();
        if let Some(line) = case.get("line") {
            assert!(err.contains(&format!("line {line}")), "{err}");
        }
    }
}

#[test]
fn the_suggest_vector_holds() {
    let v = vector("suggest.json");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 22);
    for case in cases {
        let mut request = case["request"].clone();
        request["fn"] = json!("job.suggest");
        let got = crate::job_suggest::suggest(&request).unwrap();
        assert_eq!(got["body"], case["body"], "{}", case["request"]["prompt"]);
        assert_eq!(got["why"], case["why"]);
        assert_eq!(
            to_text(&case["body"], None).unwrap(),
            case["text"].as_str().unwrap()
        );
    }
}

#[test]
fn the_wire_vector_holds() {
    let v = vector("wire.json");
    for case in v["issue"].as_array().unwrap() {
        let r = &case["request"];
        let s = |k: &str| r[k].as_str().unwrap();
        let got = crate::job::issue(
            &r["body"],
            s("cardId"),
            s("storeId"),
            s("nowIso"),
            s("ownerDid"),
            s("agentDid"),
            s("target"),
        )
        .unwrap();
        assert_eq!(got, case["answer"]);
    }
    for case in v["callResource"].as_array().unwrap() {
        let got = crate::job::call_resource(case["cardId"].as_str().unwrap(), &case["arguments"])
            .unwrap();
        assert_eq!(got, case["resource"].as_str().unwrap());
    }
    for case in v["callDigest"].as_array().unwrap() {
        let s = |k: &str| case[k].as_str().unwrap();
        assert_eq!(
            crate::job::call_digest(s("action"), s("target"), s("resource")),
            s("callDigest")
        );
    }
    for case in v["check"].as_array().unwrap() {
        let got = crate::job::rules_json(&json!({
            "fn": "job.check", "credential": case["credential"], "call": case["call"], "storeId": case["storeId"],
        }))
        .unwrap();
        assert_eq!(got, case["check"]);
    }
}

#[test]
fn the_code_note_shows_only_when_a_line_runs_code() {
    let agent = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let screen = |actions: &[&str], runs: Option<bool>| {
        let lines: Vec<Value> = actions.iter().map(|a| json!({"action": a})).collect();
        let mut request = json!({"fn": "job.show", "agentDid": agent,
            "body": {"title": "A job", "endsIn": 3600, "lines": lines}});
        if let Some(r) = runs {
            request["runsCode"] = json!(r);
        }
        show(&request).unwrap()["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let note = "test code the agent writes runs as you";
    assert!(!screen(&["crm_lookup", "send_email"], None).contains(note));
    assert!(screen(&["crm_lookup", "run_tests"], None).contains(note));
    assert!(screen(&["execShell"], None).contains(note));
    assert!(!screen(&["run_tests"], Some(false)).contains(note));
    assert!(screen(&["crm_lookup"], Some(true)).contains(note));
}
