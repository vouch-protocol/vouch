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
    for case in v["named"].as_array().unwrap() {
        let target = case.get("target").and_then(Value::as_str);
        let names = read_names(case.get("names")).unwrap();
        assert_eq!(
            to_text_named(&case["body"], target, &names).unwrap(),
            case["text"].as_str().unwrap()
        );
        let back = from_text(case["text"].as_str().unwrap()).unwrap();
        assert_eq!(back["body"], case["body"]);
        assert_eq!(back["names"], case["names"]);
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
    assert_eq!(cases.len(), 57);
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

const DRONE_A: &str = "st_37EWfWxhwVEGTT5BcjfE2L";
const DRONE_B: &str = "st_5DU2L2vQsyTXuu9NEUKT3f";
const SPARE: &str = "st_7KhXzYt7pTgoNMDYrCyg4z";

fn drone_body() -> Value {
    json!({
        "title": "Look up customers from the drones",
        "endsIn": 3600,
        "lines": [
            {"action": "read_map"},
            {"action": "crm_lookup", "different": "customer_id", "max": 10,
             "shares": {DRONE_A: 4, DRONE_B: 6}},
            {"action": "send_email", "max": 3, "shares": {DRONE_B: 1}}
        ],
        "alone": [DRONE_A, DRONE_B, SPARE]
    })
}

fn drone_names() -> Names {
    [(DRONE_A, "Drone A"), (DRONE_B, "Drone B")]
        .into_iter()
        .map(|(s, n)| (s.to_string(), n.to_string()))
        .collect()
}

#[test]
fn devices_and_their_shares_round_trip_with_their_names() {
    let text = to_text_named(&drone_body(), None, &drone_names()).unwrap();
    assert_eq!(
        text,
        format!(
            "job: Look up customers from the drones\nends_in: 1h\nalone:\n  - Drone A: {DRONE_A}\n  - Drone B: {DRONE_B}\n  - {SPARE}\nfree:\n  - read_map\nlimited:\n  - crm_lookup: {{ different: customer_id, max: 10, shares: {{ Drone A: 4, Drone B: 6 }} }}\n  - send_email: {{ max: 3, shares: {{ Drone B: 1 }} }}\n"
        )
    );
    let back = from_text(&text).unwrap();
    assert_eq!(back["body"], drone_body());
    assert_eq!(
        back["names"],
        json!({DRONE_A: "Drone A", DRONE_B: "Drone B"})
    );
    // With no names, the ids stand in.
    let plain = to_text(&drone_body(), None).unwrap();
    assert!(
        plain.contains(&format!("shares: {{ {DRONE_A}: 4, {DRONE_B}: 6 }}")),
        "{plain}"
    );
    let back = from_text(&plain).unwrap();
    assert_eq!(back["body"], drone_body());
    assert!(back.get("names").is_none());
}

#[test]
fn a_share_names_a_listed_device_once() {
    let head = format!("job: x\nends_in: 1h\nalone:\n  - Drone A: {DRONE_A}\nlimited:\n");
    let refused = [
        format!("{head}  - a: {{ max: 5, shares: {{ Drone C: 1 }} }}\n"),
        format!("{head}  - a: {{ max: 5, shares: {{ Drone A: 1, {DRONE_A}: 2 }} }}\n"),
        format!("{head}  - a: {{ max: 5, shares: {{ Drone A: 6 }} }}\n"),
        format!("{head}  - a: {{ max: 5, shares: {{ Drone A: two }} }}\n"),
        format!("{head}  - a: {{ max: 5, shares: 3 }}\n"),
        format!("job: x\nends_in: 1h\nalone:\n  - Drone A: {DRONE_A}\nfree:\n  - a: {{ shares: {{ Drone A: 1 }} }}\n"),
        format!("job: x\nends_in: 1h\nalone:\n  - Drone A: {DRONE_A}\n  - Drone A: {DRONE_B}\nfree:\n  - a\n"),
        format!("job: x\nends_in: 1h\nalone:\n  - Drone A: {DRONE_A}\n  - Drone B: {DRONE_A}\nfree:\n  - a\n"),
        "job: x\nends_in: 1h\nalone:\n  - Drone A: st_nope\nfree:\n  - a\n".to_string(),
        format!("job: x\nends_in: 1h\nalone:\n  - Drone {{A}}: {DRONE_A}\nfree:\n  - a\n"),
        format!("job: x\nends_in: 1h\nalone:\n  - {DRONE_B}: {DRONE_A}\nfree:\n  - a\n"),
    ];
    for text in refused {
        let err = from_text(&text).unwrap_err().to_string();
        assert!(
            err.contains("line") || err.contains("share"),
            "{text}: {err}"
        );
    }
    // A store id not listed under alone may take a share: the card lists it.
    let ok = from_text(&format!(
        "{head}  - a: {{ max: 5, shares: {{ {DRONE_B}: 2 }} }}\n"
    ))
    .unwrap();
    assert_eq!(ok["body"]["lines"][0]["shares"], json!({DRONE_B: 2}));
}

#[test]
fn an_argument_named_like_a_line_word_is_quoted_and_kept() {
    let body = json!({
        "title": "Buy stock",
        "endsIn": 600,
        "lines": [{"action": "buy", "max": 2, "where": {"shares": {"value": 10}, "max": {"value": "x"}}}]
    });
    let text = to_text(&body, None).unwrap();
    assert!(
        text.contains("\"shares\": 10") && text.contains("\"max\": x"),
        "{text}"
    );
    assert_eq!(from_text(&text).unwrap()["body"], body);
    // Inside a value, a name is still given once, quoted or not.
    let twice = "job: x\nends_in: 1h\nfree:\n  - a: { k: { value: { max: 1, \"max\": 2 } } }\n";
    assert!(from_text(twice)
        .unwrap_err()
        .to_string()
        .contains("given twice"));
}

#[test]
fn the_screen_says_each_devices_share_in_plain_words() {
    let names = json!({DRONE_A: "Drone A", DRONE_B: "Drone B"});
    let shown = show(
        &json!({"fn": "job.show", "body": drone_body(), "names": names,
        "agentDid": "did:key:z6Mkagent", "fence": "on", "keyLocked": true}),
    )
    .unwrap();
    let text = shown["text"].as_str().unwrap();
    assert!(
        text.contains("    Drone A may use 4 of the 10 customers, Drone B 6\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "    Drone B may use 1 of the 3 calls to send_email, this computer the other 2\n"
        ),
        "{text}"
    );
    assert!(text.contains("On their own: Drone A (st_37EWfWxhw...E2L), Drone B (st_5DU2L2vQs...T3f), st_7KhXzYt7p...g4z\n"), "{text}");
    assert!(text.contains("A limited line it has no share of is refused there."));
    // A name for a store that is not a device, or a look-alike name, is caught.
    assert!(show(
        &json!({"fn": "job.show", "body": body(), "names": {DRONE_A: "Drone A"},
        "agentDid": "did:key:z6Mkagent"})
    )
    .is_err());
    let odd = show(
        &json!({"fn": "job.show", "body": drone_body(), "names": {DRONE_A: "Drоne A"},
        "agentDid": "did:key:z6Mkagent"}),
    )
    .unwrap();
    assert!(odd["warnings"].to_string().contains("Drоne A"), "{odd}");
    // A screen with no devices says nothing about them.
    let plain =
        show(&json!({"fn": "job.show", "body": body(), "agentDid": "did:key:z6Mkagent"})).unwrap();
    assert!(!plain["text"].as_str().unwrap().contains("On their own"));
}

const VITALS: &str = "did:web:vitals.acme.com";

fn vitals_body() -> Value {
    json!({
        "title": "Fix the login bug",
        "endsIn": 3600,
        "lines": [
            {"action": "read_file", "where": {"path": {"within": "app/"}}},
            {"action": "read_file", "where": {"path": {"within": "docs/"}}},
            {"action": "run_tests"},
            {"action": "crm_lookup", "max": 20},
            {"action": "deploy", "ask": true}
        ],
        "vitals": VITALS,
        "watchedBy": ["did:web:guard-a.acme.com", "did:web:guard-b.acme.com"],
        "offline": [
            {"after": 0, "lines": ["f1", "f2", "f3", "l1"]},
            {"after": 600, "lines": ["f1", "f3"]},
            {"after": 3600, "lines": []}
        ]
    })
}

#[test]
fn a_card_text_names_the_keys_of_its_vitals_service() {
    let pair = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
    let key = crate::multikey::encode_mldsa_public(&pair.public_key()).unwrap();
    let did = "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX";
    let agent = "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH";
    let mut body = vitals_body();
    body["vitals"] = json!(format!("{did}={key}"));
    let text = to_text(&body, None).unwrap();
    let back = from_text(&text).unwrap();
    assert_eq!(back["body"], body, "{text}");
    let id = "4Ld6nMnFzTpTqYz8uY1yLJ";
    let issue = |body: &Value| {
        let store = format!("st_{id}");
        crate::job::issue(
            body,
            id,
            &store,
            "2026-12-28T10:00:00Z",
            "did:web:o",
            agent,
            "t",
        )
    };
    let issued = issue(&back["body"]).unwrap();
    let job = &issued["intent"]["policy"]["job"];
    assert_eq!(
        job["countedAt"],
        json!({"vitals": did, "vitalsKeys": {"mldsa": key}})
    );
    let card = crate::job::Card::read(job).unwrap();
    assert_eq!(card.to_json(), *job);
    // The agent that holds the card reads the key beside the service's DID.
    let held = crate::job::rules_json(&json!({
        "fn": "job.heldVitalsKeys",
        "card": {"credentialSubject": {"intent": issued["intent"].clone()}},
    }))
    .unwrap();
    assert_eq!(held, json!({"vitals": did, "keys": {"mldsa": key}}));
    // The person who signs reads which service counts, never its key.
    for from in [json!({"body": body}), json!({"card": job})] {
        let mut request = from;
        request["fn"] = json!("job.show");
        request["agentDid"] = json!(agent);
        let screen = show(&request).unwrap()["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            screen.contains("Counted at: the vitals service did:key:z6Mk"),
            "{screen}"
        );
        assert!(!screen.contains(&key[..20]), "{screen}");
    }
    for bad in [
        format!("{did}="),
        format!("{did}={key},{key}"),
        format!("did:web:vitals.acme.com={key}"),
        format!("{did}=z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX"),
    ] {
        body["vitals"] = json!(bad);
        assert!(to_text(&body, None).is_err(), "{bad:.80}");
        assert!(issue(&body).is_err(), "{bad:.80}");
        assert!(
            from_text(&text.replace(&format!("{did}={key}"), &bad)).is_err(),
            "{bad:.80}"
        );
    }
}

#[test]
fn a_card_counted_at_a_vitals_service_round_trips() {
    let text = to_text(&vitals_body(), Some("acme-dev")).unwrap();
    assert_eq!(
        text,
        "job: Fix the login bug\nends_in: 1h\ntarget: acme-dev\ncounted_at: did:web:vitals.acme.com\n\
         watched_by:\n  - did:web:guard-a.acme.com\n  - did:web:guard-b.acme.com\n\
         free:\n  - read_file: { path: app/ }\n  - read_file: { path: docs/ }\n  - run_tests\n\
         limited:\n  - crm_lookup: { max: 20 }\nask_first:\n  - deploy\n\
         offline:\n  - at once: [read_file, run_tests, crm_lookup]\n  - after 10m: [f1, run_tests]\n  - after 1h: []\n"
    );
    let back = from_text(&text).unwrap();
    assert_eq!(back["body"], vitals_body(), "{text}");
    assert_eq!(back["target"], json!("acme-dev"));
    // The body issues as a card, and the card reads back.
    let issued = crate::job::issue(
        &back["body"],
        "4Ld6nMnFzTpTqYz8uY1yLJ",
        "st_4Ld6nMnFzTpTqYz8uY1yLJ",
        "2026-12-28T10:00:00Z",
        "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX",
        "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH",
        "acme-dev",
    )
    .unwrap();
    let card = crate::job::Card::read(&issued["intent"]["policy"]["job"]).unwrap();
    assert_eq!(card.vitals.as_deref(), Some(VITALS));
    assert_eq!(card.watched_by.len(), 2);
    assert_eq!(card.offline.len(), 3);
}

#[test]
fn watchers_are_sorted_and_an_offline_step_names_actions_in_any_order() {
    let text = "job: x\nends_in: 1h\ncounted_at: did:web:v.example\nwatched_by:\n  - did:web:b.example\n  - did:web:a.example\nfree:\n  - a\n  - b\noffline:\n  - after 90s: [b, a]\n";
    let back = from_text(text).unwrap();
    assert_eq!(
        back["body"]["watchedBy"],
        json!(["did:web:a.example", "did:web:b.example"])
    );
    assert_eq!(
        back["body"]["offline"],
        json!([{"after": 90, "lines": ["f1", "f2"]}])
    );
}

#[test]
fn the_vitals_members_are_refused_when_they_do_not_hold() {
    let head = "job: x\nends_in: 1h\n";
    let refused = [
        // watched_by and offline need counted_at.
        format!("{head}watched_by:\n  - did:web:a.example\nfree:\n  - a\n"),
        format!("{head}free:\n  - a\noffline:\n  - at once: [a]\n"),
        // counted_at is a did:key with an Ed25519 key, or a did:web.
        format!("{head}counted_at: did:example:nope\nfree:\n  - a\n"),
        format!("{head}counted_at: st_4Ld6nMnFzTpTqYz8uY1yLJ\nfree:\n  - a\n"),
        // A watcher once, and a DID.
        format!("{head}counted_at: did:web:v.example\nwatched_by:\n  - did:web:a.example\n  - did:web:a.example\nfree:\n  - a\n"),
        format!("{head}counted_at: did:web:v.example\nwatched_by:\n  - guard-a\nfree:\n  - a\n"),
        // Steps go up in time, start "at once" or "after", and name the card's lines.
        format!("{head}counted_at: did:web:v.example\nfree:\n  - a\noffline:\n  - after 10m: [a]\n  - after 5m: [a]\n"),
        format!("{head}counted_at: did:web:v.example\nfree:\n  - a\noffline:\n  - after 0s: [a]\n"),
        format!("{head}counted_at: did:web:v.example\nfree:\n  - a\noffline:\n  - later: [a]\n"),
        format!("{head}counted_at: did:web:v.example\nfree:\n  - a\noffline:\n  - at once: [b]\n"),
        format!("{head}counted_at: did:web:v.example\nfree:\n  - a\noffline:\n  - at once: a\n"),
        format!("{head}counted_at: did:web:v.example\nfree:\n  - a\noffline: [a]\n"),
        // A name that is both an action and a line id cannot be read.
        format!("{head}counted_at: did:web:v.example\nfree:\n  - f1\n  - f2\noffline:\n  - at once: [f1]\n"),
    ];
    for text in refused {
        assert!(from_text(&text).is_err(), "{text}");
    }
    // The text cannot name one of several lines whose id is another action.
    let body = json!({
        "title": "x", "endsIn": 3600, "vitals": "did:web:v.example",
        "lines": [{"action": "f2"}, {"action": "f2"}, {"action": "f1"}],
        "offline": [{"after": 0, "lines": ["f1"]}]
    });
    assert!(to_text(&body, None).is_err());
}
