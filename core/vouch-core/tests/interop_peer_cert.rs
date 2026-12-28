//! The caller's SPIFFE ID, read from its certificate (`peerId`), against the
//! chains the Python reference made.
//!
//! For `svid-chains.json` a host answers the signature questions and says yes
//! to each, so those runs test the path rules. The files of certificates are
//! checked in full, by the built-in check.

#![cfg(feature = "std")]

use serde_json::{json, Value};

fn read(path: &str) -> Value {
    let text = std::fs::read_to_string(format!(
        "{}/../../test-vectors/spiffe/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Ask until done, answering each question with `yes`.
fn peer_id(request: Value, yes: bool) -> (Value, usize) {
    let mut answers: Vec<Value> = Vec::new();
    loop {
        let mut request = request.clone();
        request["fn"] = "peerId".into();
        request["answers"] = json!(answers);
        let answer = vouch_core::guard::rules_json(&request).unwrap();
        if answer["next"] != "verify" {
            return (answer, answers.len());
        }
        answers.push(json!({"question": answer["question"], "yes": yes}));
        assert!(answers.len() <= 64, "the search must end");
    }
}

fn now_ms(text: &str) -> i64 {
    (vouch_core::time::parse_protocol_time_ns(text).unwrap() / 1_000_000) as i64
}

#[test]
fn the_shared_chains_are_judged_as_python_judges_them() {
    let vector = read("svid-chains.json");
    let now = now_ms(vector["now"].as_str().unwrap());
    let domain = vector["trustDomain"].as_str().unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (answer, _) = peer_id(
            json!({
                "chain": case["chain"],
                "bundles": { domain: case["bundle"] },
                "nowMs": now,
            }),
            true,
        );
        assert_eq!(answer["spiffeId"], case["spiffeId"], "{name}: {answer}");
        if case["spiffeId"].is_null() {
            assert_eq!(answer["reason"], case["reason"], "{name}: {answer}");
        }
    }
}

#[test]
fn the_shared_certificates_are_judged_as_python_judges_them() {
    for file in ["peer-certificates.json", "svid-certificates.json"] {
        let vector = read(file);
        let now = now_ms(vector["now"].as_str().unwrap());
        let bundles = &vector["bundles"];
        for case in vector["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let at = case["now"].as_str().map_or(now, now_ms);
            let (answer, asked) = peer_id(
                json!({ "chain": case["chain"], "bundles": bundles, "nowMs": at, "builtIn": true }),
                false,
            );
            assert_eq!(asked, 0, "{name}");
            assert_eq!(answer["spiffeId"], case["spiffeId"], "{name}: {answer}");
            if case["spiffeId"].is_null() {
                assert_eq!(answer["reason"], case["reason"], "{name}: {answer}");
                assert_eq!(answer.get("detail"), case.get("detail"), "{name}");
            }
        }
    }
}

/// A host that says yes is never asked about an algorithm or a key that is not
/// accepted.
#[test]
fn a_host_that_says_yes_cannot_let_a_refused_one_in() {
    let vector = read("svid-certificates.json");
    let now = now_ms(vector["now"].as_str().unwrap());
    let mut refused = 0;
    for case in vector["cases"].as_array().unwrap() {
        if case.get("detail").is_none() {
            continue;
        }
        let (answer, asked) = peer_id(
            json!({ "chain": case["chain"], "bundles": vector["bundles"], "nowMs": now }),
            true,
        );
        assert_eq!(asked, 0, "{}", case["name"]);
        assert_eq!(answer["detail"], case["detail"], "{}", case["name"]);
        refused += 1;
    }
    assert!(refused >= 8);
}

#[test]
fn a_host_that_says_no_refuses() {
    let vector = read("svid-chains.json");
    let now = now_ms(vector["now"].as_str().unwrap());
    let domain = vector["trustDomain"].as_str().unwrap();
    let case = vector["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "intermediate")
        .unwrap();
    let (answer, asked) = peer_id(
        json!({ "chain": case["chain"], "bundles": { domain: case["bundle"] }, "nowMs": now }),
        false,
    );
    assert!(asked > 0);
    assert_eq!(answer["reason"], "svid_untrusted");
}

#[test]
fn a_setup_mistake_is_an_error_and_no_certificate_is_a_refusal() {
    let vector = read("peer-certificates.json");
    let rules = |request: Value| vouch_core::guard::rules_json(&request);
    for bundles in [
        json!({}),
        json!({"Example.org": vector["bundles"]["example.org"]}),
        json!({"example.org": "not a certificate"}),
        json!({"example.org": []}),
    ] {
        assert!(
            rules(json!({"fn": "peerId", "bundles": bundles})).is_err(),
            "{bundles}"
        );
    }
    let bundles = &vector["bundles"];
    assert_eq!(
        rules(json!({"fn": "peerId", "bundles": bundles})).unwrap()["ok"],
        true
    );
    for chain in [Value::Null, json!([])] {
        let answer =
            rules(json!({"fn": "peerId", "bundles": bundles, "chain": chain, "nowMs": 0})).unwrap();
        assert_eq!(answer["reason"], "svid_unavailable");
    }
    for chain in [json!("junk"), json!(["AAAA"]), json!([7])] {
        let answer =
            rules(json!({"fn": "peerId", "bundles": bundles, "chain": chain, "nowMs": 0})).unwrap();
        assert_eq!(answer["reason"], "svid_malformed", "{chain}");
    }
}

/// An answer counts only for the question it names. One that lands on another
/// question, because the host asked about other certificates in between or
/// mixed up its answers, refuses the certificate.
#[test]
fn an_answer_for_another_question_refuses() {
    let vector = read("svid-chains.json");
    let now = now_ms(vector["now"].as_str().unwrap());
    let domain = vector["trustDomain"].as_str().unwrap();
    let case = vector["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "intermediate")
        .unwrap();
    let request = |answers: Value| {
        vouch_core::guard::rules_json(&json!({
            "fn": "peerId",
            "chain": case["chain"],
            "bundles": { domain: case["bundle"] },
            "nowMs": now,
            "answers": answers,
        }))
    };
    let first = request(json!([])).unwrap();
    assert_eq!(first["next"], "verify");
    let question = first["question"].as_str().unwrap();
    assert_eq!(question.len(), 64);
    // The right question goes on to the next one.
    let second = request(json!([{"question": question, "yes": true}])).unwrap();
    assert_eq!(second["next"], "verify", "{second}");
    assert_ne!(second["question"], first["question"]);
    // Another question's name, or the two answers swapped, refuse.
    let other = "0".repeat(64);
    let answer = request(json!([{"question": other, "yes": true}])).unwrap();
    assert_eq!(answer["reason"], "svid_untrusted", "{answer}");
    let swapped = json!([
        {"question": second["question"], "yes": true},
        {"question": question, "yes": true},
    ]);
    let answer = request(swapped).unwrap();
    assert_eq!(answer["reason"], "svid_untrusted", "{answer}");
    // A bare yes is no answer.
    assert!(request(json!([true])).is_err());
    assert!(request(json!([{"question": question, "yes": true, "more": 1}])).is_err());
}

/// A resumed TLS session shows the leaf alone. What was kept for its own trust
/// domain is tried for it, and what was kept for any other domain is not.
#[test]
fn kept_certificates_count_for_their_own_trust_domain_only() {
    let vector = read("peer-certificates.json");
    let now = now_ms(vector["now"].as_str().unwrap());
    let case = vector["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "an intermediate")
        .unwrap();
    let (leaf, mid) = (&case["chain"][0], &case["chain"][1]);
    let ask = |kept: Value| {
        let request = json!({
            "fn": "peerId",
            "chain": [leaf],
            "bundles": vector["bundles"],
            "nowMs": now,
            "kept": kept,
            "builtIn": true,
        });
        vouch_core::guard::rules_json(&request)
    };
    let as_der = |pem: &Value| {
        let text: String = pem
            .as_str()
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        Value::String(text)
    };
    let answer = ask(json!({ "example.org": [as_der(mid)] })).unwrap();
    assert_eq!(answer["spiffeId"], case["spiffeId"], "{answer}");
    // Another domain's list, however long, is not looked at.
    let others: Vec<Value> = (0..300).map(|_| json!("not a certificate")).collect();
    let answer = ask(json!({ "partner.test": others, "example.org": [as_der(mid)] })).unwrap();
    assert_eq!(answer["spiffeId"], case["spiffeId"], "{answer}");
    let answer = ask(json!({ "partner.test": [as_der(mid)] })).unwrap();
    assert_eq!(answer["reason"], "svid_untrusted", "{answer}");
    // One list for every domain is a mistake in the caller.
    assert!(ask(json!([as_der(mid)])).is_err());
}
