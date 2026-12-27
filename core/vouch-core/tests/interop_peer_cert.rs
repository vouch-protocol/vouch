//! The caller's SPIFFE ID, read from its certificate (`peerId`), against the
//! chains the Python reference made.
//!
//! The chains in `svid-chains.json` are ECDSA, which this crate does not
//! check: the host does. Here the host says yes to every question, so these
//! runs test the path rules. The Ed25519 chains of `peer-certificates.json`
//! are checked in full.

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
    let mut answers: Vec<bool> = Vec::new();
    loop {
        let mut request = request.clone();
        request["fn"] = "peerId".into();
        request["answers"] = json!(answers);
        let answer = vouch_core::guard::rules_json(&request).unwrap();
        if answer["next"] != "verify" {
            return (answer, answers.len());
        }
        answers.push(yes);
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
    let vector = read("peer-certificates.json");
    let now = now_ms(vector["now"].as_str().unwrap());
    let bundles = &vector["bundles"];
    let mut ed25519 = 0;
    for case in vector["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let at = case["now"].as_str().map_or(now, now_ms);
        // This host says yes, so an ECDSA or RSA case refused only by its
        // signature is left to the SDK tests, which check signatures.
        let (answer, asked) = peer_id(
            json!({ "chain": case["chain"], "bundles": bundles, "nowMs": at }),
            true,
        );
        if asked == 0 {
            ed25519 += 1;
        } else if case["needsSignatureCheck"] == true {
            continue;
        }
        assert_eq!(answer["spiffeId"], case["spiffeId"], "{name}: {answer}");
        if case["spiffeId"].is_null() {
            assert_eq!(answer["reason"], case["reason"], "{name}: {answer}");
        }
    }
    assert!(ed25519 >= 8, "{ed25519}");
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
