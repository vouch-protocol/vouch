//! The verifier decision against the shared, Python-generated vector: for
//! every request the Rust core must give the reference's verdict, refusal
//! text, passport and replay identity, byte for byte.

mod common;

use serde_json::Value;
use std::fs;

use vouch_core::decision::{decide_json, MISSING_MLDSA_KEY};

fn vector(folder: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/{folder}/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read the vector"))
        .expect("parse the vector")
}

#[test]
fn decisions_match_reference() {
    let v = vector("verify-decision");
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() > 50);
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let expect = &case["expect"];
        match decide_json(&case["request"]) {
            Err(e) => {
                let ok = match expect["error"].as_str() {
                    Some("missing_mldsa_key") => e.to_string().contains(MISSING_MLDSA_KEY),
                    // The reference raised on a setting; the core refuses the
                    // request.
                    Some("invalid_request") => !e.to_string().contains(MISSING_MLDSA_KEY),
                    _ => false,
                };
                if !ok && !common::needs_std(&e.to_string()) {
                    failures.push(format!("{name}: error {e}, expected {expect}"));
                }
            }
            Ok(got) => {
                if expect.get("error").is_some() {
                    failures.push(format!("{name}: got {got}, expected an error"));
                    continue;
                }
                // Status lists are gzip-compressed, and gzip is in the std
                // build only: without it a status check fails closed.
                if !cfg!(feature = "std")
                    && got["reason"]
                        .as_str()
                        .is_some_and(|r| r.ends_with("status_unavailable"))
                {
                    assert_eq!(got["valid"], false, "{name}: must fail closed");
                    continue;
                }
                for k in ["valid", "reason", "cause", "windowTime", "passport"] {
                    if got[k] != expect[k] {
                        failures.push(format!("{name}: {k} {} != {}", got[k], expect[k]));
                    }
                }
                let (g, e) = (&got["replay"], &expect["replay"]);
                if g["key"] != e["key"] || g["singleUse"] != e["singleUse"] {
                    failures.push(format!("{name}: replay {g} != {e}"));
                }
                if let (Some(a), Some(b)) = (g["expiresAt"].as_f64(), e["expiresAt"].as_f64()) {
                    if a != b {
                        failures.push(format!("{name}: expiresAt {a} != {b}"));
                    }
                } else if g["expiresAt"] != e["expiresAt"] {
                    failures.push(format!("{name}: expiresAt {g} != {e}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// What the published 4.3.0 packages issued (credentials, grants, sub-grants
/// and status lists) is accepted or refused as the changelog's upgrade
/// section says.
#[test]
fn artifacts_of_release_4_3_0() {
    let v = vector("compat-4.3.0");
    let cases = v["cases"].as_array().expect("cases");
    // 16 requests for each of 3 producers, and 11 of each asked again with
    // requirePostQuantum false, where 5.0 answers otherwise than 4.4.
    assert_eq!(cases.len(), 81);
    for case in cases {
        let (name, expect) = (case["name"].as_str().unwrap(), &case["expect"]);
        let got = match decide_json(&case["request"]) {
            Ok(got) => got,
            Err(e) if common::needs_std(&e.to_string()) => continue,
            Err(e) => panic!("{name}: {e}"),
        };
        // Status lists are gzip-compressed, and gzip is in the std build only.
        if !cfg!(feature = "std") && case["request"].get("statusLists").is_some() {
            assert_eq!(got["valid"], false, "{name}: must fail closed");
            continue;
        }
        for k in ["valid", "reason", "cause"] {
            assert_eq!(got[k], expect[k], "{name}: {k}");
        }
    }
}

#[test]
fn fetch_plan_names_only_what_the_decision_needs() {
    use vouch_core::decision::fetch_plan_json;
    let v = vector("verify-decision");
    let case = |name: &str| {
        v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("case {name}"))["request"]
            .clone()
    };
    let with_phase = |mut req: Value, phase: &str| {
        req["phase"] = Value::String(phase.into());
        req
    };
    // Every case: a refusal before anything is fetched is the decision's own
    // refusal, and a credential the plan lets through names its status lists
    // only once the signatures verify.
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let Ok(plan) = fetch_plan_json(&with_phase(c["request"].clone(), "documents")) else {
            continue;
        };
        if let Some(refusal) = plan["refusal"].as_str() {
            assert_eq!(Some(refusal), c["expect"]["reason"].as_str(), "{name}");
            assert!(plan["dids"].as_array().unwrap().is_empty(), "{name}");
        }
        let Ok(status) = fetch_plan_json(&with_phase(c["request"].clone(), "statusLists")) else {
            continue;
        };
        if c["expect"]["valid"] == true {
            assert!(status["refusal"].is_null(), "{name}");
        }
    }
    // A did:web root's document is named; a status list is named only after
    // the signatures verify.
    let plan = fetch_plan_json(&with_phase(
        case("chain from a did:web root, no document"),
        "documents",
    ))
    .unwrap();
    assert_eq!(plan["dids"], serde_json::json!(["did:web:grantor.example"]));
    let revoked = case("grant revoked");
    let plan = fetch_plan_json(&with_phase(revoked.clone(), "statusLists")).unwrap();
    assert_eq!(
        plan["statusLists"],
        serde_json::json!(["https://root.example/status/1"])
    );
    let mut forged = revoked.clone();
    forged["credential"]["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000ff".into();
    let plan = fetch_plan_json(&with_phase(forged, "statusLists")).unwrap();
    assert_eq!(plan["refusal"], "the signature does not verify");
    assert!(plan["statusLists"].as_array().unwrap().is_empty());
    // No trusted roots: refused before any fetch.
    let mut untrusted = revoked;
    untrusted.as_object_mut().unwrap().remove("trustedRoots");
    let plan = fetch_plan_json(&with_phase(untrusted, "documents")).unwrap();
    assert!(plan["refusal"]
        .as_str()
        .unwrap()
        .starts_with("the chain's starting point is not trusted"));
}

#[test]
fn replay_identity_matches_reference() {
    let v = vector("verify-decision");
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let expect = &case["expect"]["replay"];
        let req = &case["request"];
        if !expect.is_object() || !req["credential"].is_object() {
            continue;
        }
        let mut ask = serde_json::json!({"credential": req["credential"], "now": req["now"]});
        for k in ["clockSkewSeconds", "maxReplayWindowSeconds"] {
            if let Some(x) = req.get(k) {
                ask[k] = x.clone();
            }
        }
        let got = vouch_core::decision::replay_identity_json(&ask).unwrap();
        assert_eq!(&got, expect, "{}", case["name"]);
        checked += 1;
    }
    assert!(checked > 20);
    // A credential whose proofs the verifier refuses has no replay identity.
    let refused = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "proof set of three")
        .unwrap();
    let ask = serde_json::json!({"credential": refused["request"]["credential"], "now": refused["request"]["now"]});
    assert!(vouch_core::decision::replay_identity_json(&ask).is_err());
}

/// Every clock skew gives the same keep-until: validUntil plus the largest
/// skew any verifier may allow. So verifiers that share one replay store,
/// each with its own skew, all see a used credential as used.
#[test]
fn replay_identity_keeps_for_the_largest_skew() {
    use vouch_core::decision::replay_identity_json;
    use vouch_core::time::{parse_protocol_time_ns, MAX_CLOCK_SKEW_SECONDS};
    let v = vector("verify-decision");
    let mut checked = 0;
    for case in v["cases"].as_array().unwrap() {
        let (name, req) = (case["name"].as_str().unwrap(), &case["request"]);
        if !case["expect"]["replay"].is_object() || !req["credential"].is_object() {
            continue;
        }
        let until = req["credential"]["validUntil"].as_str().unwrap();
        let micros = parse_protocol_time_ns(until).unwrap().div_euclid(1000);
        let want = micros as f64 / 1e6 + MAX_CLOCK_SKEW_SECONDS as f64;
        let own = req
            .get("clockSkewSeconds")
            .and_then(|s| s.as_i64())
            .unwrap_or(30);
        let mut keys = Vec::new();
        for skew in [0, 1, 30, 119, 120, own] {
            let ask = serde_json::json!({
                "credential": req["credential"],
                "now": req["now"],
                "clockSkewSeconds": skew,
            });
            // A smaller skew may read a proof as made too far ahead; the
            // case's own skew always answers.
            let Ok(got) = replay_identity_json(&ask) else {
                assert_ne!(skew, own, "{name}: its own skew has no replay identity");
                continue;
            };
            assert_eq!(got["expiresAt"].as_f64(), Some(want), "{name}, skew {skew}");
            keys.push(got["key"].clone());
            checked += 1;
        }
        assert!(
            keys.windows(2).all(|w| w[0] == w[1]),
            "{name}: the key moved"
        );
    }
    assert!(checked > 100);
    let case = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["expect"]["replay"].is_object() && c["request"]["credential"].is_object())
        .unwrap();
    for bad in [
        serde_json::json!(-1),
        serde_json::json!(121),
        serde_json::json!(1.5),
        serde_json::json!(true),
        serde_json::json!("30"),
    ] {
        let ask = serde_json::json!({
            "credential": case["request"]["credential"],
            "now": case["request"]["now"],
            "clockSkewSeconds": bad,
        });
        assert!(replay_identity_json(&ask).is_err(), "skew {bad}");
    }
}
