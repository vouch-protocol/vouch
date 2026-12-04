//! The verifier decision against the shared, Python-generated vector: for
//! every request the Rust core must give the reference's verdict, refusal
//! text, passport and replay identity, byte for byte.

mod common;

use serde_json::Value;
use std::fs;

use vouch_core::decision::{decide_json, MISSING_MLDSA44_KEY};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/verify-decision/vector.json"
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read verify-decision vector"))
        .expect("parse verify-decision vector")
}

#[test]
fn decisions_match_reference() {
    let v = vector();
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() > 50);
    let mut failures = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let expect = &case["expect"];
        match decide_json(&case["request"]) {
            Err(e) => {
                let ok = match expect["error"].as_str() {
                    Some("missing_mldsa44_key") => e.to_string().contains(MISSING_MLDSA44_KEY),
                    // The reference raised on a setting; the core refuses the
                    // request.
                    Some("invalid_request") => !e.to_string().contains(MISSING_MLDSA44_KEY),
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
                for k in ["valid", "reason", "passport"] {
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

#[test]
fn fetch_plan_names_only_what_the_decision_needs() {
    use vouch_core::decision::fetch_plan_json;
    let v = vector();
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
    let v = vector();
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
