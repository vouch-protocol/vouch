//! Replays test-vectors/delegatee-keys/vector.json, which the Python reference
//! wrote: grants that name the post-quantum keys of the agent they are for.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use vouch_core::decision::{decide_json, MISSING_MLDSA_KEY, NAMES_NOT_SENT};
use vouch_core::delegatee_keys::{read_line, write_line};
use vouch_core::fleet::{verify_delegated_chain, FleetOptions};

fn vector(list: &str) -> Vec<Value> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/delegatee-keys/vector.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    file[list].as_array().unwrap().clone()
}

/// The core's answer to a case, in the vector's form.
fn answer(request: &Value) -> Value {
    match decide_json(request) {
        Ok(a) if a["valid"] == true => {
            let mut out = json!({"valid": true, "keyNamedBy": a["passport"]["keyNamedBy"]});
            if a["namesNotSent"] == true {
                out["namesNotSent"] = json!(true);
            }
            out
        }
        Ok(a) => json!({"valid": false, "reason": a["reason"]}),
        Err(e) if e.to_string().contains(MISSING_MLDSA_KEY) => json!({"error": MISSING_MLDSA_KEY}),
        Err(e) if e.to_string().contains(NAMES_NOT_SENT) => json!({"error": "names_not_sent"}),
        Err(e) => json!({"error": e.to_string()}),
    }
}

#[test]
fn every_case_gets_the_answer_python_gives() {
    let cases = vector("cases");
    assert!(
        cases.len() >= 38,
        "the vector holds the cases of the design"
    );
    let mut wrong = Vec::new();
    for case in &cases {
        let got = answer(&case["request"]);
        if got != case["expect"] {
            wrong.push(format!(
                "{}: got {got}, want {}",
                case["name"], case["expect"]
            ));
        }
        let good = case["name"].as_str().unwrap().starts_with("good-");
        assert_eq!(case["expect"]["valid"] == true, good, "{}", case["name"]);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_agents_line_is_read_and_written_the_same_way() {
    for case in vector("lines") {
        let text = case["text"].as_str().unwrap();
        let Ok((did, keys)) = read_line(text) else {
            assert!(case["read"].is_null(), "{}", case["name"]);
            continue;
        };
        let read = json!({"did": did, "delegateeKeys": keys});
        assert_eq!(read, case["read"], "{}", case["name"]);
        let raw = |name: &str| {
            let text = read["delegateeKeys"][name].as_str()?;
            Some(vouch_core::multikey::decode(text).unwrap().raw_key)
        };
        let (mldsa, slhdsa128) = (raw("mldsa"), raw("slhdsa128"));
        let line = write_line(&did, mldsa.as_deref(), slhdsa128.as_deref()).unwrap();
        assert_eq!(line, text.trim(), "{}", case["name"]);
    }
}

#[cfg(feature = "std")]
#[test]
fn a_policy_names_the_same_callers() {
    for case in vector("names") {
        let request = json!({
            "fn": "callersByName", "document": case["document"], "also": case["also"],
        });
        let got = vouch_core::policy::rules_json(&request).unwrap();
        assert_eq!(got["dids"], case["dids"], "{}", case["name"]);
    }
}

#[test]
fn a_walk_names_the_same_keys() {
    for walk in vector("walks") {
        let got = vouch_core::grant_chain::rules_json(&walk["request"]).unwrap();
        assert_eq!(got, walk["expect"], "{}", walk["name"]);
    }
    let bad = json!({"fn": "noteNamedKeys", "named": {}, "given": {}, "grant": {}});
    let refused = vouch_core::grant_chain::rules_json(&bad).unwrap();
    assert!(refused["error"].is_string(), "{refused}");
}

#[test]
fn a_card_names_the_keys_of_its_vitals_service() {
    let entries = vector("vitalsKeys");
    assert!(!entries.is_empty());
    for entry in entries {
        match vouch_core::job::rules_json(&entry["request"]) {
            Ok(got) => assert_eq!(got, entry["expect"], "{}", entry["name"]),
            Err(e) => assert_eq!(entry["expect"]["error"], true, "{}: {e}", entry["name"]),
        }
    }
}

#[test]
fn a_fleet_gets_the_answer_python_gives() {
    for fleet in vector("fleets") {
        let keys = |member: &str| -> BTreeMap<String, Vec<u8>> {
            let table = fleet[member].as_object().unwrap().iter();
            table
                .map(|(did, key)| {
                    let raw = vouch_core::multikey::decode(key.as_str().unwrap());
                    (did.clone(), raw.unwrap().raw_key)
                })
                .collect()
        };
        let mldsa = keys("mldsaKeys");
        let result = verify_delegated_chain(
            fleet["credentials"].as_array().unwrap(),
            &FleetOptions {
                trusted_root: &keys("trustedRoot"),
                revoked: &[],
                now_iso: "2026-12-31T12:01:00Z",
                clock_skew_seconds: 30,
                require_action: None,
                require_target: None,
                require_resource: None,
                check_status: false,
                status_lists: None,
                max_depth: None,
                mldsa_keys: Some(&mldsa),
                require_post_quantum: fleet["requirePostQuantum"].as_bool().unwrap(),
            },
        );
        let (name, want) = (&fleet["name"], &fleet["expect"]);
        assert_eq!(json!(result.ok), want["ok"], "{name}: {:?}", result.reason);
        assert_eq!(json!(result.key_named_by), want["keyNamedBy"], "{name}");
        assert_eq!(result.to_json()["keyNamedBy"], want["keyNamedBy"], "{name}");
        assert_eq!(json!(result.reason), want["reason"], "{name}");
    }
}

#[cfg(feature = "std")]
#[test]
fn a_call_has_the_strictest_tier_of_its_chain() {
    for entry in vector("tiers") {
        let got = vouch_core::policy::rules_json(&entry["request"]).unwrap();
        assert_eq!(got["tier"], entry["tier"], "{}", entry["name"]);
        let mut bad = entry["request"].clone();
        bad["chain"] = json!([1]);
        assert!(vouch_core::policy::rules_json(&bad).is_err());
    }
}
