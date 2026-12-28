//! A robot scope the checks cannot read in full never allows a motion.
//!
//! The four cases first (a real scope, misspelt limits, an empty scope, a
//! signed credential handed in where the scope goes), then every case of
//! `test-vectors/robotics/scope_vector.json` through the generic robotics
//! call, the same entry point every binding uses.

use serde_json::{json, Value};
use vouch_core::robotics::{
    check_physical_action, scope_problems, MotionCollector, MotionSample, PhysicalAction,
};
use vouch_core::robotics_call;

fn fast() -> PhysicalAction {
    PhysicalAction {
        force_n: Some(80.0),
        speed_mps: Some(2.0),
        near_humans: Some(true),
        ..Default::default()
    }
}

fn gentle() -> PhysicalAction {
    PhysicalAction {
        force_n: Some(10.0),
        speed_mps: Some(0.2),
        near_humans: Some(true),
        ..Default::default()
    }
}

fn scope() -> Value {
    json!({"maxForceN": 20, "maxSpeedMps": 0.5, "maxSpeedNearHumansMps": 0.25})
}

#[test]
fn a_real_scope_refuses_a_fast_motion_with_two_reasons() {
    let res = check_physical_action(&scope(), &fast());
    assert!(!res.ok);
    assert_eq!(res.reasons.len(), 2, "{:?}", res.reasons);
    assert!(res.reasons[0].starts_with("force_exceeded"));
    assert!(res.reasons[1].starts_with("near_humans speed_exceeded"));
    assert!(check_physical_action(&scope(), &gentle()).ok);
}

#[test]
fn an_action_that_does_not_say_who_is_near_counts_as_near() {
    let near_cap = json!({"maxSpeedNearHumansMps": 0.1});
    let unsaid = PhysicalAction {
        speed_mps: Some(3.0),
        ..Default::default()
    };
    let res = check_physical_action(&near_cap, &unsaid);
    assert!(!res.ok);
    assert_eq!(
        res.reasons,
        vec!["near_humans speed_exceeded: 3 m/s > 0.1 m/s"]
    );
    let no_one = PhysicalAction {
        near_humans: Some(false),
        ..unsaid.clone()
    };
    assert!(check_physical_action(&near_cap, &no_one).ok);

    // A motion sample that does not say counts as near too.
    let mut c = MotionCollector::new(Some(near_cap));
    c.record(&MotionSample {
        speed_mps: Some(3.0),
        ..Default::default()
    })
    .unwrap();
    let d = c.digest();
    assert_eq!(d["breachCount"], json!(1));
    assert_eq!(d["maxSpeedNearHumansMps"], json!(3.0));
}

#[test]
fn misspelt_limits_are_refused() {
    let res = check_physical_action(&json!({"maxForceNN": 20, "maxSpeedMsp": 0.5}), &fast());
    assert!(!res.ok);
    assert_eq!(
        res.reasons,
        vec![
            "scope_malformed: unknown member \"maxForceNN\"",
            "scope_malformed: unknown member \"maxSpeedMsp\"",
            "scope_malformed: the scope sets no limit",
        ]
    );
    assert!(!check_physical_action(&json!({"maxForceNN": 20}), &gentle()).ok);
    let mut one_extra = scope();
    one_extra["maxSpeedNearHuman"] = json!(0.1);
    let res = check_physical_action(&one_extra, &gentle());
    assert_eq!(
        res.reasons,
        vec!["scope_malformed: unknown member \"maxSpeedNearHuman\""]
    );
}

#[test]
fn an_empty_scope_is_refused() {
    let res = check_physical_action(&json!({}), &gentle());
    assert!(!res.ok);
    assert_eq!(
        res.reasons,
        vec!["scope_malformed: the scope sets no limit"]
    );
    assert!(!check_physical_action(&json!({}), &PhysicalAction::default()).ok);
}

#[test]
fn a_signed_credential_in_place_of_a_scope_is_refused() {
    let cred = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "PhysicalCapabilityScope"],
        "issuer": "did:web:authority.example.com",
        "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {"id": "did:web:robot.example.com", "physicalScope": scope()},
        "proof": {"type": "DataIntegrityProof"},
    });
    let res = check_physical_action(&cred, &gentle());
    assert!(!res.ok);
    assert!(res
        .reasons
        .contains(&"scope_malformed: unknown member \"credentialSubject\"".to_string()));
    assert!(res
        .reasons
        .contains(&"scope_malformed: the scope sets no limit".to_string()));
    assert!(check_physical_action(&cred["credentialSubject"]["physicalScope"], &gentle()).ok);
}

#[test]
fn anything_but_a_plain_object_is_refused() {
    for v in [
        json!([]),
        json!([scope()]),
        json!("maxForceN"),
        json!(20),
        Value::Null,
    ] {
        let res = check_physical_action(&v, &gentle());
        assert!(!res.ok);
        assert_eq!(res.reasons, vec!["scope_malformed: not an object"]);
    }
    assert!(scope_problems(&scope()).is_empty());
    assert!(scope_problems(&json!({"allowedZones": []})).is_empty());
}

#[test]
fn the_plain_check_through_the_call_table_refuses_an_empty_scope() {
    let out = robotics_call::call(
        "check_physical_action_scope",
        &json!({"scope": {}, "action": {"forceN": 1.0}}).to_string(),
        "2026-01-01T00:00:00Z",
    )
    .unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], json!(false));
}

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/robotics/scope_vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("scope vector")).expect("json")
}

#[test]
fn scope_vector_matches_python() {
    let doc = vector();
    let now = doc["now"].as_str().unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 60, "scope vector too small");
    let mut ran = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let out = robotics_call::call(c["fn"].as_str().unwrap(), &c["request"].to_string(), now);
        if c["error"] == json!(true) {
            assert!(out.is_err(), "{name}: expected a refusal, got {out:?}");
        } else {
            let out = match out {
                Ok(o) => o,
                // A no_std build refuses what needs std; every other case must match.
                Err(e) if !cfg!(feature = "std") && e.to_string().contains("std feature") => {
                    continue
                }
                Err(e) => panic!("{name}: {e}"),
            };
            let got: Value = serde_json::from_str(&out).unwrap();
            assert_eq!(got, c["expect"], "{name}");
        }
        ran += 1;
    }
    assert!(ran >= 60);
}

/// The vector's typed actions through the JSON action API the bindings use: a
/// value the case leaves out is left out of the action, so a left-out
/// nearHumans is checked as a person near.
#[test]
fn scope_vector_typed_actions_match_python() {
    let doc = vector();
    let typed = doc["typedActions"].as_array().expect("typedActions");
    assert!(!typed.is_empty());
    for c in typed {
        let name = c["name"].as_str().unwrap();
        let out = vouch_core::robotics_json::check_physical_action_scope(
            &c["scope"].to_string(),
            &c["action"].to_string(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        let got: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(got, c["expect"], "{name}");
    }
}

#[test]
fn near_humans_left_out_stays_distinct_from_false_and_counts_as_near() {
    let unsaid = PhysicalAction::default();
    assert_eq!(unsaid.near_humans, None);
    assert!(unsaid.counts_as_near_humans());
    let no_one = PhysicalAction {
        near_humans: Some(false),
        ..Default::default()
    };
    assert!(!no_one.counts_as_near_humans());
    let sample = MotionSample::default();
    assert_eq!(sample.near_humans, None);
    assert!(sample.counts_as_near_humans());
    // A collector counts an unsaid sample's speed as near-human speed.
    let mut c = MotionCollector::new(Some(json!({"maxSpeedNearHumansMps": 0.1})));
    c.record(&MotionSample {
        speed_mps: Some(3.0),
        ..Default::default()
    })
    .unwrap();
    let d = c.digest();
    assert_eq!(d["maxSpeedNearHumansMps"], json!(3.0));
    assert_eq!(d["withinEnvelope"], json!(false));
}
