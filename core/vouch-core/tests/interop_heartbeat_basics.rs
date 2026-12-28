//! The canary chain and the behavioral digest, against the shared vectors
//! (test-vectors/canary and test-vectors/behavioral_attestation) and against
//! inputs an attacker would send. Most cases go through the one JSON entry
//! every language calls (`rules_json`); a few check the Rust functions
//! behind it directly.

#![cfg(feature = "std")]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use std::fs;

use vouch_core::behavioral::{self, Activity, Scorer};
use vouch_core::canary;
use vouch_core::heartbeat::rules_json;

fn vector(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/{name}/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&fs::read_to_string(path).expect("read the vector")).expect("parse it")
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

fn canary_rule(request: Value) -> Result<Value, String> {
    let mut request = request;
    request["fn"] = json!("canary");
    rules_json(&request).map_err(|e| e.to_string())
}

fn digest_rule(request: Value) -> Result<Value, String> {
    let mut request = request;
    request["fn"] = json!("digest");
    rules_json(&request).map_err(|e| e.to_string())
}

/// The pinned secret of a vector: the nth one is the byte n + 1, 32 times.
fn pinned_secret(n: u8) -> String {
    format!("u{}", URL_SAFE_NO_PAD.encode([n + 1; 32]))
}

#[test]
fn canary_vectors() {
    let v = vector("canary");
    let c = case(&v, "compute_commitment");
    let raw = STANDARD
        .decode(c["input"]["secret_b64"].as_str().unwrap())
        .unwrap();
    let secret = format!("u{}", URL_SAFE_NO_PAD.encode(&raw));
    assert_eq!(
        canary::commitment(&secret).unwrap(),
        c["expected"]["commitment"]
    );

    for name in ["verify_reveal_match", "verify_reveal_mismatch"] {
        let c = case(&v, name);
        let got = canary_rule(json!({
            "op": "verifyReveal",
            "reveal": c["input"]["revealed"],
            "commitment": c["input"]["prior_commitment"],
        }))
        .unwrap();
        assert_eq!(got["matches"], c["expected"]["matches"], "{name}");
    }

    // The chain: each heartbeat commits to its own secret and shows the one
    // before.
    let c = case(&v, "canary_chain_three_intervals");
    for (k, beat) in c["expected"]["heartbeats"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let k = k as u8;
        assert_eq!(
            canary::commitment(&pinned_secret(k)).unwrap(),
            beat["canaryCommitment"]
        );
        if k > 0 {
            assert_eq!(beat["canaryReveal"], json!(pinned_secret(k - 1)));
        } else {
            assert!(beat.get("canaryReveal").is_none());
        }
    }

    // The vitals service's side, with the state carried between calls.
    let c = case(&v, "canary_verifier_intact_then_broken");
    let mut state = Value::Null;
    let mut results = Vec::new();
    for seen in c["input"]["observations"].as_array().unwrap() {
        let got = canary_rule(json!({
            "op": "observe",
            "verifier": state,
            "commitment": seen["commitment"],
            "reveal": seen["reveal"],
        }))
        .unwrap();
        results.push(got["intact"].clone());
        state = got["verifier"].clone();
    }
    assert_eq!(json!(results), c["expected"]["results"]);
    assert_eq!(state["broken"], json!(true));
}

#[test]
fn behavioral_vectors() {
    let v = vector("behavioral_attestation");
    let c = case(&v, "digest_from_recorded_signals");
    let input = &c["input"];
    // What the agent counted: three calls, the resources in the order first
    // seen, and the mean of every drift sample.
    let calls = input["api_calls"].as_array().unwrap();
    let mut resources: Vec<String> = Vec::new();
    let mut samples = Vec::new();
    let mut tokens = 0;
    for call in calls {
        tokens += call["tokens"].as_u64().unwrap();
        let r = call["resource"].as_str().unwrap().to_string();
        if !resources.contains(&r) {
            resources.push(r);
        }
        samples.push(call["drift"].as_f64().unwrap());
    }
    for r in input["resource_accesses"].as_array().unwrap() {
        let r = r.as_str().unwrap().to_string();
        if !resources.contains(&r) {
            resources.push(r);
        }
    }
    for s in input["drift_samples"].as_array().unwrap() {
        samples.push(s.as_f64().unwrap());
    }
    let drift = digest_rule(json!({"op": "score", "samples": samples})).unwrap()["score"].clone();
    let got = digest_rule(json!({
        "op": "build",
        "apiCalls": calls.len(),
        "tokensConsumed": tokens,
        "resources": resources,
        "drift": drift,
    }))
    .unwrap();
    assert_eq!(got["digest"], c["expected"]["digest"]);

    for (name, scorer) in [
        ("mean_drift_scorer", json!({})),
        ("max_drift_scorer", json!({"scorer": "max"})),
        (
            "ewma_drift_scorer_alpha_0.3",
            json!({"scorer": "ewma", "alpha": 0.3}),
        ),
    ] {
        let c = case(&v, name);
        let mut request = scorer;
        request["op"] = json!("score");
        request["samples"] = c["input"]["samples"].clone();
        let got = digest_rule(request).unwrap();
        assert_eq!(got["score"], c["expected"]["score"], "{name}");
    }

    for c in v["cases"].as_array().unwrap() {
        if c["function"] != "validate_behavioral_digest" {
            continue;
        }
        let got = digest_rule(json!({"op": "check", "digest": c["input"]["digest"]})).unwrap();
        assert_eq!(got["ok"], c["expected"]["valid"], "{}", c["name"]);
        assert_eq!(got["problem"].is_null(), got["ok"] == json!(true));
    }
}

#[test]
fn a_canary_value_has_one_spelling() {
    let good = pinned_secret(0);
    assert!(canary::value_problem(&json!(good), "v").is_none());
    let last_bits_set = format!("{}B", &good[..43]);
    let bad = [
        json!(&good[..43]),
        json!(format!("{good}A")),
        json!(format!("{}=", &good[..43])),
        json!(last_bits_set),
        json!(format!("U{}", &good[1..])),
        json!(format!("z{}", &good[1..])),
        json!(format!("u+{}", &good[2..])),
        json!(format!("u/{}", &good[2..])),
        json!(format!("u {}", &good[2..])),
        json!(format!("ué{}", &good[3..])),
        json!(""),
        json!(5),
        json!(1.5),
        json!(null),
        json!(true),
        json!([good.clone()]),
        json!({"value": good.clone()}),
    ];
    for value in bad {
        let problem = canary::value_problem(&value, "value");
        assert!(problem.is_some(), "{value}");
        let got = canary_rule(json!({"op": "check", "value": value})).unwrap();
        assert_eq!(got["ok"], json!(false));
        assert_eq!(got["problem"], json!(problem));
    }
    assert_eq!(
        canary::value_problem(&json!(5), "v").unwrap(),
        "v must be a string, not int"
    );
    assert_eq!(
        canary::value_problem(&json!(null), "v").unwrap(),
        "v must be a string, not NoneType"
    );
    assert_eq!(
        canary::value_problem(&json!(last_bits_set), "v").unwrap(),
        "v is not in its canonical base64url form"
    );
}

#[test]
fn a_commitment_needs_a_real_secret_and_never_shows_it() {
    let secret = pinned_secret(4);
    let made = canary::commitment(&secret).unwrap();
    assert_eq!(made.len(), canary::VALUE_LENGTH);
    assert!(canary::value_problem(&json!(made), "c").is_none());
    assert_ne!(made, secret);
    for wrong in ["", "x", "not a canary secret", &secret[..43]] {
        let err = canary::commitment(wrong).unwrap_err().to_string();
        assert!(wrong.len() < 4 || !err.contains(wrong), "{err}");
    }
    let near = format!("{}B", &secret[..43]);
    let err = canary::commitment(&near).unwrap_err().to_string();
    assert!(!err.contains(&secret[1..20]), "{err}");
    // A new secret each time, each one a canary value.
    let a = canary::new_secret().unwrap();
    let b = canary::new_secret().unwrap();
    assert_ne!(*a, *b);
    assert!(canary::value_problem(&json!(a.as_str()), "s").is_none());
}

#[test]
fn a_reveal_opens_only_its_own_commitment() {
    let (s0, s1) = (pinned_secret(0), pinned_secret(1));
    let c0 = canary::commitment(&s0).unwrap();
    assert!(canary::verify_reveal(&s0, &c0).unwrap());
    assert!(!canary::verify_reveal(&s1, &c0).unwrap());
    // The commitment itself is no reveal of itself.
    assert!(!canary::verify_reveal(&c0, &c0).unwrap());
    // A commitment of another length or spelling never matches.
    assert!(!canary::verify_reveal(&s0, &c0[..43]).unwrap());
    assert!(!canary::verify_reveal(&s0, &format!("{c0} ")).unwrap());
    for (reveal, commitment) in [("", c0.as_str()), (s0.as_str(), ""), ("uAAAA", c0.as_str())] {
        assert!(canary::verify_reveal(reveal, commitment).is_err());
        assert!(canary_rule(
            json!({"op": "verifyReveal", "reveal": reveal, "commitment": commitment})
        )
        .is_err());
    }
    assert!(canary_rule(json!({"op": "verifyReveal", "reveal": 5, "commitment": c0})).is_err());
    assert!(canary_rule(json!({"op": "verifyReveal", "reveal": s0})).is_err());
}

fn observe(state: &Value, commitment: Value, reveal: Value) -> Result<(bool, Value), String> {
    let got = canary_rule(json!({
        "op": "observe",
        "verifier": state,
        "commitment": commitment,
        "reveal": reveal,
    }))?;
    Ok((got["intact"].as_bool().unwrap(), got["verifier"].clone()))
}

#[test]
fn a_broken_chain_stays_broken() {
    let s: Vec<String> = (0..5).map(pinned_secret).collect();
    let c: Vec<String> = s.iter().map(|x| canary::commitment(x).unwrap()).collect();
    let (ok, state) = observe(&Value::Null, json!(c[0]), Value::Null).unwrap();
    assert!(ok);
    let (ok, state) = observe(&state, json!(c[1]), json!(s[0])).unwrap();
    assert!(ok);
    assert_eq!(state["lastCommitment"], json!(c[1]));

    // A replay of the reveal before breaks the chain.
    let (ok, broken) = observe(&state, json!(c[2]), json!(s[0])).unwrap();
    assert!(!ok);
    assert_eq!(broken["broken"], json!(true));
    // The right reveal after that does not mend it.
    let (ok, still) = observe(&broken, json!(c[2]), json!(s[1])).unwrap();
    assert!(!ok);
    assert_eq!(still, broken);

    // A missing reveal breaks it too.
    let (ok, gone) = observe(&state, json!(c[2]), Value::Null).unwrap();
    assert!(!ok);
    assert_eq!(gone["broken"], json!(true));

    // A value that is no canary value is an error, and the caller keeps its
    // state: nothing was decided.
    for (commitment, reveal) in [
        (json!(null), json!(s[1])),
        (json!(""), json!(s[1])),
        (json!(0), json!(s[1])),
        (json!("uAAAA"), json!(s[1])),
        (json!(c[2]), json!("uAAAA")),
        (json!(c[2]), json!(5)),
    ] {
        assert!(observe(&state, commitment, reveal).is_err());
    }
    let (ok, _) = observe(&state, json!(c[2]), json!(s[1])).unwrap();
    assert!(ok);
}

#[test]
fn the_kept_state_is_read_strictly() {
    let c0 = canary::commitment(&pinned_secret(0)).unwrap();
    let s1 = pinned_secret(1);
    for state in [
        json!({"lastCommitment": c0, "expectingReveal": true, "broken": false, "x": 1}),
        json!({"lastCommitment": "uAAAA", "expectingReveal": true}),
        json!({"lastCommitment": c0, "expectingReveal": "yes"}),
        json!({"lastCommitment": c0, "broken": 1}),
        json!([c0]),
        json!("broken"),
        // A record that lost a member is refused, never read as a new chain.
        json!({}),
        json!({"lastCommitment": c0}),
        json!({"lastCommitment": c0, "expectingReveal": true}),
        json!({"expectingReveal": true, "broken": true}),
        json!({"lastCommitment": c0, "broken": true}),
        // States observe never writes: a kept commitment or a broken chain
        // that waits for no reveal.
        json!({"lastCommitment": c0, "expectingReveal": false, "broken": false}),
        json!({"lastCommitment": c0, "expectingReveal": false, "broken": true}),
        json!({"lastCommitment": null, "expectingReveal": false, "broken": true}),
    ] {
        assert!(observe(&state, json!(c0), json!(s1)).is_err(), "{state}");
    }
    // Waiting for a reveal with nothing to open is a broken record, not a
    // fresh start.
    let empty = json!({"lastCommitment": null, "expectingReveal": true, "broken": false});
    assert!(observe(&empty, json!(c0), json!(s1)).is_err());
    // A broken chain read back is still broken.
    let broken = json!({"lastCommitment": c0, "expectingReveal": true, "broken": true});
    let opens = pinned_secret(0);
    let (ok, _) = observe(
        &broken,
        json!(canary::commitment(&s1).unwrap()),
        json!(opens),
    )
    .unwrap();
    assert!(!ok);
    let round = canary::VerifierState::from_json(&broken).unwrap();
    assert_eq!(round.to_json(), broken);
}

#[test]
fn a_digest_is_built_the_reference_way() {
    let names: Vec<String> = (0..64).map(|i| format!("r{i}")).collect();
    let d = behavioral::build(&Activity {
        api_calls: 3,
        tokens_consumed: 9,
        resources: names.clone(),
        resources_total: Some(70),
        drift: 0.5,
    })
    .unwrap();
    let keys: Vec<&String> = d.keys().collect();
    assert_eq!(
        keys,
        [
            "apiCalls",
            "tokensConsumed",
            "resourcesAccessed",
            "intentDriftScore",
            "resourcesTruncated",
            "resourcesTotal"
        ]
    );
    assert!(behavioral::digest_problem(&Value::Object(d), 64).is_none());
    // Nothing cut: neither member.
    let d = behavioral::build(&Activity {
        resources: names[..2].to_vec(),
        resources_total: Some(2),
        drift: 7.0,
        ..Activity::default()
    })
    .unwrap();
    assert!(d.get("resourcesTruncated").is_none());
    assert_eq!(d["intentDriftScore"], json!(1.0));

    let refused = [
        Activity {
            api_calls: 1 << 53,
            ..Activity::default()
        },
        Activity {
            tokens_consumed: u64::MAX,
            ..Activity::default()
        },
        Activity {
            resources: (0..65).map(|i| format!("r{i}")).collect(),
            ..Activity::default()
        },
        Activity {
            resources: vec!["a".into(), "a".into()],
            ..Activity::default()
        },
        Activity {
            resources: vec!["a".into(), "b".into()],
            resources_total: Some(1),
            ..Activity::default()
        },
        Activity {
            drift: f64::NAN,
            ..Activity::default()
        },
        Activity {
            drift: f64::INFINITY,
            ..Activity::default()
        },
    ];
    for activity in refused {
        assert!(behavioral::build(&activity).is_err(), "{activity:?}");
    }
    for bad in [
        json!({"op": "build", "apiCalls": -1, "tokensConsumed": 0}),
        json!({"op": "build", "apiCalls": 1.5, "tokensConsumed": 0}),
        json!({"op": "build", "apiCalls": true, "tokensConsumed": 0}),
        json!({"op": "build", "apiCalls": 9_007_199_254_740_992u64, "tokensConsumed": 0}),
        json!({"op": "build", "tokensConsumed": 0}),
        json!({"op": "build", "apiCalls": 0, "tokensConsumed": 0, "resources": [1]}),
        json!({"op": "build", "apiCalls": 0, "tokensConsumed": 0, "drift": "0.5"}),
        json!({"op": "build", "apiCalls": 0, "tokensConsumed": 0, "extra": 1}),
        json!({"op": "make"}),
        json!({}),
    ] {
        assert!(digest_rule(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn drift_scores_stay_in_range() {
    assert_eq!(behavioral::score(&[], Scorer::Mean).unwrap(), 0.0);
    assert_eq!(behavioral::score(&[0.1; 10], Scorer::Mean).unwrap(), 0.1);
    assert_eq!(
        behavioral::score(&[0.2, 0.9, 0.9], Scorer::Max).unwrap(),
        0.9
    );
    assert_eq!(
        behavioral::score(&[1.0, 0.0], Scorer::Ewma(1.0)).unwrap(),
        0.0
    );
    for samples in [
        vec![1.5],
        vec![-0.1],
        vec![f64::NAN],
        vec![0.5, f64::INFINITY],
    ] {
        assert!(
            behavioral::score(&samples, Scorer::Mean).is_err(),
            "{samples:?}"
        );
    }
    for alpha in [0.0, -0.1, 1.5, f64::NAN] {
        assert!(
            behavioral::score(&[0.5], Scorer::Ewma(alpha)).is_err(),
            "{alpha}"
        );
        // Refused before any sample is seen, as the reference does.
        assert!(
            behavioral::score(&[], Scorer::Ewma(alpha)).is_err(),
            "{alpha}"
        );
    }
    for bad in [
        json!({"op": "score", "samples": [true]}),
        json!({"op": "score", "samples": "0.5"}),
        json!({"op": "score", "samples": [0.5], "scorer": "median"}),
        json!({"op": "score", "samples": [0.5], "scorer": 1}),
        json!({"op": "score", "samples": [0.5], "alpha": 0.5}),
        json!({"op": "score", "samples": [0.5], "scorer": "ewma", "alpha": "0.5"}),
        json!({"op": "score", "samples": [2]}),
    ] {
        assert!(digest_rule(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn a_received_digest_is_checked_in_the_reference_words() {
    let good = json!({"apiCalls": 1, "tokensConsumed": 2, "resourcesAccessed": ["a"], "intentDriftScore": 0.5});
    assert!(behavioral::digest_problem(&good, 64).is_none());
    let with = |name: &str, value: Value| {
        let mut d = good.clone();
        d[name] = value;
        d
    };
    let without = |name: &str| {
        let mut d = good.clone();
        d.as_object_mut().unwrap().remove(name);
        d
    };
    for (digest, words) in [
        (json!([]), "digest must be a dict"),
        (without("apiCalls"), "digest.apiCalls is required"),
        (
            with("apiCalls", json!(-1)),
            "digest.apiCalls must be a non-negative integer",
        ),
        (
            with("tokensConsumed", json!(true)),
            "digest.tokensConsumed must be a non-negative integer",
        ),
        (
            with("tokensConsumed", json!(2.0)),
            "digest.tokensConsumed must be a non-negative integer",
        ),
        (
            with("resourcesAccessed", json!(null)),
            "digest.resourcesAccessed is required",
        ),
        (
            with("resourcesAccessed", json!("a")),
            "digest.resourcesAccessed must be a list",
        ),
        (
            with("resourcesAccessed", json!([1])),
            "digest.resourcesAccessed entries must be strings",
        ),
        (
            with("resourcesTotal", json!(0)),
            "digest.resourcesTotal must be an integer >= len(resourcesAccessed)",
        ),
        (
            with("resourcesTruncated", json!("yes")),
            "digest.resourcesTruncated must be a boolean",
        ),
        (
            without("intentDriftScore"),
            "digest.intentDriftScore is required",
        ),
        (
            with("intentDriftScore", json!(false)),
            "digest.intentDriftScore must be a number",
        ),
        (
            with("intentDriftScore", json!(1.5)),
            "digest.intentDriftScore must be in [0, 1], got 1.5",
        ),
        (
            with("intentDriftScore", json!(2)),
            "digest.intentDriftScore must be in [0, 1], got 2",
        ),
        // A negative zero reads as a float, which is no count.
        (
            with("apiCalls", json!(-0.0)),
            "digest.apiCalls must be a non-negative integer",
        ),
        (
            json!({"apiCalls": 0, "tokensConsumed": 0, "resourcesAccessed": [], "resourcesTotal": -0.0, "intentDriftScore": 0}),
            "digest.resourcesTotal must be an integer >= len(resourcesAccessed)",
        ),
    ] {
        assert_eq!(
            behavioral::digest_problem(&digest, 64).as_deref(),
            Some(words),
            "{digest}"
        );
        let got = digest_rule(json!({"op": "check", "digest": digest})).unwrap();
        assert_eq!(got["problem"], json!(words));
    }
    let mut cut = with("resourcesTotal", json!(5));
    cut["resourcesTruncated"] = json!(false);
    assert_eq!(
        behavioral::digest_problem(&cut, 64).as_deref(),
        Some("digest.resourcesTruncated disagrees with resourcesTotal")
    );
    assert_eq!(
        behavioral::digest_problem(&good, 0).as_deref(),
        Some("digest.resourcesAccessed has 1 entries, more than 0")
    );
    let got = digest_rule(json!({"op": "check", "digest": good, "maxResources": 0})).unwrap();
    assert_eq!(got["ok"], json!(false));
    assert!(digest_rule(json!({"op": "check", "digest": good, "maxResources": -1})).is_err());
}

#[test]
fn deep_or_odd_requests_are_refused() {
    let mut deep = json!("x");
    for _ in 0..200 {
        deep = json!([deep]);
    }
    for request in [
        json!({"op": "check", "value": deep}),
        json!({"op": "nope"}),
        json!({"op": 5}),
        json!({"value": "x"}),
        json!({"op": "check", "value": "x", "more": 1}),
    ] {
        let got = canary_rule(request.clone());
        let refused = got.is_err() || got.as_ref().is_ok_and(|g| g["ok"] == json!(false));
        assert!(refused, "{request}");
    }
    let got = digest_rule(json!({"op": "check", "digest": deep}));
    assert!(got.is_err() || got.unwrap()["ok"] == json!(false));
}
