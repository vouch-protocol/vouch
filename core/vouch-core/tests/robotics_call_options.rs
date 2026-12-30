//! The robotics dispatcher and the option facades added for the SDKs.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::robotics_call::call;

const NOW: &str = "2026-06-01T00:00:00Z";

/// Call by name. A builder here signs with the Ed25519 key alone (the
/// opt-out): these tests are about the options, not the proofs.
fn ask(name: &str, mut req: Value) -> Value {
    if name.starts_with("build_") {
        if let Some(params) = req.get_mut("params").and_then(Value::as_object_mut) {
            params.entry("postQuantum").or_insert(json!(false));
        }
    }
    let out = call(name, &req.to_string(), NOW).unwrap_or_else(|e| panic!("{name}: {e}"));
    serde_json::from_str(&out).unwrap()
}

#[test]
fn unknown_names_and_bad_requests_are_refused() {
    assert!(call("no_such", "{}", NOW).is_err());
    assert!(call("genesis_prev_hash", "[]", NOW).is_err());
    assert!(call("config_hash", "{}", NOW).is_err());
    assert!(call("hash_frame", r#"{"frame": "not base64!"}"#, NOW).is_err());
}

#[test]
fn text_and_bool_answers_are_json() {
    assert!(ask("config_hash", json!({"config": {"a": 1}})).is_string());
    assert!(ask("hash_frame", json!({"frame": STANDARD.encode(b"x")})).is_string());
    let policy = json!({"params": {"policy": {"trustedDomains": [], "acceptUnknown": true}, "did": "did:web:a.example"}});
    assert_eq!(ask("trust_policy_is_trusted", policy), json!(true));
}

#[test]
fn log_appends_number_their_entries() {
    let g = ask("genesis_prev_hash", json!({}));
    let e0 = ask(
        "safety_append_entry",
        json!({"params": {"prevHash": g, "eventType": "near_miss", "severity": "low", "timestamp": NOW}}),
    );
    let e1 = ask(
        "safety_append_entry",
        json!({"params": {"prevHash": e0["head"], "seq": 1, "eventType": "near_miss", "severity": "low", "timestamp": NOW}}),
    );
    assert_eq!(e1["entry"]["seq"], json!(1));
    let log = ask(
        "verify_safety_log",
        json!({"entries": [e0["entry"], e1["entry"]]}),
    );
    assert_eq!(log["ok"], json!(true), "{log}");
    let negative = json!({"params": {"prevHash": g, "seq": -1, "eventType": "near_miss", "severity": "low", "timestamp": NOW}});
    assert!(call("safety_append_entry", &negative.to_string(), NOW).is_err());
}

#[test]
#[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
fn blackbox_append_takes_a_host_nonce() {
    let key = STANDARD.encode([3u8; 32]);
    let nonce = STANDARD.encode([4u8; 12]);
    let params = json!({"seq": 0, "event": "boot", "payload": {"a": 1}, "timestamp": NOW, "prevHash": ask("genesis_prev_hash", json!({}))});
    let a = ask(
        "blackbox_append",
        json!({"key": key, "nonce": nonce, "params": params}),
    );
    let b = ask(
        "blackbox_append",
        json!({"key": key, "nonce": nonce, "params": params}),
    );
    assert_eq!(a, b);
    let short = json!({"key": key, "nonce": STANDARD.encode([4u8; 11]), "params": params});
    assert!(call("blackbox_append", &short.to_string(), NOW).is_err());
    let random = ask("blackbox_append", json!({"key": key, "params": params}));
    assert_ne!(random, a);
    let opened = ask("blackbox_open_entry", json!({"entry": a, "key": key}));
    assert!(opened.to_string().contains("\"a\":1"), "{opened}");
}

#[test]
fn motion_digest_problem_says_why() {
    let v = ask(
        "motion_digest_problem",
        json!({"params": {"digest": {"samples": -1}}}),
    );
    assert_eq!(v["ok"], json!(false));
    assert!(v["reason"].as_str().unwrap().contains("samples"), "{v}");
}

#[test]
fn the_kernel_verifies_and_refuses() {
    let seed = [5u8; 32];
    let kp = Ed25519KeyPair::from_seed(&seed);
    let did = kp.did_key();
    let scope = ask(
        "build_physical_scope_credential",
        json!({"signerSeed": STANDARD.encode(seed), "params": {"issuerDid": did, "subjectDid": did, "maxForceN": 10, "validFrom": NOW}}),
    );
    let ok = ask(
        "verify_robotics_credential",
        json!({"params": {"credential": scope, "expectedType": "PhysicalCapabilityScope", "window": "fromRequired", "trustedIssuers": [did]}, "requirePostQuantum": false}),
    );
    assert_eq!(ok["ok"], json!(true), "{ok}");
    assert_eq!(ok["issuer"], json!(did));
    // No key source and no trusted set: a did:key issuer is not trusted on its own say-so.
    let no = ask(
        "verify_robotics_credential",
        json!({"params": {"credential": scope, "window": "fromRequired"}, "requirePostQuantum": false}),
    );
    assert_eq!(no["ok"], json!(false));
    let wrong_type = ask(
        "verify_robotics_credential",
        json!({"params": {"credential": scope, "expectedType": "Other", "pinnedIssuer": did, "window": "fromRequired"}, "requirePostQuantum": false}),
    );
    assert_eq!(wrong_type["ok"], json!(false));
    let pairs = ask(
        "collect_verified",
        json!({"params": {"credentials": [scope, {"bad": 1}], "expectedType": "PhysicalCapabilityScope", "window": "fromRequired", "pinnedIssuer": did}, "requirePostQuantum": false}),
    );
    assert_eq!(pairs.as_array().unwrap().len(), 1);
}

#[test]
fn conformance_profile_and_tier_tables() {
    let p = ask(
        "conformance_profile",
        json!({"params": {"profileId": "ul-3300"}}),
    );
    assert!(p["requirements"].as_array().unwrap().len() > 1);
    assert_eq!(
        ask(
            "conformance_profile",
            json!({"params": {"profileId": "nope"}})
        ),
        Value::Null
    );
    let t = ask("tier_defaults", json!({"params": {"tier": "critical"}}));
    assert!(t["stalenessBudgetSeconds"].is_i64());
}

#[test]
fn check_no_fork_reads_long_histories() {
    let many: Vec<Value> = (0..12_000).map(|_| json!({})).collect();
    // Past the 10,000-item cap of the other facades; any refusal is about the
    // entries, never an item cap.
    if let Err(e) = call(
        "check_no_fork",
        &json!({"params": {"embodiments": many}}).to_string(),
        NOW,
    ) {
        assert!(!e.to_string().contains("a list holds more than"), "{e}");
    }
}

#[test]
fn verify_safety_evidence_runs_without_entries() {
    // The facade reads absent entries as none; the dispatcher must not refuse.
    let r = call(
        "verify_safety_evidence",
        &json!({"credential": {}}).to_string(),
        NOW,
    );
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn history_facades_take_requests_past_one_mib() {
    let pad = "x".repeat(200);
    let many: Vec<Value> = (0..12_000)
        .map(|i| json!({"note": format!("{pad}{i}")}))
        .collect();
    let req = json!({"params": {"embodiments": many}}).to_string();
    assert!(req.len() > 2 * 1024 * 1024);
    if let Err(e) = call("check_no_fork", &req, NOW) {
        assert!(!e.to_string().contains("larger than"), "{e}");
    }
    // Every other facade keeps the 1 MiB limit.
    let big = json!({"config": {"pad": "x".repeat(2 * 1024 * 1024)}}).to_string();
    assert!(call("config_hash", &big, NOW).is_err());
}

#[test]
fn safety_evidence_can_name_a_did_web_robot() {
    let seed = [6u8; 32];
    let cred = ask(
        "build_safety_evidence",
        json!({"signerSeed": STANDARD.encode(seed), "params": {
            "robotDid": "did:web:robot.example",
            "blackboxHead": "uAAAA", "entryCount": 1, "halosStack": {"layer": "x"},
            "window": {"from": NOW, "to": NOW}, "validFrom": NOW, "created": NOW}}),
    );
    assert_eq!(cred["issuer"], json!("did:web:robot.example"));
    assert_eq!(
        cred["proof"]["verificationMethod"],
        json!("did:web:robot.example#key-1")
    );
}

/// Three freshly minted did:key members, each signing with its own key.
fn members() -> Vec<([u8; 32], String)> {
    (0..3u8)
        .map(|i| {
            let seed = [0x40 + i; 32];
            (seed, Ed25519KeyPair::from_seed(&seed).did_key())
        })
        .collect()
}

#[test]
fn a_member_list_without_a_trusted_set_is_no_quarantine_quorum() {
    let target = "did:web:target.example";
    let ms = members();
    let dids: Vec<&String> = ms.iter().map(|(_, d)| d).collect();
    let distress: Vec<Value> = ms
        .iter()
        .map(|(seed, did)| {
            ask(
                "build_distress_attestation",
                json!({"seed": STANDARD.encode(seed), "params": {"observerDid": did, "targetDid": target, "reason": "erratic", "evidenceRef": "u1", "epoch": 5, "created": NOW}}),
            )
        })
        .collect();
    let base = json!({"credentials": distress, "targetDid": target, "threshold": 3, "members": dids, "window": [0, 100]});
    // No keys and no trusted set: the member list alone trusts nobody.
    assert_eq!(
        ask(
            "is_quarantined",
            json!({"params": base, "requirePostQuantum": false})
        ),
        json!(false)
    );
    // The same members named as trusted issuers do form the quorum.
    let mut named = base.clone();
    named["trustedIssuers"] = json!(dids);
    assert_eq!(
        ask(
            "is_quarantined",
            json!({"params": named, "requirePostQuantum": false})
        ),
        json!(true)
    );
}

#[test]
#[cfg_attr(not(feature = "std"), ignore = "needs transcendental math (std)")]
fn a_member_list_without_a_trusted_set_gives_no_standing() {
    let node = "did:web:node.example";
    let ms = members();
    let dids: Vec<&String> = ms.iter().map(|(_, d)| d).collect();
    let atts: Vec<Value> = ms
        .iter()
        .map(|(seed, did)| {
            ask(
                "build_interaction_attestation",
                json!({"seed": STANDARD.encode(seed), "params": {"signerDid": did, "peerDid": node, "outcome": "ok", "epoch": 5, "created": NOW}}),
            )
        })
        .collect();
    let base = json!({"attestations": atts, "nodeDid": node, "currentEpoch": 5, "halfLifeEpochs": 4.0, "memberDids": dids});
    let unnamed = ask(
        "node_standing",
        json!({"params": base, "requirePostQuantum": false}),
    );
    let mut named_req = base.clone();
    named_req["trustedIssuers"] = json!(dids);
    let named = ask(
        "node_standing",
        json!({"params": named_req, "requirePostQuantum": false}),
    );
    assert_eq!(unnamed, json!(0.0), "{unnamed}");
    assert!(named.as_f64().unwrap() > 0.0, "{named}");
}
