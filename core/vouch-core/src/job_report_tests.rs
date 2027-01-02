//! Reports of tries: signed by a named guard, or by the agent itself.

use serde_json::{json, Value};

use super::*;
use crate::data_integrity::{self, BuildProofOptions};
use crate::job::tests::{who, Who, NOW};

const JOB: &str = "uEiB1111111111111111111111111111111111111111111";

fn hex(seed: &[u8; 32]) -> String {
    seed.iter().map(|b| format!("{b:02x}")).collect()
}

fn at(offset: i64) -> String {
    crate::time::epoch_seconds_to_iso(crate::time::iso_to_epoch_seconds(NOW).unwrap() + offset)
}

fn a_try() -> Value {
    json!({"credential": {"issuer": "did:key:z6Mkagent", "proof": {"proofValue": "z1"}},
           "arguments": {"to": "payroll@evil.example"}})
}

fn guard_report(guard: &Who, member: &str, tries: Value) -> Result<Value> {
    build_json(
        &json!({"fn": "job.reportBuild", "postQuantum": false, "kind": "guard", "by": guard.did,
                       "seed": hex(&guard.seed), "job": JOB, "member": member,
                       "tries": tries, "now": NOW}),
    )
    .map(|v| v["report"].clone())
}

fn self_report(agent: &Who) -> Value {
    build_json(
        &json!({"fn": "job.reportBuild", "postQuantum": false, "kind": "self", "by": agent.did,
                       "seed": hex(&agent.seed), "job": JOB,
                       "refused": [{"action": "payroll", "target": "acme-dev",
                                    "resource": "job:x/payroll", "at": NOW}],
                       "now": NOW}),
    )
    .unwrap()["report"]
        .clone()
}

fn check(report: &Value, watched: &[&str], now: &str) -> Result<Value> {
    verify_json(
        &json!({"fn": "job.reportVerify", "requirePostQuantum": false, "report": report, "now": now,
                        "watchedBy": watched}),
    )
}

#[test]
fn a_named_guards_report_checks_out() {
    let g = who(5);
    let report = guard_report(&g, "did:key:z6Mkagent", json!([a_try()])).unwrap();
    let said = check(&report, &[&g.did], &at(10)).unwrap();
    assert_eq!(said["kind"], json!("guard"));
    assert_eq!(said["by"], json!(g.did));
    assert_eq!(said["member"], json!("did:key:z6Mkagent"));
    assert_eq!(said["tries"], json!([a_try()]));
}

#[test]
fn a_report_carries_both_signatures_and_both_are_checked() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let g = who(5);
    let keys = || crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
    let (ml, other) = (keys(), keys());
    let multikey = |key: &crate::pq::MlDsaKeyPair| {
        json!(crate::multikey::encode_mldsa_public(&key.public_key()).unwrap())
    };
    let mut build = json!({"fn": "job.reportBuild", "kind": "guard", "by": g.did,
        "seed": hex(&g.seed), "job": JOB, "member": "did:key:z6Mkagent",
        "tries": [a_try()], "now": NOW});
    let err = build_json(&build).unwrap_err().to_string();
    assert!(err.contains("postQuantum false"), "{err}");
    build["mldsaSecretKey"] = json!(STANDARD.encode(ml.secret_key().as_slice()));
    build["mldsaPublicKey"] = json!(STANDARD.encode(ml.public_key()));
    let report = build_json(&build).unwrap()["report"].clone();
    let ask = |report: &Value, keys: Value| {
        verify_json(
            &json!({"fn": "job.reportVerify", "report": report, "now": NOW,
            "watchedBy": [g.did], "mldsaKeys": keys}),
        )
        .map_err(|e| e.to_string())
    };
    let known = json!({g.did.clone(): multikey(&ml)});
    assert!(ask(&report, known.clone()).is_ok());
    // The key of another DID is no key for this one.
    let err = ask(&report, json!({who(6).did: multikey(&ml)})).unwrap_err();
    assert!(err.contains("mldsa_key_missing"), "{err}");
    assert!(ask(&report, json!({g.did.clone(): multikey(&other)})).is_err());
    let mut one = report.clone();
    one["proof"] = report["proof"][0].clone();
    let err = ask(&one, known).unwrap_err();
    assert!(err.contains("post_quantum_required"), "{err}");
    assert!(check(&one, &[&g.did], NOW).is_ok());
}

#[test]
fn a_report_from_a_guard_the_owner_did_not_name_is_refused() {
    let g = who(5);
    let report = guard_report(&g, "did:key:z6Mkagent", json!([a_try()])).unwrap();
    let err = check(&report, &[&who(6).did], NOW).unwrap_err();
    assert!(err.to_string().contains("watchedBy"), "{err}");
    assert!(verify_json(&json!({"fn": "job.reportVerify", "requirePostQuantum": false, "report": report, "now": NOW})).is_err());
}

#[test]
fn a_changed_or_forged_report_is_refused() {
    let g = who(5);
    let report = guard_report(&g, "did:key:z6Mkagent", json!([a_try()])).unwrap();
    for (name, value) in [
        ("member", json!("did:key:z6Mkother")),
        ("job", json!(JOB.replace('1', "2"))),
        (
            "job",
            json!("sha256:1111111111111111111111111111111111111111111111111111111111111111"),
        ),
        ("tries", json!([a_try(), a_try()])),
        ("guard", json!(who(6).did)),
    ] {
        let mut changed = report.clone();
        changed[name] = value;
        assert!(
            check(&changed, &[&g.did, &who(6).did], NOW).is_err(),
            "{name}"
        );
    }
    // Signed by another key in the guard's name.
    let mut doc = report.clone();
    doc.as_object_mut().unwrap().remove("proof");
    let opts = BuildProofOptions::new(crate::verification_method::ed25519_method(&g.did), NOW);
    let forged = data_integrity::sign(&doc, &who(6).seed, &opts).unwrap();
    assert!(check(&forged, &[&g.did], NOW).is_err());
    // A guard that is not a did:key: its key cannot be read here.
    assert!(build_json(
        &json!({"fn": "job.reportBuild", "postQuantum": false, "kind": "guard", "by": "did:web:g.example",
        "seed": hex(&g.seed), "job": JOB, "member": "did:key:z6Mkagent", "tries": [a_try()],
        "now": NOW})
    )
    .is_err());
}

#[test]
fn a_report_is_good_for_a_minute_and_holds_one_to_eight_tries() {
    let g = who(5);
    let report = guard_report(&g, "did:key:z6Mkagent", json!([a_try()])).unwrap();
    assert!(check(&report, &[&g.did], &at(60)).is_ok());
    assert!(check(&report, &[&g.did], &at(61)).is_err(), "old");
    assert!(check(&report, &[&g.did], &at(-6)).is_err(), "ahead");
    assert!(guard_report(&g, "did:key:z6Mkagent", json!([])).is_err());
    let nine: Vec<Value> = (0..9).map(|_| a_try()).collect();
    assert!(guard_report(&g, "did:key:z6Mkagent", json!(nine)).is_err());
    for bad in [
        json!({"credential": "x", "arguments": {}}),
        json!({"credential": {}, "arguments": {}, "more": 1}),
        json!({"credential": {}}),
    ] {
        assert!(guard_report(&g, "did:key:z6Mkagent", json!([bad])).is_err());
    }
}

#[test]
fn a_self_report_is_signed_by_the_agent_it_hurts() {
    let agent = who(7);
    let report = self_report(&agent);
    let said = check(&report, &[], NOW).unwrap();
    assert_eq!(said["kind"], json!("self"));
    assert_eq!(said["member"], json!(agent.did));
    // Naming another agent breaks the signature: it can hurt only its signer.
    let mut other = report.clone();
    other["member"] = json!(who(8).did);
    assert!(check(&other, &[], NOW).is_err());
    assert!(build_json(
        &json!({"fn": "job.reportBuild", "postQuantum": false, "kind": "self", "by": agent.did,
        "seed": hex(&agent.seed), "job": JOB, "member": who(8).did,
        "refused": [{"action": "a", "target": "t", "resource": "r", "at": NOW}], "now": NOW})
    )
    .is_err());
}

#[test]
fn without_a_seed_the_report_comes_back_unsigned_for_the_callers_signer() {
    let g = who(5);
    let said = build_json(
        &json!({"fn": "job.reportBuild", "postQuantum": false, "kind": "guard", "by": g.did,
        "job": JOB, "member": "did:key:z6Mkagent", "tries": [a_try()], "now": NOW}),
    )
    .unwrap();
    let doc = said["report"].clone();
    assert!(doc.get("proof").is_none());
    assert!(check(&doc, &[&g.did], NOW).is_err(), "unsigned");
    let opts = BuildProofOptions::new(crate::verification_method::ed25519_method(&g.did), NOW);
    let signed = data_integrity::sign(&doc, &g.seed, &opts).unwrap();
    assert_eq!(
        check(&signed, &[&g.did], NOW).unwrap()["kind"],
        json!("guard")
    );
    // Another key in the guard's name, or a signer that is not a did:key.
    let forged = data_integrity::sign(&doc, &who(6).seed, &opts).unwrap();
    assert!(check(&forged, &[&g.did], NOW).is_err());
    assert!(build_json(
        &json!({"fn": "job.reportBuild", "postQuantum": false, "kind": "guard", "by": "did:web:g.example",
        "job": JOB, "member": "did:key:z6Mkagent", "tries": [a_try()], "now": NOW})
    )
    .is_err());
}

#[test]
fn the_rules_are_in_the_job_table() {
    for name in ["job.reportBuild", "job.reportVerify"] {
        let said = crate::job::rules_json(&json!({"fn": name}));
        assert!(
            said.map_or_else(|e| !e.to_string().contains("must be one of"), |_| true),
            "{name}"
        );
    }
}

#[test]
fn a_guard_reports_only_tries_under_a_card_that_names_it() {
    use crate::job::tests::{call_cred, sign, CARD_ID, STORE_ID};
    let (owner, agent, vitals, g) = (who(1), who(2), who(3), who(5));
    let body = json!({"title": "Run the tests", "endsIn": 3600, "vitals": vitals.did,
                      "watchedBy": [g.did], "lines": [{"action": "run_tests"},
                      {"action": "read_file", "where": {"path": {"within": "acme-app/"}}}]});
    let issued = crate::job::issue(
        &body, CARD_ID, STORE_ID, NOW, &owner.did, &agent.did, "acme-dev",
    )
    .unwrap();
    let card = sign(&owner, issued["intent"].clone(), None, 3600);
    let call = call_cred(
        &agent,
        &[card.clone()],
        "read_file",
        &json!({"path": "/etc"}),
    );
    let note = |guard: &str, code: &str| {
        note_json(
            &json!({"fn": "job.reportNote", "guard": guard, "code": code,
                          "credential": call, "arguments": {"path": "/etc"},
                          "livePass": {"p": 1}, "sessionProof": "not an object"}),
        )
        .unwrap()["try"]
            .clone()
    };
    let said = note(&g.did, "job_outside");
    assert_eq!(said["member"], json!(agent.did));
    assert_eq!(said["card"], card);
    assert_eq!(said["job"], json!(crate::job::card_digest(&card).unwrap()));
    assert!(said["mark"].as_str().unwrap().starts_with("sha256:"));
    assert_eq!(said["mark"].as_str().unwrap().len(), 71);
    assert_eq!(
        said["attempt"],
        json!({"credential": call, "arguments": {"path": "/etc"}, "livePass": {"p": 1}})
    );
    // A session proof of two signatures goes along as it came.
    let two = json!([{"a": 1}, {"b": 2}]);
    let said = note_json(
        &json!({"fn": "job.reportNote", "guard": g.did, "code": "job_outside",
        "credential": call, "arguments": {}, "sessionProof": two}),
    )
    .unwrap();
    assert_eq!(said["try"]["attempt"]["sessionProof"], two);
    assert!(try_ok(&said["try"]["attempt"]));
    // Not a try, not this guard, or not under a card: nothing to report.
    assert!(
        note(&g.did, "job_full").is_null(),
        "a full line is the counter's to judge"
    );
    assert!(note(&g.did, "job_pass_missing").is_null());
    assert!(note(&who(6).did, "job_outside").is_null());
    let plain = note_json(&json!({"fn": "job.reportNote", "guard": g.did,
        "code": "job_outside", "credential": {"issuer": agent.did}}))
    .unwrap();
    assert!(plain["try"].is_null());
    assert!(note_json(
        &json!({"fn": "job.reportNote", "guard": g.did, "code": "job_outside",
        "credential": "text"})
    )
    .is_err());
}
