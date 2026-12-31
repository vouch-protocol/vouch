//! The guard's job step: the order, and the same answers from `job.guard`
//! and from the core guard loop.

use super::*;
use crate::job::tests::{call_cred, call_of, card, who, Who, NOW, STORE_ID};

/// A store with nothing counted yet, as `take` answers it, run through the
/// core's `job.takeStep`.
fn first_take(checked: &Value, arguments: &Value) -> Value {
    let step = job::take_step(&json!({
        "fn": "job.takeStep", "check": checked, "arguments": arguments, "stored": {},
        "credentialSeen": false, "stopped": false, "now": NOW,
    }))
    .unwrap();
    json!({"answer": step["answer"]})
}

fn family() -> (Who, Who, Value) {
    let owner = who(1);
    let lead = who(2);
    let card = card(&owner, &lead);
    (owner, lead, card)
}

fn ask(credential: &Value, call: &Value, consume: bool, done: Value) -> Result<Value> {
    guard_json(&json!({
        "fn": "job.guard", "credential": credential, "call": call, "storeId": STORE_ID,
        "consume": consume, "done": done,
    }))
}

#[test]
fn the_steps_come_in_one_order() {
    let (_, lead, card) = family();
    let arguments = json!({"customer_id": "C1"});
    let credential = call_cred(&lead, &[card], "crm_lookup", &arguments);
    let call = call_of("crm_lookup", &arguments);

    let first = ask(&credential, &call, true, json!({})).unwrap();
    assert_eq!(first["next"], "mark", "{first}");
    let second = ask(&credential, &call, true, json!({"marked": true})).unwrap();
    assert_eq!(second["next"], "late", "{second}");
    let third = ask(
        &credential,
        &call,
        true,
        json!({"marked": true, "late": true}),
    )
    .unwrap();
    assert_eq!(third["next"], "take", "{third}");
    assert_eq!(third["store"], "take");
    assert_eq!(third["storeId"], STORE_ID);
    let taken = first_take(&third["check"], &arguments);
    let last = ask(
        &credential,
        &call,
        true,
        json!({"marked": true, "late": true, "taken": taken}),
    )
    .unwrap();
    assert_eq!(last["next"], "done");
    assert_eq!(last["decision"]["allowed"], true, "{last}");
}

#[test]
fn a_store_answer_before_the_mark_or_the_late_checks_is_an_error() {
    let (_, lead, card) = family();
    let arguments = json!({"customer_id": "C1"});
    let credential = call_cred(&lead, &[card], "crm_lookup", &arguments);
    let call = call_of("crm_lookup", &arguments);
    let taken = json!({"answer": "allowed"});
    for done in [
        json!({"taken": taken}),
        json!({"marked": true, "taken": taken}),
        json!({"late": true, "taken": taken}),
    ] {
        let err = ask(&credential, &call, true, done.clone()).unwrap_err();
        assert!(err.to_string().contains("out of order"), "{done}: {err}");
    }
    assert!(ask(&credential, &call, true, json!({"skipped": true})).is_err());
}

#[test]
fn a_call_that_is_not_marked_goes_from_the_check_to_the_late_checks() {
    let (_, lead, card) = family();
    let arguments = json!({"customer_id": "C1"});
    let credential = call_cred(&lead, &[card], "crm_lookup", &arguments);
    let call = call_of("crm_lookup", &arguments);
    let first = ask(&credential, &call, false, json!({})).unwrap();
    assert_eq!(first["next"], "late", "{first}");
}

#[test]
fn a_call_the_card_refuses_ends_before_the_mark() {
    let (_, lead, card) = family();
    let arguments = json!({"to": "eve@evil.example", "body": "hi"});
    let credential = call_cred(&lead, &[card], "send_email", &arguments);
    let first = ask(
        &credential,
        &call_of("send_email", &arguments),
        true,
        json!({}),
    )
    .unwrap();
    assert_eq!(first["next"], "done", "{first}");
    assert_eq!(first["job"], true);
    assert_eq!(first["decision"]["allowed"], false);
    assert_eq!(first["decision"]["code"], job::CODE_OUTSIDE);
}

#[test]
fn a_free_call_asks_the_store_whether_the_job_was_stopped() {
    let (_, lead, card) = family();
    let arguments = json!({});
    let credential = call_cred(&lead, &[card], "run_tests", &arguments);
    let call = call_of("run_tests", &arguments);
    let third = ask(
        &credential,
        &call,
        true,
        json!({"marked": true, "late": true}),
    )
    .unwrap();
    assert_eq!(third["store"], "free", "{third}");
    let stopped = json!({"marked": true, "late": true, "taken": {"answer": "stopped"}});
    let last = ask(&credential, &call, true, stopped).unwrap();
    assert_eq!(last["decision"]["code"], job::CODE_STOPPED, "{last}");
}

#[test]
fn a_plain_call_is_not_a_job_and_a_broken_request_is_an_error() {
    let (_, lead, _) = family();
    let plain = crate::job::tests::sign(
        &lead,
        json!({"action": "read", "target": "acme-dev", "resource": "files/a"}),
        None,
        300,
    );
    let call = json!({"action": "read", "target": "acme-dev", "resource": "files/a"});
    let reply = ask(&plain, &call, true, json!({})).unwrap();
    assert_eq!(reply, json!({"next": "done", "job": false}));
    let not_a_call = json!({"action": "read"});
    assert!(ask(&plain, &not_a_call, true, json!({})).is_err());
}

// --- The core guard loop -----------------------------------------------------

fn guard_round(owner: &Who, credential: &Value, call: &Value, job: Value) -> Value {
    // These calls carry the Ed25519 proof alone: the guard opts out.
    let policy = json!({"version": 1, "target": "acme-dev", "trust": {"roots": [owner.did]},
        "credential": {"requirePostQuantum": false},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "job:*/*"}]}]});
    crate::guard::rules_json(&json!({
        "fn": "step", "policy": policy.to_string(), "credential": credential.to_string(),
        "call": {"action": call["action"], "resource": call["resource"], "target": "acme-dev"},
        "now": NOW, "revokedList": null, "can": [], "answers": {}, "job": job,
    }))
    .unwrap()
}

#[test]
fn the_core_guard_loop_counts_a_call_after_its_mark() {
    let (owner, lead, card) = family();
    let arguments = json!({"customer_id": "C1"});
    let credential = call_cred(&lead, &[card], "crm_lookup", &arguments);
    let call = call_of("crm_lookup", &arguments);
    let job = |marked: bool, taken: Value| json!({"storeId": STORE_ID, "arguments": arguments, "marked": marked, "taken": taken});

    let first = guard_round(&owner, &credential, &call, job(false, Value::Null));
    assert_eq!(first["next"], "mark", "{first}");
    assert_eq!(first["then"], "step");
    assert_eq!(first["ifFirst"], Value::Null);
    assert_eq!(first["ifUsed"]["allowed"], false);

    let second = guard_round(&owner, &credential, &call, job(true, Value::Null));
    assert_eq!(second["next"], "take", "{second}");
    assert_eq!(second["take"]["store"], "take");
    let taken = first_take(&second["take"]["check"], &arguments);

    let last = guard_round(&owner, &credential, &call, job(true, taken));
    assert_eq!(last["next"], "done", "{last}");
    assert_eq!(last["decision"]["allowed"], true);

    // The same call with its slot gone: the store said "full".
    let full = json!({"answer": "full",
        "full": {"lineId": "x", "used": 20, "limit": 20, "noun": "different customers"}});
    let refused = guard_round(&owner, &credential, &call, job(true, full));
    assert_eq!(refused["decision"]["allowed"], false, "{refused}");
    assert_eq!(refused["decision"]["code"], job::CODE_FULL);
    assert_eq!(
        refused["decision"]["reason"],
        job::reason_for(job::CODE_FULL)
    );
}

#[test]
fn the_core_guard_loop_refuses_a_call_the_card_does_not_allow_before_its_mark() {
    let (owner, lead, card) = family();
    let arguments = json!({"to": "eve@evil.example", "body": "hi"});
    let credential = call_cred(&lead, &[card], "send_email", &arguments);
    let call = call_of("send_email", &arguments);
    let job = json!({"storeId": STORE_ID, "arguments": arguments});
    let reply = guard_round(&owner, &credential, &call, job);
    assert_eq!(reply["next"], "done", "{reply}");
    assert_eq!(reply["decision"]["code"], job::CODE_OUTSIDE);
}

#[test]
fn the_core_guard_loop_refuses_arguments_the_credential_did_not_sign() {
    let (owner, lead, card) = family();
    let arguments = json!({"customer_id": "C1"});
    let credential = call_cred(&lead, &[card], "crm_lookup", &arguments);
    let call = call_of("crm_lookup", &arguments);
    let job = json!({"storeId": STORE_ID, "arguments": {"customer_id": "C2"}});
    let reply = guard_round(&owner, &credential, &call, job);
    assert_eq!(reply["decision"]["code"], job::CODE_ARGUMENTS, "{reply}");
}
