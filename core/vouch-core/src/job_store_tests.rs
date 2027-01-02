//! The job counter on disk: the 20-different-customers test, 100 helpers at
//! once, one credential at two guards, the wrong store, approvals and the
//! stop.

use super::*;
use crate::job::tests::{
    call_cred, call_of, card, helper_grant, owner_yes, who, Who, NOW, STORE_ID,
};
use crate::job::{answer, check};
use std::sync::{Arc, Barrier, Mutex};

fn folder(name: &str) -> PathBuf {
    let mut random = [0u8; 8];
    crate::random::fill(&mut random).unwrap();
    let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("vouch-job-{name}-{hex}"));
    make_folder(&dir).unwrap();
    dir.join("store")
}

fn opened(root: &Path) -> Store {
    Store::open(root, STORE_ID, true).unwrap()
}

/// One guard's whole job step for a call: check, take, answer.
fn decide(store: &Store, cred: &Value, action: &str, args: &Value) -> Value {
    let checked = check(cred, None, &call_of(action, args), Some(STORE_ID)).unwrap();
    let taken = match checked["kind"].as_str().unwrap() {
        "limited" | "ask" => store.take(&checked, args, NOW).unwrap(),
        _ => Value::Null,
    };
    answer(&checked, &taken).unwrap()
}

fn lead_family() -> (Who, Who, Value) {
    let (owner, lead) = (who(1), who(2));
    let card = card(&owner, &lead);
    (owner, lead, card)
}

#[test]
fn twenty_different_customers_then_full_then_repeats_still_allowed() {
    let root = folder("twenty");
    let store = opened(&root);
    let (_, lead, card) = lead_family();
    let chain = [card];
    let call = |id: &str| {
        let args = json!({ "customer_id": id });
        let cred = call_cred(&lead, &chain, "crm_lookup", &args);
        decide(&store, &cred, "crm_lookup", &args)
    };
    for n in 1..=19 {
        assert_eq!(call(&format!("C{n}"))["allowed"], true, "C{n}");
    }
    // "c1" is a different value from "C1": the 20th.
    assert_eq!(call("c1")["allowed"], true);
    let full = call("C20");
    assert_eq!(full["allowed"], false);
    assert_eq!(full["code"], "job_full");
    let words = full["detail"].as_str().unwrap();
    assert!(
        words.starts_with("Stopped: 20 of 20 customers used. Ask the owner for more."),
        "{words}"
    );
    assert!(words.contains("Request 1 is waiting"), "{words}");
    // A repeat takes no slot.
    assert_eq!(call("C5")["allowed"], true);
    // The same new id again reuses its open request.
    let again = call("C20");
    assert!(again["detail"]
        .as_str()
        .unwrap()
        .contains("Request 1 is waiting"));
    let other = call("C21");
    assert!(other["detail"]
        .as_str()
        .unwrap()
        .contains("Request 2 is waiting"));
    let read =
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap();
    let line = read["lines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["values"] == 20)
        .cloned();
    assert_eq!(line.unwrap()["n"], 20);
    assert_eq!(read["requests"].as_array().unwrap().len(), 2);
}

/// A take that ended after it kept the credential and before it counted
/// (its program was killed): the same call sent again is refused as used and
/// counts nothing, and a new call takes the slot. Nothing is counted twice.
#[test]
fn a_take_that_ended_before_it_counted_counts_nothing_and_its_call_is_used() {
    let root = folder("ended");
    let store = opened(&root);
    let (_, lead, card) = lead_family();
    let chain = [card];
    let args = json!({ "customer_id": "C1" });
    let cred = call_cred(&lead, &chain, "crm_lookup", &args);
    let checked = check(&cred, None, &call_of("crm_lookup", &args), Some(STORE_ID)).unwrap();
    let key = checked["credentialKey"].as_str().unwrap();
    // What that take left: the credential, and no count.
    fs::write(root.join("creds").join(key), "").unwrap();
    let again = decide(&store, &cred, "crm_lookup", &args);
    assert_eq!(again["code"], "job_already_used", "{again}");
    let read = || {
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap()
    };
    assert_eq!(read()["lines"], json!([]));
    let fresh = call_cred(&lead, &chain, "crm_lookup", &args);
    assert_eq!(decide(&store, &fresh, "crm_lookup", &args)["allowed"], true);
    let lines = read()["lines"].clone();
    assert_eq!(lines.as_array().unwrap().len(), 1, "{lines}");
    assert_eq!(lines[0]["n"], 1, "{lines}");
}

/// 100 helpers at depth 1 to 10, each its own DID, released by one barrier.
fn hundred_helpers() -> Vec<(Value, Value)> {
    let (_, lead, card) = lead_family();
    // Ten branches, each ten deep: helper (b, d) is under helper (b, d-1).
    // Each signing checks the chain above it, so the branches are made side
    // by side; the credentials are the same as made one after another.
    let branches: Vec<_> = (0..10u8)
        .map(|branch| {
            let card = card.clone();
            let lead_seed = lead.seed;
            let lead_did = lead.did.clone();
            std::thread::spawn(move || {
                let mut chain = vec![card];
                let mut parent = Who {
                    seed: lead_seed,
                    did: lead_did,
                };
                let mut calls = Vec::new();
                for depth in 0..10u8 {
                    let me = who(10 + branch * 10 + depth);
                    let grant = helper_grant(&parent, &me, &chain, json!(["crm_lookup"]));
                    chain.push(grant);
                    let n = u32::from(branch) * 10 + u32::from(depth);
                    let args = json!({ "customer_id": format!("cust-{n}") });
                    calls.push((call_cred(&me, &chain, "crm_lookup", &args), args));
                    parent = me;
                }
                calls
            })
        })
        .collect();
    branches
        .into_iter()
        .flat_map(|branch| branch.join().unwrap())
        .collect()
}

fn p99(mut times: Vec<Duration>) -> (Duration, Duration) {
    times.sort();
    (times[times.len() / 2], times[times.len() * 99 / 100])
}

#[test]
fn a_hundred_helpers_at_once_on_the_file_store_take_exactly_twenty() {
    let root = folder("hundred");
    opened(&root);
    let calls = hundred_helpers();
    let barrier = Arc::new(Barrier::new(calls.len()));
    let handles: Vec<_> = calls
        .into_iter()
        .map(|(cred, args)| {
            let barrier = barrier.clone();
            let root = root.clone();
            std::thread::spawn(move || {
                // Each helper opens the store itself, as a guard would. It
                // waits up to 60 s for a line's lock, so a busy machine is
                // not taken for a stuck holder.
                let store = Store::open(&root, STORE_ID, false)
                    .unwrap()
                    .waiting(Duration::from_secs(60));
                barrier.wait();
                let started = Instant::now();
                let out = decide(&store, &cred, "crm_lookup", &args);
                (out, started.elapsed())
            })
        })
        .collect();
    let results: Vec<(Value, Duration)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let allowed = results.iter().filter(|(o, _)| o["allowed"] == true).count();
    let full = results
        .iter()
        .filter(|(o, _)| o["code"] == "job_full")
        .count();
    let other = results.len() - allowed - full;
    let (p50, p99) = p99(results.iter().map(|(_, t)| *t).collect());
    println!("file store, 100 threads: allowed {allowed}, full {full}, p50 {p50:?}, p99 {p99:?}");
    assert_eq!((allowed, full, other), (20, 80, 0));
    let read =
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap();
    assert_eq!(read["lines"][0]["n"], 20);
    // Every member of the family was seen.
    assert!(read["members"].as_array().unwrap().len() >= 101);
}

#[test]
fn a_hundred_helpers_at_once_on_a_memory_store_take_exactly_twenty() {
    // A memory store is a lock around take_step, as every language's is.
    let stored: Arc<Mutex<Map<String, Value>>> = Arc::new(Mutex::new(Map::new()));
    let calls = hundred_helpers();
    let barrier = Arc::new(Barrier::new(calls.len()));
    let handles: Vec<_> = calls
        .into_iter()
        .map(|(cred, args)| {
            let barrier = barrier.clone();
            let stored = stored.clone();
            std::thread::spawn(move || {
                let checked =
                    check(&cred, None, &call_of("crm_lookup", &args), Some(STORE_ID)).unwrap();
                barrier.wait();
                let mut held = stored.lock().unwrap();
                let mut view = Map::new();
                for take in checked["takes"].as_array().unwrap() {
                    let key = take["keyHex"].as_str().unwrap();
                    let line = held
                        .get(key)
                        .cloned()
                        .unwrap_or(json!({"n": 0, "values": {}}));
                    let seen = take["valueDigest"]
                        .as_str()
                        .is_some_and(|v| line["values"].get(v).is_some());
                    view.insert(key.into(), json!({"n": line["n"], "valueSeen": seen}));
                }
                let step = crate::job::take_step(
                    &json!({"check": checked, "arguments": args, "stored": view, "now": NOW}),
                )
                .unwrap();
                if step["answer"] == "allowed" {
                    for w in step["writes"].as_array().unwrap() {
                        let key = w["keyHex"].as_str().unwrap().to_string();
                        let line = held.entry(key).or_insert(json!({"n": 0, "values": {}}));
                        line["n"] = w["n"].clone();
                        if let Some(v) = w["value"].as_str() {
                            line["values"][v] = json!(true);
                        }
                    }
                }
                drop(held);
                answer(
                    &checked,
                    &json!({"answer": step["answer"], "full": step["full"]}),
                )
                .unwrap()
            })
        })
        .collect();
    let results: Vec<Value> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let allowed = results.iter().filter(|o| o["allowed"] == true).count();
    let full = results.iter().filter(|o| o["code"] == "job_full").count();
    assert_eq!((allowed, full), (20, 80));
}

#[test]
fn one_credential_shown_at_two_guards_is_counted_once() {
    let root = folder("twice");
    let first = opened(&root);
    let second = Store::open(&root, STORE_ID, false).unwrap();
    let (_, lead, card) = lead_family();
    let args = json!({"to": "asha@acme.com"});
    let cred = call_cred(&lead, &[card], "send_email", &args);
    assert_eq!(decide(&first, &cred, "send_email", &args)["allowed"], true);
    let again = decide(&second, &cred, "send_email", &args);
    assert_eq!(again["code"], "job_already_used");
    // A proof taken out of the credential does not make it new.
    let mut stripped = cred.clone();
    stripped["proof"]["proofValue"] = json!("zSomethingElse");
    assert_eq!(
        decide(&second, &stripped, "send_email", &args)["code"],
        "job_already_used"
    );
}

#[test]
fn a_store_with_another_id_refuses() {
    let root = folder("wrong");
    opened(&root);
    let other = "st_LdcAqtLbz1qvGJHmPZbVc2";
    assert!(Store::open(&root, other, false).is_err());
    let (_, lead, card) = lead_family();
    let args = json!({"customer_id": "C1"});
    let cred = call_cred(&lead, &[card], "crm_lookup", &args);
    let checked = check(&cred, None, &call_of("crm_lookup", &args), Some(STORE_ID)).unwrap();
    let mut wrong = checked.clone();
    wrong["cardStore"] = json!(other);
    let taken = take_json(
        &json!({"fn": "job.storeTake", "folder": root.to_str(), "check": wrong, "now": NOW}),
    )
    .unwrap();
    assert_eq!(answer(&wrong, &taken).unwrap()["code"], "job_wrong_store");
    assert_eq!(answer(&wrong, &taken).unwrap()["allowed"], false);
}

#[test]
fn a_store_that_cannot_be_read_refuses() {
    let root = folder("missing");
    let (_, lead, card) = lead_family();
    let args = json!({"customer_id": "C1"});
    let cred = call_cred(&lead, &[card], "crm_lookup", &args);
    let checked = check(&cred, None, &call_of("crm_lookup", &args), Some(STORE_ID)).unwrap();
    // Never made.
    let taken = take_json(
        &json!({"fn": "job.storeTake", "folder": root.to_str(), "check": checked, "now": NOW}),
    )
    .unwrap();
    let out = answer(&checked, &taken).unwrap();
    assert_eq!(out["code"], "job_store_unavailable");
    // A free call refuses too: nobody can say whether the job was stopped.
    let free_args = json!({});
    let cred = call_cred(&lead, &[card_for_free()], "run_tests", &free_args);
    let free = check(
        &cred,
        None,
        &call_of("run_tests", &free_args),
        Some(STORE_ID),
    )
    .unwrap();
    let taken =
        free_json(&json!({"fn": "job.storeFree", "folder": root.to_str(), "check": free})).unwrap();
    assert_eq!(taken["answer"], "unavailable");
    // A folder others may write in is refused.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let open = folder("open");
        opened(&open);
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Store::open(&open, STORE_ID, false).is_err());
    }
}

fn card_for_free() -> Value {
    lead_family().2
}

#[test]
fn an_approval_lets_one_exact_call_go_once_and_a_stop_ends_everything() {
    let root = folder("approve");
    let store = opened(&root);
    let (owner, lead, card) = lead_family();
    let args = json!({"env": "prod"});
    let cred = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
    let asked = decide(&store, &cred, "deploy", &args);
    assert_eq!(asked["code"], "job_ask");
    assert!(asked["detail"]
        .as_str()
        .unwrap()
        .contains("Request 1 is waiting"));
    let read =
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap();
    let request = read["requests"][0].clone();
    assert_eq!(request["arguments"], args);
    // The agent cannot approve: its key is not the owner's.
    let fake = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW,
        "seed": lead.seed.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    }));
    assert!(fake.is_err());
    let unsigned = crate::job_approval::unsigned(&card, &request, NOW, 300).unwrap();
    let opts = crate::data_integrity::BuildProofOptions::new(
        crate::verification_method::ed25519_method(&lead.did),
        NOW,
    );
    let mut by_lead = unsigned.clone();
    by_lead["issuer"] = json!(lead.did);
    let by_lead = crate::data_integrity::sign(&by_lead, &lead.seed, &opts).unwrap();
    let approve = |approval: &Value| {
        approve_json(&json!({"fn": "job.storeApprove", "folder": root.to_str(),
            "storeId": STORE_ID, "n": 1, "approval": approval, "card": card, "now": NOW}))
    };
    assert!(approve(&by_lead).is_err());
    // The owner's yes.
    let yes = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW,
        "seed": owner.seed.iter().map(|b| format!("{b:02x}")).collect::<String>(),
    }))
    .unwrap()["approval"]
        .clone();
    approve(&yes).unwrap();
    assert!(approve(&yes).is_err(), "approved twice");
    // The same call, signed again, goes once.
    let again = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
    assert_eq!(decide(&store, &again, "deploy", &args)["allowed"], true);
    let third = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
    assert_eq!(decide(&store, &third, "deploy", &args)["code"], "job_ask");
    // Another call is not covered by that yes.
    let other_args = json!({"env": "staging"});
    let other = call_cred(&lead, core::slice::from_ref(&card), "deploy", &other_args);
    assert_eq!(
        decide(&store, &other, "deploy", &other_args)["code"],
        "job_ask"
    );
    // The stop: every line, free ones too, at once.
    stop_json(&json!({"fn": "job.storeStop", "folder": root.to_str(), "storeId": STORE_ID}))
        .unwrap();
    let args = json!({"customer_id": "C1"});
    let lookup = call_cred(&lead, core::slice::from_ref(&card), "crm_lookup", &args);
    assert_eq!(
        decide(&store, &lookup, "crm_lookup", &args)["code"],
        "job_stopped"
    );
    let free_args = json!({});
    let tests = call_cred(&lead, core::slice::from_ref(&card), "run_tests", &free_args);
    let free = check(
        &tests,
        None,
        &call_of("run_tests", &free_args),
        Some(STORE_ID),
    )
    .unwrap();
    let taken =
        free_json(&json!({"fn": "job.storeFree", "folder": root.to_str(), "check": free})).unwrap();
    assert_eq!(answer(&free, &taken).unwrap()["code"], "job_stopped");
    // Nothing more can be approved.
    let read =
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap();
    let n = read["requests"].as_array().unwrap().len() as u64;
    assert!(
        approve_json(&json!({"fn": "job.storeApprove", "folder": root.to_str(),
        "storeId": STORE_ID, "n": n, "approval": yes, "card": card, "now": NOW}))
        .is_err()
    );
}

/// A filed request for `action` by `by`, as the store keeps it.
fn asked(
    store: &Store,
    root: &Path,
    by: &Who,
    chain: &[Value],
    action: &str,
    args: &Value,
) -> Value {
    let cred = call_cred(by, chain, action, args);
    let out = decide(store, &cred, action, args);
    assert!(
        out["code"] == "job_ask" || out["code"] == "job_full",
        "{out}"
    );
    let read =
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap();
    read["requests"].as_array().unwrap().last().unwrap().clone()
}

#[test]
fn an_approval_for_another_card_request_or_time_is_refused() {
    let root = folder("others");
    let store = opened(&root);
    let (owner, lead, card) = lead_family();
    let request = asked(
        &store,
        &root,
        &lead,
        core::slice::from_ref(&card),
        "deploy",
        &json!({"env": "prod"}),
    );
    let yes = owner_yes(&owner, &card, &request, NOW, 300);
    let verify =
        |request: &Value, now: &str| crate::job_approval::verify(&yes, &card, request, now);
    verify(&request, NOW).unwrap();
    let mut other = request.clone();
    other["callDigest"] = json!("b".repeat(64));
    assert!(verify(&other, NOW).is_err());
    let mut other = request.clone();
    other["requestId"] = json!("4Ld6nMnFzTpTqYz8uY1yLM");
    assert!(verify(&other, NOW).is_err());
    assert!(verify(&request, "2026-12-28T10:05:01Z").is_err());
    assert!(verify(&request, "2026-12-28T09:59:59Z").is_err());
    let mut tampered = yes.clone();
    tampered["credentialSubject"]["decision"] = json!("reject");
    assert!(crate::job_approval::verify(&tampered, &card, &request, NOW).is_err());
    // Longer than 15 minutes is refused when built.
    let seed: String = owner.seed.iter().map(|b| format!("{b:02x}")).collect();
    assert!(crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed, "seconds": 901,
    }))
    .is_err());
}

#[test]
fn the_values_shown_to_the_owner_are_the_call_that_runs() {
    // An agent that can write the request file shows the owner "staging"
    // for a call to prod. The owner's yes cannot be made for it.
    let root = folder("shown");
    let store = opened(&root);
    let (owner, lead, card) = lead_family();
    let mut request = asked(
        &store,
        &root,
        &lead,
        core::slice::from_ref(&card),
        "deploy",
        &json!({"env": "prod"}),
    );
    request["arguments"] = json!({"env": "staging"});
    let seed: String = owner.seed.iter().map(|b| format!("{b:02x}")).collect();
    let built = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed,
    }));
    assert!(built
        .unwrap_err()
        .to_string()
        .contains("shows other values"));
    request["action"] = json!("read_file");
    request["arguments"] = json!({"env": "prod"});
    assert!(crate::job_approval::unsigned(&card, &request, NOW, 300).is_err());
}

#[test]
fn a_file_that_only_looks_like_an_approval_is_no_yes() {
    let root = folder("forged");
    let store = opened(&root);
    let (owner, lead, card) = lead_family();
    let args = json!({"env": "prod"});
    let request = asked(
        &store,
        &root,
        &lead,
        core::slice::from_ref(&card),
        "deploy",
        &args,
    );
    let id = request["requestId"].as_str().unwrap();
    // An agent running as the owner writes its own "approval".
    let slot = root.join("approvals").join(format!("{id}.json"));
    for forged in [json!({}), json!({"requestId": id}), json!(null)] {
        fs::write(&slot, forged.to_string()).unwrap();
        let again = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
        let out = decide(&store, &again, "deploy", &args);
        assert_eq!(out["code"], "job_ask", "{forged}: {out}");
    }
    fs::write(&slot, "not json").unwrap();
    let again = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
    assert_eq!(decide(&store, &again, "deploy", &args)["code"], "job_ask");
    // The owner's own yes to the request still goes through, in place of
    // the forged one, and lets the call go once.
    let read =
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap();
    let open = read["requests"].as_array().unwrap().last().unwrap().clone();
    let yes = owner_yes(&owner, &card, &open, NOW, 300);
    approve_json(&json!({"fn": "job.storeApprove", "folder": root.to_str(),
        "storeId": STORE_ID, "n": open["n"], "approval": yes, "card": card, "now": NOW}))
    .unwrap();
    let go = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
    assert_eq!(decide(&store, &go, "deploy", &args)["allowed"], true);
}

#[test]
fn an_approval_runs_out_and_a_helper_cannot_use_the_leads() {
    let root = folder("expired");
    let store = opened(&root);
    let (owner, lead, card) = lead_family();
    let helper = who(5);
    let to_helper = helper_grant(
        &lead,
        &helper,
        core::slice::from_ref(&card),
        json!(["deploy"]),
    );
    let chain = crate::grant_chain::grant_chain(&card, &to_helper).unwrap();
    let args = json!({"env": "prod"});
    let request = asked(
        &store,
        &root,
        &lead,
        core::slice::from_ref(&card),
        "deploy",
        &args,
    );
    let yes = owner_yes(&owner, &card, &request, NOW, 60);
    approve_json(&json!({"fn": "job.storeApprove", "folder": root.to_str(),
        "storeId": STORE_ID, "n": request["n"], "approval": yes, "card": card, "now": NOW}))
    .unwrap();
    // The helper asks for the same call: its own request, and no yes.
    let by_helper = call_cred(&helper, &chain, "deploy", &args);
    let out = decide(&store, &by_helper, "deploy", &args);
    assert_eq!(out["code"], "job_ask", "{out}");
    // Used after it ran out, the lead's yes is no yes, and it is not used up.
    let late = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
    let checked = check(&late, None, &call_of("deploy", &args), Some(STORE_ID)).unwrap();
    let taken = store.take(&checked, &args, "2026-12-28T10:01:01Z").unwrap();
    assert_eq!(taken["answer"], "need_approval");
    assert!(!root
        .join("used")
        .join(request["requestId"].as_str().unwrap())
        .exists());
    // In time, it goes once.
    let in_time = call_cred(&lead, core::slice::from_ref(&card), "deploy", &args);
    let checked = check(&in_time, None, &call_of("deploy", &args), Some(STORE_ID)).unwrap();
    // The late take filed a new request in place of the old one.
    let taken = store.take(&checked, &args, "2026-12-28T10:00:30Z").unwrap();
    assert_eq!(taken["answer"], "need_approval");
}

#[test]
fn a_line_that_was_only_refused_is_not_listed() {
    let root = folder("listed");
    let store = opened(&root);
    let (_, lead, card) = lead_family();
    asked(
        &store,
        &root,
        &lead,
        core::slice::from_ref(&card),
        "deploy",
        &json!({"env": "prod"}),
    );
    let read =
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap();
    assert_eq!(read["lines"], json!([]));
    assert_eq!(read["requests"].as_array().unwrap().len(), 1);
}

/// counter.json, played on the file store: the same answers and the same
/// end as every language's memory store.
#[test]
fn the_counter_vector_plays_the_same_on_the_file_store() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors/job/counter.json");
    let v: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let store_id = v["storeId"].as_str().unwrap();
    let root = folder("vector");
    let store = Store::open(&root, store_id, true).unwrap();
    let folder_text = root.to_str().unwrap().to_string();
    let read = || {
        read_json(&json!({"fn": "job.storeRead", "folder": folder_text, "storeId": store_id}))
            .unwrap()
    };
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        for event in v["events"].as_array().unwrap() {
            if event["after"] != json!(i) {
                continue;
            }
            match event["kind"].as_str().unwrap() {
                "approve" => {
                    let request =
                        read()["requests"][event["n"].as_u64().unwrap() as usize - 1].clone();
                    // The card names the owner's ML-DSA key, so a yes carries both proofs.
                    let mut asked = json!({
                        "card": v["card"], "request": request, "now": event["now"],
                        "seconds": event["seconds"], "seed": event["seed"],
                    });
                    if let Some(secret) = event.get("mldsaSecretKey") {
                        asked["mldsaSecretKey"] = secret.clone();
                    }
                    let approval =
                        crate::job_approval::build_json(&asked).unwrap()["approval"].clone();
                    approve_json(&json!({"fn": "job.storeApprove", "folder": folder_text,
                        "storeId": store_id, "n": event["n"], "approval": approval,
                        "card": v["card"], "now": event["now"]}))
                    .unwrap();
                }
                "stop" => {
                    stop_json(&json!({"fn": "job.storeStop", "folder": folder_text,
                        "storeId": store_id}))
                    .unwrap();
                }
                other => panic!("unknown event {other}"),
            }
        }
        let checked = &step["check"];
        let taken = if checked["kind"] == "free" {
            free_json(&json!({"fn": "job.storeFree", "folder": folder_text, "check": checked}))
                .unwrap()
        } else {
            let mut t = store
                .take(checked, &step["arguments"], step["now"].as_str().unwrap())
                .unwrap();
            t.as_object_mut().unwrap().remove("usedApproval");
            t
        };
        assert_eq!(taken, step["taken"], "step {i}: {}", step["what"]);
        assert_eq!(answer(checked, &taken).unwrap(), step["answer"], "step {i}");
    }
    let end = read();
    assert_eq!(end["lines"], v["end"]["lines"]);
    assert_eq!(
        end["members"].as_array().unwrap().len(),
        v["end"]["members"].as_array().unwrap().len()
    );
    let requests: Vec<Value> = end["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let mut r = r.clone();
            r.as_object_mut().unwrap().remove("requestId");
            r
        })
        .collect();
    assert_eq!(Value::Array(requests), v["end"]["requests"]);
}

fn seed_of(w: &Who) -> String {
    w.seed.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_signed_stop_on_disk_ends_its_own_card_and_no_other() {
    let root = folder("stop-one");
    let store = opened(&root);
    let (owner, lead, card) = lead_family();
    let stranger = who(9);
    let theirs = crate::job::tests::card(&stranger, &lead);
    let stop_of = |by: &Who, card: &Value| {
        crate::job_approval::stop_build_json(&json!({"card": card, "seed": seed_of(by)})).unwrap()
            ["stop"]
            .clone()
    };
    let stopped = stop_json(&json!({"fn": "job.storeStop", "folder": root.to_str(),
        "storeId": STORE_ID, "stop": stop_of(&stranger, &theirs), "card": theirs, "now": NOW}))
    .unwrap();
    assert_eq!(
        stopped["cardDigest"],
        crate::job::card_digest(&theirs).unwrap()
    );
    // The owner's card goes on here.
    let args = json!({"customer_id": "C1"});
    let cred = call_cred(&lead, core::slice::from_ref(&card), "crm_lookup", &args);
    assert_eq!(decide(&store, &cred, "crm_lookup", &args)["allowed"], true);
    let read = |root: &Path| {
        read_json(&json!({"fn": "job.storeRead", "folder": root.to_str(), "storeId": STORE_ID}))
            .unwrap()
    };
    assert_eq!(read(&root)["stopped"], false);
    assert_eq!(read(&root)["stoppedCards"].as_array().unwrap().len(), 1);
    // The stranger's own card is stopped.
    let cred = call_cred(&lead, core::slice::from_ref(&theirs), "crm_lookup", &args);
    assert_eq!(
        decide(&store, &cred, "crm_lookup", &args)["code"],
        "job_stopped"
    );
    // The owner's signed stop ends the owner's card.
    stop_json(&json!({"fn": "job.storeStop", "folder": root.to_str(),
        "storeId": STORE_ID, "stop": stop_of(&owner, &card), "card": card, "now": NOW}))
    .unwrap();
    let args = json!({"customer_id": "C2"});
    let cred = call_cred(&lead, core::slice::from_ref(&card), "crm_lookup", &args);
    assert_eq!(
        decide(&store, &cred, "crm_lookup", &args)["code"],
        "job_stopped"
    );
    assert_eq!(read(&root)["stoppedCards"].as_array().unwrap().len(), 2);
}

#[cfg(unix)]
#[test]
fn a_store_under_a_folder_others_may_write_in_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let root = folder("parent");
    let above = root.parent().unwrap().join("open");
    fs::create_dir(&above).unwrap();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o777)).unwrap();
    let inside = above.join("jobs").join("store");
    let why = Store::open(&inside, STORE_ID, true).err().unwrap();
    assert!(why.contains("chmod go-w"), "{why}");
    // With the sticky bit (as /tmp has), nobody may rename what is not theirs.
    fs::set_permissions(&above, fs::Permissions::from_mode(0o1777)).unwrap();
    assert!(Store::open(&inside, STORE_ID, true).is_ok());
}

#[test]
fn a_store_counts_under_a_vitals_dids_name() {
    let vitals = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let root = folder("vitals-did");
    let store = Store::open(&root, vitals, true).unwrap();
    assert_eq!(store.id, vitals);
    assert!(Store::open(&root, vitals, false).is_ok());
    // Opened under another name, the same folder is refused.
    assert!(Store::open(&root, STORE_ID, false).is_err());
    for bad in ["did:key:zNotAKey", "did:example:x", "vitals", "st_short"] {
        assert!(
            Store::open(&folder(&format!("bad-{}", bad.len())), bad, true).is_err(),
            "{bad}"
        );
    }
    assert!(crate::job_counter::Counter::new(vitals, "boot").is_ok());
    assert!(crate::job_counter::Counter::new("did:key:zNotAKey", "boot").is_err());
}

/// Thirty holders, one after another, keep a line's lock three times as long
/// in all as a waiter's whole wait. The line keeps changing hands,
/// so every waiter gets it: none is told the counter "stayed locked". (This
/// is what a busy computer did to a hundred helpers at once: each holder was
/// slow, the queue moved, and the last ones gave up at a fixed 10 s.)
#[test]
fn a_moving_queue_is_waited_out_and_a_stuck_holder_is_reported() {
    let root = folder("moving");
    let line = root.join("line");
    fs::create_dir_all(&line).unwrap();
    let wait = Duration::from_millis(1500);
    let started = Instant::now();
    let barrier = Arc::new(Barrier::new(30));
    let handles: Vec<_> = (0..30)
        .map(|_| {
            let (line, barrier) = (line.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let held = lock_line(&line, wait);
                if held.is_ok() {
                    std::thread::sleep(Duration::from_millis(150));
                }
                held.map(|_| ())
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(results.iter().all(|r| r.is_ok()), "{results:?}");
    // 30 holders of 150 ms: three times one 1.5 s wait.
    assert!(started.elapsed() >= Duration::from_millis(4400));

    // One holder that keeps the lock: the waiter is told, after its wait.
    let kept = lock_line(&line, wait).unwrap();
    let asked = Instant::now();
    let refused = lock_line(&line, wait).map(|_| ()).unwrap_err();
    assert!(refused.contains("stayed locked by one holder"), "{refused}");
    assert!(asked.elapsed() >= wait);
    drop(kept);
    assert!(lock_line(&line, wait).is_ok());
}

/// A holder on a slow disk keeps the lock longer than a waiter's whole wait,
/// and marks it after each write. The waiter waits it out: it is working,
/// not stuck. (A take wrote each part at 1.5 s a write on a busy disk, held
/// the line for 13 s, and every other call of the job was refused at 10 s.)
/// One that stops marking is reported after the wait, as before.
#[test]
fn a_holder_that_still_writes_is_waited_out() {
    let line = folder("slow-holder").join("line");
    fs::create_dir_all(&line).unwrap();
    let wait = Duration::from_millis(600);
    let held = lock_line(&line, wait).unwrap();
    let writer = std::thread::spawn(move || {
        // Three times the wait, a write every 200 ms, then let go.
        for _ in 0..9 {
            std::thread::sleep(Duration::from_millis(200));
            working(std::slice::from_ref(&held));
        }
        drop(held);
    });
    let asked = Instant::now();
    let got = lock_line(&line, wait);
    writer.join().unwrap();
    assert!(got.is_ok(), "{:?}", got.map(|_| ()));
    assert!(asked.elapsed() >= Duration::from_millis(1700));
    drop(got);

    // Marked for a while, then nothing: reported a wait after the last mark.
    let held = lock_line(&line, wait).unwrap();
    let writer = std::thread::spawn(move || {
        for _ in 0..3 {
            std::thread::sleep(Duration::from_millis(200));
            working(std::slice::from_ref(&held));
        }
        std::thread::sleep(Duration::from_millis(1500));
        drop(held);
    });
    let asked = Instant::now();
    let refused = lock_line(&line, wait).map(|_| ()).unwrap_err();
    assert!(refused.contains("stayed locked by one holder"), "{refused}");
    assert!(asked.elapsed() >= Duration::from_millis(1200));
    writer.join().unwrap();
}

/// A holder that marks its lock for ever (a loop that keeps writing) still
/// lets go of no one: a waiter is told after MOST_HOLD times its wait.
#[test]
fn a_holder_that_writes_for_ever_is_reported_in_the_end() {
    let line = folder("busy-holder").join("line");
    fs::create_dir_all(&line).unwrap();
    let wait = Duration::from_millis(300);
    let held = lock_line(&line, wait).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
                working(std::slice::from_ref(&held));
            }
            drop(held);
        })
    };
    let asked = Instant::now();
    let refused = lock_line(&line, wait).map(|_| ()).unwrap_err();
    let waited = asked.elapsed();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
    assert!(refused.contains("stayed locked by one holder"), "{refused}");
    assert!(waited >= wait * MOST_HOLD, "{waited:?}");
    assert!(waited < wait * (MOST_HOLD + 3), "{waited:?}");
}

/// A queue that moves for longer than MOST_HOLD times a waiter's wait is
/// still waited out: each holder is told from the last by its lock file's
/// text, even when the system gives each new lock file the inode of the one
/// before (ext4 does).
#[test]
fn a_queue_that_moves_past_the_most_hold_is_waited_out() {
    let line = folder("long-queue").join("line");
    fs::create_dir_all(&line).unwrap();
    let wait = Duration::from_millis(200);
    let started = Instant::now();
    let barrier = Arc::new(Barrier::new(25));
    let handles: Vec<_> = (0..25)
        .map(|_| {
            let (line, barrier) = (line.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                let held = lock_line(&line, wait);
                if held.is_ok() {
                    std::thread::sleep(Duration::from_millis(100));
                }
                held.map(|_| ())
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(results.iter().all(|r| r.is_ok()), "{results:?}");
    // 25 holders of 100 ms: more than twice MOST_HOLD times the wait.
    assert!(started.elapsed() >= wait * MOST_HOLD * 2);
}

/// When the system gives a new holder's lock file the inode of the last one,
/// the holder is still new: a waiter goes on past MOST_HOLD times its wait
/// while the holders keep changing. (The new texts are written into the
/// one file here, which keeps its inode, as ext4 can give a new file.)
#[test]
fn a_new_holder_in_the_same_inode_is_a_new_holder() {
    let line = folder("same-inode").join("line");
    fs::create_dir_all(&line).unwrap();
    let file = line.join(LOCK_NAME);
    fs::write(&file, "holder 0\n").unwrap();
    let wait = Duration::from_millis(150);
    let mut waiting = LockWait {
        file: &file,
        wait,
        until: Instant::now() + wait,
        seen: holder_of(&file),
        pause: Duration::from_micros(200),
        holder: holder_text(&file),
        held_since: Instant::now(),
    };
    let mut n = 0;
    let started = Instant::now();
    while started.elapsed() < wait * MOST_HOLD * 2 {
        if started.elapsed() >= Duration::from_millis(100) * n {
            n += 1;
            let mut same = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&file)
                .unwrap();
            same.write_all(format!("holder {n}\n").as_bytes()).unwrap();
        }
        waiting.again(&line, true).unwrap();
    }
}

/// Each holder writes its own text in the lock file, so a new holder is a
/// new text whatever inode the system gives its file.
#[test]
fn each_holder_of_a_line_is_told_by_its_lock_text() {
    let line = folder("lock-text").join("line");
    fs::create_dir_all(&line).unwrap();
    let file = line.join(LOCK_NAME);
    let wait = Duration::from_millis(100);
    let first = lock_line(&line, wait).unwrap();
    let one = holder_text(&file).unwrap();
    working(std::slice::from_ref(&first));
    assert_eq!(holder_text(&file).as_deref(), Some(one.as_str()));
    drop(first);
    assert_eq!(holder_text(&file), None);
    let _second = lock_line(&line, wait).unwrap();
    assert_ne!(holder_text(&file).unwrap(), one);
}

/// A child forked while a line is counted has its folder open too, as a
/// second handle on it does, and holds no later take up.
#[cfg(unix)]
#[test]
fn a_line_that_is_let_go_is_free_whoever_has_its_folder_open() {
    let line = folder("forked").join("line");
    fs::create_dir_all(&line).unwrap();
    let wait = Duration::from_millis(100);
    let held = lock_line(&line, wait).unwrap();
    let child = held._folder.as_ref().unwrap().0.try_clone().unwrap();
    assert!(lock_line(&line, wait).is_err());
    drop(held);
    assert!(lock_line(&line, wait).is_ok());
    drop(child);
}

/// `write` in one turn, with the line locked.
fn in_one_turn(
    line: &Path,
    write: impl Fn(&Turn, &[LineLock]) -> core::result::Result<(), String>,
) -> core::result::Result<(), String> {
    in_turns(Duration::ZERO, |turn| {
        write(turn, &[lock_line(line, Duration::from_millis(100))?])
    })
}

/// A take that stood still for so long that its lock went to another one
/// writes no count.
#[test]
fn a_count_is_not_written_once_its_lock_is_another_one() {
    let line = folder("late").join("line");
    fs::create_dir_all(&line).unwrap();
    let count = line.join("count");
    in_one_turn(&line, |turn, held| {
        replace_under(turn, &count, &count, b"1", held)
    })
    .unwrap();
    let why = in_one_turn(&line, |turn, held| {
        fs::write(line.join(LOCK_NAME), "another@take\n").unwrap();
        replace_under(turn, &count, &count, b"2", held)
    })
    .unwrap_err();
    assert!(why.contains("so it was not changed. Try again"), "{why}");
    assert_eq!(fs::read(&count).unwrap(), b"1");
    let mut left: Vec<_> = fs::read_dir(&line).unwrap().flatten().collect();
    left.sort_by_key(|e| e.file_name());
    assert_eq!(left.len(), 2, "{left:?}");
}

/// What an earlier take was writing in a line's folder is gone once the line
/// is locked, as this version and 5.0.0 name it, and nothing else is.
#[test]
fn a_locked_line_holds_no_new_file_of_an_earlier_take() {
    let line = folder("earlier").join("line");
    fs::create_dir_all(&line).unwrap();
    let hex = "0123456789abcdef";
    let gone = [
        format!("count.{hex}.tmp"),
        format!("call.{hex}.tmp"),
        "count.4711.tmp".into(),
    ];
    let kept = [
        "count".to_owned(),
        "count.tmp".into(),
        "count.x.tmp".into(),
        "count.12345678901.tmp".into(),
        format!("count.{hex}.tmp.txt"),
        "call.FEDCBA9876543211.tmp".to_owned(),
        format!("mine.{hex}.tmp"),
    ];
    for name in gone.iter().chain(&kept) {
        fs::write(line.join(name), "").unwrap();
    }
    let held = lock_line(&line, Duration::from_millis(100)).unwrap();
    for name in &gone {
        assert!(!line.join(name).exists(), "{name}");
    }
    for name in &kept {
        assert!(line.join(name).exists(), "{name}");
    }
    drop(held);
}

/// A take that loses its turn before it wrote anything takes a new one.
#[test]
fn a_take_that_loses_its_turn_starts_again() {
    let line = folder("again").join("line");
    fs::create_dir_all(&line).unwrap();
    let count = line.join("count");
    let tries = std::cell::Cell::new(0);
    in_turns(Duration::from_secs(30), |turn| {
        let held = [lock_line(&line, Duration::from_secs(10))?];
        tries.set(tries.get() + 1);
        if tries.get() < 3 {
            fs::remove_file(line.join(LOCK_NAME)).unwrap();
        }
        replace_under(turn, &count, &count, b"1", &held)
    })
    .unwrap();
    assert_eq!(tries.get(), 3);
    assert_eq!(fs::read(&count).unwrap(), b"1");
}
