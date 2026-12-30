//! Devices that count on their own: shares of a limit, approvals that travel
//! as files, and the owner's signed stop. Also writes and plays the shared
//! vector test-vectors/job/edge.json.

use super::*;
use crate::job::tests::{call_cred, call_of, sign, who, Who, CARD_ID, NOW, STORE_ID};
use crate::job::{answer, check, issue, request_id};
use std::sync::{Arc, Mutex};

/// The hub, two devices on their own, and a store the card does not name.
const HUB: &str = STORE_ID;
const DEV_A: &str = "st_DAtP5wL2Yia8gyXwPLep9L";
const DEV_B: &str = "st_XbkhTqDBrouc3zGGbwBn89";
const OTHER: &str = "st_9j47HiQShRq3QpsnhR38yN";

fn edge_body() -> Value {
    json!({
        "title": "Look up 20 customers across the fleet",
        "endsIn": 3600,
        "lines": [
            {"action": "run_tests"},
            {"action": "crm_lookup", "different": "customer_id", "max": 20,
             "shares": {DEV_A: 7, DEV_B: 7}},
            {"action": "deploy", "ask": true},
        ],
    })
}

fn edge_card(owner: &Who, agent: &Who) -> Value {
    let issued = issue(
        &edge_body(),
        CARD_ID,
        HUB,
        NOW,
        &owner.did,
        &agent.did,
        "acme-dev",
    )
    .unwrap();
    sign(owner, issued["intent"].clone(), None, 3600)
}

fn seed_hex(w: &Who) -> String {
    w.seed.iter().map(|b| format!("{b:02x}")).collect()
}

/// The check and the take of one call at `store`, through `counter`.
fn run(counter: &mut Counter, card: &Value, by: &Who, action: &str, args: &Value) -> Value {
    let cred = call_cred(by, core::slice::from_ref(card), action, args);
    let checked = check(
        &cred,
        None,
        &call_of(action, args),
        Some(counter.store_id()),
    )
    .unwrap();
    if checked.get("refusal").is_some() {
        return answer(&checked, &json!({"answer": "unavailable"})).unwrap();
    }
    let taken = if checked["kind"] == "free" {
        counter.free(&checked)
    } else {
        counter.take(&checked, args, NOW).unwrap()
    };
    answer(&checked, &taken).unwrap()
}

#[test]
fn a_card_reads_its_shares_strictly() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let job = &card["credentialSubject"]["intent"]["policy"]["job"];
    assert_eq!(
        job["countedAt"],
        json!({"store": HUB, "alone": [DEV_A, DEV_B]})
    );
    assert_eq!(job["lines"][1]["shares"], json!({DEV_A: 7, DEV_B: 7}));
    let with = |change: &dyn Fn(&mut Value)| {
        let mut body = edge_body();
        change(&mut body);
        issue(&body, CARD_ID, HUB, NOW, &owner.did, &agent.did, "acme-dev")
    };
    let refused = [
        // More than the limit, given out.
        with(&|b| b["lines"][1]["shares"] = json!({DEV_A: 14, DEV_B: 7})),
        // A share on a line that counts nothing.
        with(&|b| b["lines"][2]["shares"] = json!({DEV_A: 1})),
        with(&|b| b["lines"][0]["shares"] = json!({DEV_A: 1})),
        // The hub never counts on its own.
        with(&|b| b["lines"][1]["shares"] = json!({HUB: 7})),
        with(&|b| b["alone"] = json!([HUB])),
        // Not a store id, or not a whole number.
        with(&|b| b["lines"][1]["shares"] = json!({"phone": 7})),
        with(&|b| b["lines"][1]["shares"] = json!({DEV_A: 1.5})),
        with(&|b| b["lines"][1]["shares"] = json!({})),
    ];
    for (i, r) in refused.iter().enumerate() {
        assert!(r.is_err(), "case {i}: {r:?}");
    }
    // A device listed on its own with no share can still run free lines.
    let listed = with(&|b| b["alone"] = json!([OTHER])).unwrap();
    assert_eq!(
        listed["intent"]["policy"]["job"]["countedAt"]["alone"],
        json!([OTHER, DEV_A, DEV_B])
    );
    // A card whose share names a store it does not list is refused on read.
    let mut job = job.clone();
    job["countedAt"]["alone"] = json!([DEV_A]);
    assert!(crate::job::Card::read(&job).is_err());
    let mut job2 =
        edge_card(&owner, &agent)["credentialSubject"]["intent"]["policy"]["job"].clone();
    job2["countedAt"]["alone"] = json!([DEV_B, DEV_A]);
    assert!(
        crate::job::Card::read(&job2).is_err(),
        "alone must be sorted"
    );
}

#[test]
fn twenty_split_seven_seven_six_never_lets_more_than_twenty_through() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let devices: Vec<Arc<Mutex<Counter>>> = [HUB, DEV_A, DEV_B]
        .iter()
        .map(|s| Arc::new(Mutex::new(Counter::new(s, "").unwrap())))
        .collect();
    let card = Arc::new(card);
    let agent = Arc::new(agent);
    // 100 calls for 100 different customers, from many threads, spread over
    // the three devices.
    let threads: Vec<_> = (0..100)
        .map(|i| {
            let device = devices[i % 3].clone();
            let (card, agent) = (card.clone(), agent.clone());
            std::thread::spawn(move || {
                let args = json!({"customer_id": format!("C{i}")});
                let cred = call_cred(&agent, core::slice::from_ref(&*card), "crm_lookup", &args);
                let mut counter = device.lock().unwrap();
                let store = counter.store_id().to_string();
                let checked =
                    check(&cred, None, &call_of("crm_lookup", &args), Some(&store)).unwrap();
                let taken = counter.take(&checked, &args, NOW).unwrap();
                (store, answer(&checked, &taken).unwrap()["allowed"] == true)
            })
        })
        .collect();
    let mut allowed = std::collections::BTreeMap::new();
    for t in threads {
        let (store, ok) = t.join().unwrap();
        *allowed.entry(store).or_insert(0) += usize::from(ok);
    }
    assert_eq!(allowed[HUB], 6, "{allowed:?}");
    assert_eq!(allowed[DEV_A], 7);
    assert_eq!(allowed[DEV_B], 7);
    assert_eq!(allowed.values().sum::<usize>(), 20);
}

#[test]
fn a_device_counts_only_its_share_and_a_stranger_counts_nothing() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let mut a = Counter::new(DEV_A, "").unwrap();
    for i in 0..7 {
        let out = run(
            &mut a,
            &card,
            &agent,
            "crm_lookup",
            &json!({"customer_id": format!("C{i}")}),
        );
        assert_eq!(out["allowed"], true, "{i}: {out}");
    }
    let full = run(
        &mut a,
        &card,
        &agent,
        "crm_lookup",
        &json!({"customer_id": "C99"}),
    );
    assert_eq!(full["code"], "job_full");
    // The same customer again takes no slot.
    let again = run(
        &mut a,
        &card,
        &agent,
        "crm_lookup",
        &json!({"customer_id": "C3"}),
    );
    assert_eq!(again["allowed"], true);
    // Free lines run on the device; at a store the card does not name,
    // counted lines are refused.
    assert_eq!(
        run(&mut a, &card, &agent, "run_tests", &json!({}))["allowed"],
        true
    );
    let mut stranger = Counter::new(OTHER, "").unwrap();
    let out = run(
        &mut stranger,
        &card,
        &agent,
        "crm_lookup",
        &json!({"customer_id": "C1"}),
    );
    assert_eq!(out["code"], "job_wrong_store");
    // One signed call shown at two devices costs a slot of each device's own
    // share: the total still stays within the limit.
    let args = json!({"customer_id": "SAME"});
    let cred = call_cred(&agent, core::slice::from_ref(&card), "crm_lookup", &args);
    let mut b = Counter::new(DEV_B, "").unwrap();
    let mut hub = Counter::new(HUB, "").unwrap();
    for counter in [&mut b, &mut hub] {
        let store = counter.store_id().to_string();
        let checked = check(&cred, None, &call_of("crm_lookup", &args), Some(&store)).unwrap();
        let taken = counter.take(&checked, &args, NOW).unwrap();
        assert_eq!(answer(&checked, &taken).unwrap()["allowed"], true);
        // Shown again at the same device, it is a replay.
        let again = counter.take(&checked, &args, NOW).unwrap();
        assert_eq!(again["answer"], "already_used");
    }
    assert_eq!(hub.read()["lines"][0]["n"], 1);
    assert_eq!(b.read()["lines"][0]["n"], 1);
}

#[test]
fn a_yes_travels_as_a_file_and_only_its_own_device_may_spend_it() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let mut a = Counter::new(DEV_A, "").unwrap();
    let mut b = Counter::new(DEV_B, "").unwrap();
    let args = json!({"env": "prod"});
    let asked = run(&mut a, &card, &agent, "deploy", &args);
    assert_eq!(asked["code"], "job_ask");
    let request = a.read()["requests"][0].clone();
    assert_eq!(request["store"], DEV_A);
    let digest = crate::job::card_digest(&card).unwrap();
    let cred = call_cred(&agent, core::slice::from_ref(&card), "deploy", &args);
    let checked = check(&cred, None, &call_of("deploy", &args), Some(DEV_A)).unwrap();
    let key = checked["requestKey"].as_str().unwrap();
    assert_eq!(request["requestId"], request_id(&digest, DEV_A, key, 1, ""));
    // The owner signs a yes far away; by default it lasts until the card ends.
    let yes = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed_hex(&owner),
    }))
    .unwrap()["approval"]
        .clone();
    assert_eq!(yes["validUntil"], card["validUntil"]);
    assert_eq!(yes["credentialSubject"]["store"], DEV_A);
    // The other device files its own request for the same call, with its own
    // id, and the file for device A is no yes there.
    assert_eq!(
        run(&mut b, &card, &agent, "deploy", &args)["code"],
        "job_ask"
    );
    assert!(b.approve(1, &yes, &card, "2026-12-28T10:20:00Z").is_err());
    // On device A, offline, the yes lets the call go once.
    a.approve(1, &yes, &card, "2026-12-28T10:50:00Z").unwrap();
    let go = run(&mut a, &card, &agent, "deploy", &args);
    assert_eq!(go["allowed"], true, "{go}");
    assert_eq!(
        run(&mut a, &card, &agent, "deploy", &args)["code"],
        "job_ask"
    );
    // A yes that lasts past the card, or an online yes without the store, is
    // refused for a device's request.
    let request2 = a.read()["requests"][1].clone();
    let long = crate::job_approval::build_json(&json!({
        "card": card, "request": request2, "now": NOW, "seed": seed_hex(&owner), "seconds": 3601,
    }));
    assert!(long.is_err());
    let mut online = request2.clone();
    online.as_object_mut().unwrap().remove("store");
    let short = crate::job_approval::build_json(&json!({
        "card": card, "request": online, "now": NOW, "seed": seed_hex(&owner), "seconds": 300,
    }))
    .unwrap()["approval"]
        .clone();
    assert!(a.approve(2, &short, &card, NOW).is_err());
    // A yes signed by the agent is no yes.
    let mut forged = crate::job_approval::unsigned(&card, &request2, NOW, 600).unwrap();
    forged["issuer"] = json!(agent.did);
    let opts = crate::data_integrity::BuildProofOptions::new(
        crate::verification_method::ed25519_method(&agent.did),
        NOW,
    );
    let forged = crate::data_integrity::sign(&forged, &agent.seed, &opts).unwrap();
    assert!(a.approve(2, &forged, &card, NOW).is_err());
}

#[test]
fn the_owners_signed_stop_ends_every_call_on_the_device() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let other_card = crate::job::tests::card(&owner, &agent);
    let stop =
        crate::job_approval::stop_build_json(&json!({"card": card, "seed": seed_hex(&owner)}))
            .unwrap()["stop"]
            .clone();
    assert_eq!(stop["credentialSubject"]["decision"], "stop");
    assert_eq!(stop["validFrom"], card["validFrom"]);
    let mut a = Counter::new(DEV_A, "").unwrap();
    assert_eq!(
        run(&mut a, &card, &agent, "run_tests", &json!({}))["allowed"],
        true
    );
    // A stop signed by the agent, or for another card, stops nothing.
    let mut forged = crate::job_approval::stop_unsigned(&card).unwrap();
    forged["issuer"] = json!(agent.did);
    let opts = crate::data_integrity::BuildProofOptions::new(
        crate::verification_method::ed25519_method(&agent.did),
        NOW,
    );
    let forged = crate::data_integrity::sign(&forged, &agent.seed, &opts).unwrap();
    assert!(a.stop_with(&forged, &card, NOW).is_err());
    assert!(a.stop_with(&stop, &other_card, NOW).is_err());
    let mut tampered = stop.clone();
    tampered["credentialSubject"]["job"] = json!("uEiAnother");
    assert!(a.stop_with(&tampered, &card, NOW).is_err());
    // A store the card does not count at refuses the file.
    assert!(Counter::new(OTHER, "")
        .unwrap()
        .stop_with(&stop, &card, NOW)
        .is_err());
    assert_eq!(
        run(&mut a, &card, &agent, "run_tests", &json!({}))["allowed"],
        true
    );
    // The owner's stop, checked on the device: free and counted calls end.
    a.stop_with(&stop, &card, "2026-12-28T10:30:00Z").unwrap();
    assert_eq!(
        run(&mut a, &card, &agent, "run_tests", &json!({}))["code"],
        "job_stopped"
    );
    let out = run(
        &mut a,
        &card,
        &agent,
        "crm_lookup",
        &json!({"customer_id": "C1"}),
    );
    assert_eq!(out["code"], "job_stopped");
    assert!(crate::job_approval::verify_stop(&stop, &card, "2026-12-28T11:00:01Z").is_err());
}

// --- The shared vector --------------------------------------------------------

fn edge_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/job/edge.json")
}

/// Write test-vectors/job/edge.json: `cargo test --lib write_the_edge_vector
/// -- --ignored`.
#[test]
#[ignore]
fn write_the_edge_vector() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let stop =
        crate::job_approval::stop_build_json(&json!({"card": card, "seed": seed_hex(&owner)}))
            .unwrap()["stop"]
            .clone();
    // A stranger signs a card of their own that names device A, and a stop
    // for it: it stops only the stranger's card.
    let stranger = who(3);
    let stranger_card = edge_card(&stranger, &agent);
    let stranger_stop = crate::job_approval::stop_build_json(
        &json!({"card": stranger_card, "seed": seed_hex(&stranger)}),
    )
    .unwrap()["stop"]
        .clone();
    let mut counters: std::collections::BTreeMap<&str, Counter> = [HUB, DEV_A, DEV_B, OTHER]
        .iter()
        .map(|s| (*s, Counter::new(s, "").unwrap()))
        .collect();
    let mut steps = Vec::new();
    let mut events = Vec::new();
    let mut plan: Vec<(&str, &str, Value, &str)> = Vec::new();
    for i in 0..8 {
        plan.push((
            DEV_A,
            "crm_lookup",
            json!({"customer_id": format!("A{i}")}),
            "device A, customer",
        ));
    }
    for i in 0..7 {
        plan.push((
            HUB,
            "crm_lookup",
            json!({"customer_id": format!("H{i}")}),
            "the hub, customer",
        ));
    }
    plan.push((
        OTHER,
        "crm_lookup",
        json!({"customer_id": "X1"}),
        "a store the card does not name",
    ));
    plan.push((DEV_B, "run_tests", json!({}), "device B, a free line"));
    plan.push((
        DEV_A,
        "deploy",
        json!({"env": "prod"}),
        "device A asks the owner",
    ));
    plan.push((
        DEV_A,
        "deploy",
        json!({"env": "prod"}),
        "device A, after the yes came as a file",
    ));
    plan.push((
        DEV_A,
        "run_tests",
        json!({}),
        "device A, after the stop came as a file",
    ));
    let now = "2026-12-28T10:30:00Z";
    for (i, (store, action, args, what)) in plan.into_iter().enumerate() {
        if i == 17 {
            counters
                .get_mut(DEV_A)
                .unwrap()
                .stop_with(&stranger_stop, &stranger_card, now)
                .unwrap();
            events.push(json!({"after": i, "kind": "stop", "store": DEV_A,
                               "stop": stranger_stop, "card": stranger_card, "now": now}));
        }
        if i == 18 {
            let request = counters[DEV_A].read()["requests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["action"] == "deploy")
                .unwrap()
                .clone();
            let yes = crate::job_approval::build_json(&json!({
                "card": card, "request": request, "now": "2026-12-28T10:10:00Z",
                "seed": seed_hex(&owner),
            }))
            .unwrap()["approval"]
                .clone();
            let n = request["n"].as_u64().unwrap();
            counters
                .get_mut(DEV_A)
                .unwrap()
                .approve(n, &yes, &card, now)
                .unwrap();
            events.push(
                json!({"after": i, "kind": "approve", "store": DEV_A, "n": n,
                               "approval": yes, "now": now}),
            );
        }
        if i == 19 {
            counters
                .get_mut(DEV_A)
                .unwrap()
                .stop_with(&stop, &card, now)
                .unwrap();
            events.push(
                json!({"after": i, "kind": "stop", "store": DEV_A, "stop": stop, "now": now}),
            );
        }
        let cred = call_cred(&agent, core::slice::from_ref(&card), action, &args);
        let call = call_of(action, &args);
        let checked = check(&cred, None, &call, Some(store)).unwrap();
        let counter = counters.get_mut(store).unwrap();
        let taken = if checked.get("refusal").is_some() {
            json!({"answer": "unavailable"})
        } else if checked["kind"] == "free" {
            counter.free(&checked)
        } else {
            counter.take(&checked, &args, now).unwrap()
        };
        let decided = answer(&checked, &taken).unwrap();
        steps.push(
            json!({"what": what, "store": store, "now": now, "credential": cred,
                          "call": call, "check": checked, "taken": taken, "answer": decided}),
        );
    }
    let end: serde_json::Map<String, Value> = counters
        .iter()
        .map(|(s, c)| (s.to_string(), c.read()))
        .collect();
    let vector = json!({
        "about": [
            "Devices that count on their own, played step by step. One card: crm_lookup may reach 20 different customers, with 7 given to device A and 7 to device B, so the hub counts the 6 left; deploy asks the owner first; run_tests is free.",
            "Each step: the store the guard counts at, the signed call, the core's job.check of it with that storeId, what a memory counter for that store answers (taken), and job.answer.",
            "A request filed at a device on its own has the id job.requestId gives (with no boot text), and names the store. events: after that many steps, 'approve' keeps the owner's yes (a file, valid until the card ends, for that store only) at that store; 'stop' checks a signed stop file there, against the event's own 'card' when it has one, else the card, and stops that one card at the store.",
            "The first stop is a stranger's: they signed a card of their own that names device A, and a stop for it. It checks out, and stops only the stranger's card, so device A goes on: its next ask files a request and the owner's yes lets it go.",
            "end: what each counter holds at the end.",
            "Made by the Rust core: cargo test --lib write_the_edge_vector -- --ignored."
        ],
        "hub": HUB, "alone": [DEV_A, DEV_B], "other": OTHER,
        "card": card, "steps": steps, "events": events, "end": end,
    });
    // Keep the post-quantum part, which write_the_post_quantum_cases writes.
    let mut vector = vector;
    if let Some(pq) = std::fs::read_to_string(edge_path())
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|old| old.get("postQuantum").cloned())
    {
        vector["postQuantum"] = pq;
    }
    std::fs::write(
        edge_path(),
        serde_json::to_string_pretty(&vector).unwrap() + "\n",
    )
    .unwrap();
}

/// The edge vector, played on the in-memory counter.
#[test]
fn the_edge_vector_plays_on_the_counter() {
    let v: Value = serde_json::from_slice(&std::fs::read(edge_path()).unwrap()).unwrap();
    let card = &v["card"];
    let mut counters: std::collections::BTreeMap<String, Counter> =
        std::collections::BTreeMap::new();
    for (i, step) in v["steps"].as_array().unwrap().iter().enumerate() {
        for event in v["events"].as_array().unwrap() {
            if event["after"] != json!(i) {
                continue;
            }
            let store = event["store"].as_str().unwrap();
            let counter = counters
                .entry(store.into())
                .or_insert_with(|| Counter::new(store, "").unwrap());
            let now = event["now"].as_str().unwrap();
            match event["kind"].as_str().unwrap() {
                "approve" => counter
                    .approve(event["n"].as_u64().unwrap(), &event["approval"], card, now)
                    .unwrap(),
                "stop" => {
                    let for_card = event.get("card").unwrap_or(card);
                    counter.stop_with(&event["stop"], for_card, now).unwrap()
                }
                other => panic!("unknown event {other}"),
            }
        }
        let store = step["store"].as_str().unwrap();
        let checked = check(&step["credential"], None, &step["call"], Some(store)).unwrap();
        assert_eq!(checked, step["check"], "step {i}: {}", step["what"]);
        let counter = counters
            .entry(store.into())
            .or_insert_with(|| Counter::new(store, "").unwrap());
        let taken = if checked.get("refusal").is_some() {
            json!({"answer": "unavailable"})
        } else if checked["kind"] == "free" {
            counter.free(&checked)
        } else {
            counter
                .take(
                    &checked,
                    &step["call"]["arguments"],
                    step["now"].as_str().unwrap(),
                )
                .unwrap()
        };
        assert_eq!(taken, step["taken"], "step {i}: {}", step["what"]);
        assert_eq!(
            answer(&checked, &taken).unwrap(),
            step["answer"],
            "step {i}"
        );
    }
    for (store, end) in v["end"].as_object().unwrap() {
        assert_eq!(&counters[store].read(), end, "{store}");
    }
}

#[test]
fn a_strangers_stop_for_a_card_of_their_own_stops_only_that_card() {
    let (owner, agent, stranger) = (who(1), who(2), who(3));
    let card = edge_card(&owner, &agent);
    // The stranger signs a card that names device A, and a stop for it.
    let theirs = edge_card(&stranger, &agent);
    let their_stop =
        crate::job_approval::stop_build_json(&json!({"card": theirs, "seed": seed_hex(&stranger)}))
            .unwrap()["stop"]
            .clone();
    let mut a = Counter::new(DEV_A, "").unwrap();
    a.stop_with(&their_stop, &theirs, NOW).unwrap();
    // The owner's card goes on at device A, free and counted lines alike.
    assert_eq!(
        run(&mut a, &card, &agent, "run_tests", &json!({}))["allowed"],
        true
    );
    let out = run(
        &mut a,
        &card,
        &agent,
        "crm_lookup",
        &json!({"customer_id": "C1"}),
    );
    assert_eq!(out["allowed"], true, "{out}");
    assert_eq!(a.read()["stopped"], false);
    // Their own card is stopped there.
    assert_eq!(
        run(&mut a, &theirs, &agent, "run_tests", &json!({}))["code"],
        "job_stopped"
    );
    // The stranger's stop shown with the owner's card does not check out.
    assert!(a.stop_with(&their_stop, &card, NOW).is_err());
    // The owner's own stop ends the owner's card.
    let stop =
        crate::job_approval::stop_build_json(&json!({"card": card, "seed": seed_hex(&owner)}))
            .unwrap()["stop"]
            .clone();
    a.stop_with(&stop, &card, NOW).unwrap();
    assert_eq!(
        run(&mut a, &card, &agent, "run_tests", &json!({}))["code"],
        "job_stopped"
    );
    let digests = a.read()["stoppedCards"].clone();
    assert_eq!(digests.as_array().unwrap().len(), 2);
}

#[test]
fn a_restart_with_a_new_boot_text_makes_an_old_yes_no_yes() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let args = json!({"env": "prod"});
    let mut before = Counter::new(DEV_A, "boot-1").unwrap();
    assert_eq!(
        run(&mut before, &card, &agent, "deploy", &args)["code"],
        "job_ask"
    );
    let request = before.read()["requests"][0].clone();
    let yes = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed_hex(&owner),
    }))
    .unwrap()["approval"]
        .clone();
    before.approve(1, &yes, &card, NOW).unwrap();
    assert_eq!(
        run(&mut before, &card, &agent, "deploy", &args)["allowed"],
        true
    );
    // The device restarts and forgets everything. The same call files request
    // 1 again, under another id, so the yes it already used is no yes.
    let mut after = Counter::new(DEV_A, "boot-2").unwrap();
    assert_eq!(
        run(&mut after, &card, &agent, "deploy", &args)["code"],
        "job_ask"
    );
    let again = after.read()["requests"][0].clone();
    assert_ne!(again["requestId"], request["requestId"]);
    assert!(after.approve(1, &yes, &card, NOW).is_err());
    // With the same boot text the id would repeat: that is what boot is for.
    let digest = crate::job::card_digest(&card).unwrap();
    assert_ne!(
        request_id(&digest, DEV_A, "k", 1, "boot-1"),
        request_id(&digest, DEV_A, "k", 1, "boot-2")
    );
    assert_ne!(
        request_id(&digest, DEV_A, "k", 1, ""),
        request_id(&digest, DEV_A, "k", 1, "boot-1")
    );
}

#[test]
fn a_yes_names_only_a_store_the_card_lists_on_its_own() {
    let (owner, agent) = (who(1), who(2));
    let card = edge_card(&owner, &agent);
    let mut a = Counter::new(DEV_A, "").unwrap();
    run(&mut a, &card, &agent, "deploy", &json!({"env": "prod"}));
    let mut request = a.read()["requests"][0].clone();
    request["store"] = json!(OTHER);
    let built = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed_hex(&owner),
    }));
    let why = built.unwrap_err().to_string();
    assert!(why.contains("does not list"), "{why}");
}
