//! The pace and load permission rules (`pacing.pace.*`, `pacing.loadAuth.*`):
//! Python's answers, and attacks.
//!
//! `VOUCH_PACE_CASES` may name a file of random requests with Python's
//! answers (one JSON object per line: `fn`, `request`, `python`,
//! `stricter`). Every answer must match. Where Python raises, the core must
//! refuse. Where the core refuses and Python answers, the case must be one
//! the file marks as a stricter reading.

#![cfg(feature = "std")]

use std::collections::HashMap;

use serde_json::{json, Value};
use vouch_core::data_integrity::{sign, BuildProofOptions};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::limits::{rules_json, rules_json_text};

fn call(request: &Value) -> Result<Value, String> {
    rules_json(request).map_err(|e| e.to_string())
}

fn ok(request: Value) -> Value {
    call(&request).unwrap_or_else(|e| panic!("{request}: {e}"))
}

fn refused(request: Value) -> String {
    match call(&request) {
        Ok(answer) => panic!("{request} must be refused, got {answer}"),
        Err(e) => e,
    }
}

const NOW: &str = "2026-12-24T12:00:00Z";

/// A holder: a did:key, its seed and its public key in Multikey form.
struct Holder {
    did: String,
    seed: [u8; 32],
    key: String,
}

fn holder(n: u8) -> Holder {
    let seed = [n; 32];
    let kp = Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    Holder {
        did: kp.did_key(),
        seed,
        key: kp.public_multikey(),
    }
}

fn signed(holder: &Holder, unsigned: &Value) -> Value {
    let method = format!("{}#{}", holder.did, holder.key);
    sign(unsigned, &holder.seed, &BuildProofOptions::new(method, NOW)).unwrap()
}

fn endorse(holder: &Holder, record: &Value) -> Value {
    let unsigned = ok(json!({
        "fn": "pacing.pace.endorseEpoch",
        "holder": holder.did,
        "record": record,
        "validFrom": NOW,
    }))["credential"]
        .clone();
    signed(holder, &unsigned)
}

fn epoch(number: i64, rate: f64, from: &str) -> Value {
    ok(json!({
        "fn": "pacing.pace.paceEpoch",
        "epoch": number,
        "paceLambda": rate,
        "effectiveFrom": from,
    }))["record"]
        .clone()
}

fn keys(holders: &[&Holder]) -> Value {
    Value::Object(
        holders
            .iter()
            .map(|h| (h.did.clone(), Value::String(h.key.clone())))
            .collect(),
    )
}

fn policy(holders: &[&Holder], minimum: usize) -> Value {
    json!({ "holders": holders.iter().map(|h| h.did.clone()).collect::<Vec<_>>(), "minimum": minimum })
}

fn verify(record: &Value, endorsements: Vec<Value>, holders: &[&Holder], minimum: usize) -> Value {
    ok(json!({
        "fn": "pacing.pace.verifyEpoch",
        "record": record,
        "endorsements": endorsements,
        "policy": policy(holders, minimum),
        "holderPublicKeys": keys(holders),
    }))["reasons"]
        .clone()
}

// ---------------------------------------------------------------------------
// A quorum must sign the exact record
// ---------------------------------------------------------------------------

#[test]
fn a_quorum_of_distinct_holders_puts_an_epoch_in_force() {
    let (a, b, c) = (holder(1), holder(2), holder(3));
    let record = epoch(5, 0.001, "2026-12-01T00:00:00Z");
    let reasons = verify(
        &record,
        vec![endorse(&a, &record), endorse(&b, &record)],
        &[&a, &b, &c],
        2,
    );
    assert_eq!(reasons, json!([]));
    let reasons = verify(&record, vec![endorse(&a, &record)], &[&a, &b, &c], 2);
    assert_eq!(reasons, json!(["quorum_not_met"]));
}

#[test]
fn a_changed_record_or_signature_does_not_count() {
    let (a, b) = (holder(1), holder(2));
    let record = epoch(5, 0.001, "2026-12-01T00:00:00Z");
    let endorsements = vec![endorse(&a, &record), endorse(&b, &record)];

    // The rate is changed after the holders signed: the digest no longer
    // matches.
    let mut slower = record.clone();
    slower["paceLambda"] = json!(0.0);
    let reasons = verify(&slower, endorsements.clone(), &[&a, &b], 2);
    assert_eq!(
        reasons,
        json!([
            "epoch_digest_mismatch",
            "epoch_digest_mismatch",
            "quorum_not_met"
        ])
    );

    // One signature changed.
    let mut forged = endorsements.clone();
    let value = forged[0]["proof"]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let last = if value.ends_with('A') { "B" } else { "A" };
    forged[0]["proof"]["proofValue"] = json!(format!("{}{last}", &value[..value.len() - 1]));
    assert_eq!(
        verify(&record, forged, &[&a, &b], 2),
        json!(["invalid_endorsement", "quorum_not_met"])
    );

    // The subject changed after signing.
    let mut changed = endorsements.clone();
    changed[1]["credentialSubject"]["epoch"] = json!(6);
    assert_eq!(
        verify(&record, changed, &[&a, &b], 2),
        json!(["invalid_endorsement", "quorum_not_met"])
    );
}

#[test]
fn the_wrong_key_a_stranger_and_one_holder_twice_do_not_count() {
    let (a, b, stranger) = (holder(1), holder(2), holder(9));
    let record = epoch(2, 0.01, "2026-12-01T00:00:00Z");

    // a's key listed under b's name.
    let swapped = json!({ a.did.clone(): a.key.clone(), b.did.clone(): a.key.clone() });
    let reasons = ok(json!({
        "fn": "pacing.pace.verifyEpoch",
        "record": record,
        "endorsements": [endorse(&a, &record), endorse(&b, &record)],
        "policy": policy(&[&a, &b], 2),
        "holderPublicKeys": swapped,
    }))["reasons"]
        .clone();
    assert_eq!(reasons, json!(["invalid_endorsement", "quorum_not_met"]));

    let reasons = verify(
        &record,
        vec![endorse(&a, &record), endorse(&stranger, &record)],
        &[&a, &b],
        2,
    );
    assert_eq!(reasons, json!(["not_a_holder", "quorum_not_met"]));

    let one = endorse(&a, &record);
    let reasons = verify(&record, vec![one.clone(), one], &[&a, &b], 2);
    assert_eq!(reasons, json!(["duplicate_holder", "quorum_not_met"]));

    // A key that is missing or cannot be read verifies nothing.
    let reasons = ok(json!({
        "fn": "pacing.pace.verifyEpoch",
        "record": record,
        "endorsements": [endorse(&a, &record)],
        "policy": policy(&[&a], 1),
        "holderPublicKeys": { a.did.clone(): "zNotAKey" },
    }))["reasons"]
        .clone();
    assert_eq!(reasons, json!(["invalid_endorsement", "quorum_not_met"]));
}

#[test]
fn an_old_endorsement_cannot_be_replayed_on_a_new_epoch() {
    let (a, b) = (holder(1), holder(2));
    let old = epoch(4, 0.01, "2026-11-01T00:00:00Z");
    let new = epoch(5, 0.0, "2026-12-01T00:00:00Z");
    let reasons = verify(
        &new,
        vec![endorse(&a, &old), endorse(&b, &old)],
        &[&a, &b],
        1,
    );
    assert_eq!(
        reasons,
        json!([
            "epoch_digest_mismatch",
            "epoch_digest_mismatch",
            "quorum_not_met"
        ])
    );
}

#[test]
fn a_malformed_endorsement_is_refused_or_counts_for_nothing() {
    let a = holder(1);
    let record = epoch(1, 0.01, "2026-12-01T00:00:00Z");
    // Python raises on these, so the core refuses the whole call.
    for bad in [json!("text"), json!(5), json!({"credentialSubject": "x"})] {
        refused(json!({
            "fn": "pacing.pace.verifyEpoch",
            "record": record,
            "endorsements": [bad],
            "policy": policy(&[&a], 1),
            "holderPublicKeys": keys(&[&a]),
        }));
    }
    let mut numbered = endorse(&a, &record);
    numbered["type"] = json!(5);
    refused(json!({
        "fn": "pacing.pace.verifyEpoch",
        "record": record,
        "endorsements": [numbered],
        "policy": policy(&[&a], 1),
        "holderPublicKeys": keys(&[&a]),
    }));
    // A proof that carries another context does not verify.
    let mut other = endorse(&a, &record);
    other["proof"]["@context"] = json!(["https://example.com/other"]);
    assert_eq!(
        verify(&record, vec![other], &[&a], 1),
        json!(["invalid_endorsement", "quorum_not_met"])
    );
}

#[test]
fn a_bad_quorum_is_refused() {
    let a = holder(1);
    for bad in [
        json!({"holders": [a.did], "minimum": 0}),
        json!({"holders": [a.did], "minimum": 2}),
        json!({"holders": [a.did, a.did], "minimum": 1}),
        json!({"holders": [a.did], "minimum": 1.5}),
        json!({"holders": [a.did], "minimum": 1, "extra": 1}),
        json!({"holders": "x", "minimum": 1}),
    ] {
        let mut request = bad.clone();
        request["fn"] = json!("pacing.pace.quorumPolicy");
        refused(request);
    }
}

// ---------------------------------------------------------------------------
// Choosing the epoch in force
// ---------------------------------------------------------------------------

fn select(records: Value, at: &str, last: Value) -> Value {
    ok(json!({
        "fn": "pacing.pace.selectEpoch",
        "records": records,
        "at": at,
        "lastAccepted": last,
    }))["record"]
        .clone()
}

#[test]
fn an_older_or_slower_epoch_never_replaces_the_accepted_one() {
    let fast = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    let older = epoch(4, 0.0, "2026-12-02T00:00:00Z");
    assert_eq!(select(json!([older]), NOW, fast.clone()), fast);
    // The same number with a slower rate: the faster one stays.
    let same_slower = epoch(5, 0.0, "2026-12-01T00:00:00Z");
    assert_eq!(select(json!([same_slower]), NOW, fast.clone()), fast);
    // The clock set back before the accepted epoch began drops nothing.
    assert_eq!(
        select(json!([]), "2026-01-01T00:00:00Z", fast.clone()),
        fast
    );
    // A higher number replaces it once it has begun.
    let higher = epoch(6, 0.02, "2026-12-20T00:00:00Z");
    assert_eq!(select(json!([higher]), NOW, fast.clone()), higher);
    assert_eq!(
        select(json!([higher]), "2026-12-19T00:00:00Z", fast.clone()),
        fast
    );
}

#[test]
fn ties_are_settled_the_same_in_any_order() {
    let mut one = epoch(3, 0.01, "2026-12-01T00:00:00Z");
    one["classOverrides"] = json!({"irreversible": 0.5});
    one["scope"] = json!(["a"]);
    let mut two = epoch(3, 0.02, "2026-12-01T00:00:00Z");
    two["classOverrides"] = json!({"routine": 0.001});
    two["scope"] = json!(["b"]);
    let forward = select(json!([one, two]), NOW, Value::Null);
    let backward = select(json!([two, one]), NOW, Value::Null);
    assert_eq!(forward, backward);
    assert_eq!(forward["paceLambda"], json!(0.02));
    // Per class: the faster of what each record means for it.
    assert_eq!(
        forward["classOverrides"],
        json!({"irreversible": 0.5, "routine": 0.01})
    );
    assert_eq!(forward["scope"], json!(["a", "b"]));
}

#[test]
fn a_rate_that_cannot_be_read_stays_on_the_refusing_side() {
    let lambda = |record: &Value, class: &str| {
        call(
            &json!({"fn": "pacing.pace.effectiveLambda", "record": record, "consequenceClass": class}),
        )
    };
    let mut unreadable = epoch(5, 0.0, "2026-12-01T00:00:00Z");
    unreadable["paceLambda"] = json!("fast");
    let slow = epoch(5, 1e-9, "2026-12-01T00:00:00Z");
    for records in [json!([unreadable, slow]), json!([slow, unreadable])] {
        let chosen = select(records, NOW, Value::Null);
        assert_eq!(chosen["paceLambda"], json!("fast"));
        assert!(lambda(&chosen, "routine").is_err());
    }
    // An unreadable rate for one class keeps that class refused.
    let mut odd = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    odd["classOverrides"] = json!({"irreversible": true});
    for records in [json!([odd, slow]), json!([slow, odd])] {
        let chosen = select(records, NOW, Value::Null);
        assert_eq!(chosen["classOverrides"]["irreversible"], json!(true));
        assert!(lambda(&chosen, "irreversible").is_err());
        assert_eq!(lambda(&chosen, "routine").unwrap()["lambda"], json!(0.01));
    }
    // A record with no rate at all never stands for the group.
    let mut bare = epoch(5, 0.0, "2026-12-01T00:00:00Z");
    bare.as_object_mut().unwrap().remove("paceLambda");
    let chosen = select(json!([bare, slow]), NOW, Value::Null);
    assert_eq!(chosen["paceLambda"], Value::Null);
    assert!(lambda(&chosen, "routine").is_err());
}

#[test]
fn three_records_with_one_number_join_the_same_in_any_order() {
    let mut one = epoch(4, 0.01, "2026-12-01T00:00:00Z");
    one["classOverrides"] = json!({"irreversible": 0.5});
    let mut two = epoch(4, 0.03, "2026-12-01T00:00:00Z");
    two["classOverrides"] = json!({"routine": 0.001});
    let three = epoch(4, 0.02, "2026-12-01T00:00:00Z");
    let orders = [
        json!([one, two, three]),
        json!([one, three, two]),
        json!([two, one, three]),
        json!([two, three, one]),
        json!([three, one, two]),
        json!([three, two, one]),
    ];
    let first = select(orders[0].clone(), NOW, Value::Null);
    for order in orders {
        assert_eq!(select(order, NOW, Value::Null), first);
    }
    // Per class, the fastest of what each record means for it.
    assert_eq!(first["paceLambda"], json!(0.03));
    assert_eq!(
        first["classOverrides"],
        json!({"irreversible": 0.5, "routine": 0.02})
    );
}

#[test]
fn only_null_means_no_pace_was_saved() {
    let slow = epoch(3, 0.0, "2026-01-01T00:00:00Z");
    for last in [
        json!({}),
        json!([]),
        json!(""),
        json!(0),
        json!(false),
        json!(0.0),
    ] {
        let request = json!({"fn": "pacing.pace.selectEpoch", "records": [slow], "at": NOW, "lastAccepted": last});
        refused(request);
    }
    assert_eq!(select(json!([slow]), NOW, Value::Null), slow);
}

#[test]
fn an_epoch_number_too_large_to_read_is_refused_not_guessed() {
    let mut big = epoch(1, 0.01, "2026-12-01T00:00:00Z");
    big["epoch"] = serde_json::from_str("100000000000000000000000").unwrap();
    refused(json!({"fn": "pacing.pace.selectEpoch", "records": [big], "at": NOW}));
    // A float epoch is not a number of an epoch, as in Python.
    let mut float = epoch(1, 0.01, "2026-12-01T00:00:00Z");
    float["epoch"] = json!(2.0);
    assert_eq!(select(json!([float]), NOW, Value::Null), Value::Null);
    refused(
        json!({"fn": "pacing.pace.selectEpoch", "records": [], "at": NOW, "lastAccepted": {"epoch": 2.0}}),
    );
}

// ---------------------------------------------------------------------------
// Fading
// ---------------------------------------------------------------------------

fn standing(anchored: &str, initial: f64, rate: f64, at: &str) -> f64 {
    ok(json!({
        "fn": "pacing.pace.effectiveStanding",
        "anchoredAt": anchored,
        "initialStanding": initial,
        "paceLambda": rate,
        "at": at,
    }))["standing"]
        .as_f64()
        .unwrap()
}

#[test]
fn standing_fades_from_the_anchor_and_is_zero_before_it() {
    let anchor = "2026-12-24T00:00:00Z";
    assert_eq!(
        standing(anchor, 1.0, 0.001, "2026-12-23T23:59:59.999999Z"),
        0.0
    );
    assert_eq!(standing(anchor, 0.8, 0.001, anchor), 0.8);
    assert_eq!(standing(anchor, 0.8, 0.0, "2030-01-01T00:00:00Z"), 0.8);
    let later = standing(anchor, 1.0, 0.001, "2026-12-24T00:16:40Z");
    assert!((later - (-1.0f64).exp()).abs() < 1e-15, "{later}");
    // Digits past the sixth after the point are dropped, as Python's
    // datetime drops them.
    assert_eq!(
        standing(anchor, 1.0, 0.5, "2026-12-24T00:00:00.0000009Z"),
        1.0
    );
    refused(
        json!({"fn": "pacing.pace.effectiveStanding", "anchoredAt": anchor, "initialStanding": -1, "paceLambda": 0.1, "at": NOW}),
    );
    refused(
        json!({"fn": "pacing.pace.effectiveStanding", "anchoredAt": anchor, "initialStanding": 1, "paceLambda": -0.1, "at": NOW}),
    );
    refused(
        json!({"fn": "pacing.pace.effectiveStanding", "anchoredAt": anchor, "initialStanding": true, "paceLambda": 0.1, "at": NOW}),
    );
}

/// Standing is the nearest double to the true value, worked out with
/// Python's `decimal` at 80 digits. Every language that calls the core gets
/// these same bits, so a threshold set on this exact value says yes.
#[test]
fn standing_is_the_nearest_double() {
    let anchor = "2026-01-01T00:00:00Z";
    for (rate, at, want) in [
        (
            9.132089787394511e-06,
            "2026-03-17T17:54:33.202097Z",
            1.1079323440101831e-26,
        ),
        (
            8.348035230481737e-05,
            "2026-01-11T01:50:36.507312Z",
            2.7228540573096866e-32,
        ),
    ] {
        let got = standing(anchor, 1.0, rate, at);
        assert_eq!(got.to_bits(), f64::to_bits(want), "{got:e} {want:e}");
        let permits = ok(json!({
            "fn": "pacing.pace.permits",
            "consequenceClass": "routine",
            "standing": got,
            "thresholds": {"routine": want},
        }));
        assert_eq!(permits["permits"], json!(true));
    }
}

#[test]
fn silence_makes_the_rate_faster_never_slower() {
    let record = epoch(1, 0.001, "2026-12-01T00:00:00Z");
    let rate = |extra: Value| {
        let mut request = json!({"fn": "pacing.pace.effectiveLambda", "record": record});
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        ok(request)["lambda"].as_f64().unwrap()
    };
    assert_eq!(rate(json!({})), 0.001);
    let stale = json!({"maxAgeSeconds": 60, "staleLambda": 0.5, "at": NOW});
    // Never observed: stale.
    assert_eq!(rate(stale.clone()), 0.5);
    let mut fresh = stale.clone();
    fresh["lastObserved"] = json!("2026-12-24T11:59:30Z");
    assert_eq!(rate(fresh), 0.001);
    let mut old = stale.clone();
    old["lastObserved"] = json!("2026-12-24T11:58:59Z");
    assert_eq!(rate(old), 0.5);
    // An observation far in the future is stale too.
    let mut future = stale;
    future["lastObserved"] = json!("2026-12-24T12:01:01Z");
    assert_eq!(rate(future), 0.5);
    // No epoch and nothing to fall back on is an error, never "no fading".
    refused(json!({"fn": "pacing.pace.effectiveLambda"}));
    // A negative fallback rate is refused.
    refused(json!({"fn": "pacing.pace.effectiveLambda", "defaultLambda": -1.0}));
}

#[test]
fn classes_close_from_the_top_down() {
    let classes = |s: f64| {
        ok(json!({"fn": "pacing.pace.permittedClasses", "standing": s}))["classes"].clone()
    };
    assert_eq!(
        classes(1.0),
        json!(["routine", "elevated", "consequential", "irreversible"])
    );
    assert_eq!(
        classes(0.8),
        json!(["routine", "elevated", "consequential"])
    );
    assert_eq!(classes(0.1), json!([]));
    let permits = |c: &str, s: f64| {
        ok(json!({"fn": "pacing.pace.permits", "consequenceClass": c, "standing": s}))["permits"]
            .clone()
    };
    assert_eq!(permits("irreversible", 0.9), json!(true));
    assert_eq!(
        permits("irreversible", 0.899_999_999_999_999_9),
        json!(false)
    );
    refused(json!({"fn": "pacing.pace.permits", "consequenceClass": "unknown", "standing": 1}));
    let half =
        ok(json!({"fn": "pacing.pace.halfLifeSeconds", "paceLambda": 0.001}))["seconds"].clone();
    assert_eq!(half, json!(693.147_180_559_945_2));
    let never =
        ok(json!({"fn": "pacing.pace.halfLifeSeconds", "paceLambda": 0}))["seconds"].clone();
    assert_eq!(never, Value::Null);
}

// ---------------------------------------------------------------------------
// accept: the pace in force, kept in a store
// ---------------------------------------------------------------------------

/// A store in memory, with faults on demand.
#[derive(Default)]
struct Store {
    records: HashMap<String, String>,
    fail_reads: usize,
    fail_swaps: usize,
    lose_races: usize,
}

/// The one loop every limit uses: read, ask again, swap. Every answer comes
/// from the core: `ifFailed` when the store fails, `ifBusy` after 20 swaps
/// that said false.
fn accept(store: &mut Store, request: &Value) -> Value {
    accept_with(store, request, ok)
}

/// The same loop, with each request sent as text, as a wrapper sends it.
fn accept_as_text(store: &mut Store, request: &Value) -> Value {
    accept_with(store, request, |request| {
        rules_json_text(request.to_string()).unwrap_or_else(|e| panic!("{request}: {e}"))
    })
}

fn accept_with(store: &mut Store, request: &Value, run: fn(Value) -> Value) -> Value {
    let mut request = request.clone();
    let mut lost = 0;
    loop {
        let step = run(request.clone());
        let key = step["key"].as_str().unwrap_or_default().to_string();
        match step["next"].as_str().unwrap() {
            "done" => return step["answer"].clone(),
            "read" => {
                assert_eq!(step["ifFailed"]["allowed"], json!(false), "{step}");
                if store.fail_reads > 0 {
                    store.fail_reads -= 1;
                    return step["ifFailed"].clone();
                }
                request["stored"] = json!({ key.clone(): store.records.get(&key) });
            }
            "swap" => {
                assert_eq!(step["keepUntil"], Value::Null);
                assert_eq!(step["ifFailed"]["allowed"], json!(false), "{step}");
                assert_eq!(step["ifBusy"]["allowed"], json!(false), "{step}");
                if lost == 20 {
                    return step["ifBusy"].clone();
                }
                if store.fail_swaps > 0 {
                    store.fail_swaps -= 1;
                    return step["ifFailed"].clone();
                }
                if store.lose_races > 0 {
                    // Someone else wrote first: read again.
                    store.lose_races -= 1;
                    lost += 1;
                    request.as_object_mut().unwrap().remove("stored");
                    continue;
                }
                let old = step["old"].as_str().map(str::to_string);
                if store.records.get(&key).cloned() == old {
                    store
                        .records
                        .insert(key, step["new"].as_str().unwrap().to_string());
                    return step["ifSwapped"].clone();
                }
                lost += 1;
                request.as_object_mut().unwrap().remove("stored");
            }
            other => panic!("unknown next {other}"),
        }
    }
}

/// One candidate, as the JSON text the host received.
fn candidate(record: &Value, endorsements: &[Value]) -> Value {
    json!(json!({"record": record, "endorsements": endorsements}).to_string())
}

/// A request to a keeper, as a wrapper sends it when its caller gave no
/// floor: no `floorEpoch`. A wrapper never fills one in on its own.
fn accept_request(holders: &[&Holder], candidates: Vec<(Value, Vec<Value>)>, at: &str) -> Value {
    json!({
        "fn": "pacing.pace.accept",
        "policy": policy(holders, 2),
        "holderPublicKeys": keys(holders),
        "candidates": candidates
            .iter()
            .map(|(record, endorsements)| candidate(record, endorsements))
            .collect::<Vec<_>>(),
        "at": at,
        "scope": ["frontier"],
    })
}

/// The first request to a keeper that never had a pace: its caller says it
/// is new.
fn first_request(holders: &[&Holder], candidates: Vec<(Value, Vec<Value>)>, at: &str) -> Value {
    let mut request = accept_request(holders, candidates, at);
    request["newKeeper"] = json!(true);
    request
}

#[test]
fn the_accepted_pace_survives_a_restart_and_never_goes_back() {
    let (a, b, c) = (holder(1), holder(2), holder(3));
    let holders = [&a, &b, &c];
    let mut store = Store::default();
    let five = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    let signed_five = vec![endorse(&a, &five), endorse(&c, &five)];

    let answer = accept(
        &mut store,
        &first_request(&holders, vec![(five.clone(), signed_five)], NOW),
    );
    assert_eq!(answer["allowed"], json!(true));
    assert_eq!(answer["changed"], json!(true));
    assert_eq!(answer["pace"], five);
    let key = store.records.keys().next().unwrap().clone();
    assert!(key.starts_with("vouch-limit:pace:"));
    assert!(store.records[&key].contains("\"n\":1,"));

    // A new process, the same store, nothing offered: the pace is still 5.
    let answer = accept(&mut store, &accept_request(&holders, vec![], NOW));
    assert_eq!(
        (answer["pace"].clone(), answer["changed"].clone()),
        (five.clone(), json!(false))
    );

    // An older, slower epoch, even well signed, does not replace it.
    let four = epoch(4, 0.0, "2026-12-10T00:00:00Z");
    let signed_four = vec![endorse(&a, &four), endorse(&b, &four)];
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(four, signed_four)], NOW),
    );
    assert_eq!(
        (answer["pace"].clone(), answer["changed"].clone()),
        (five.clone(), json!(false))
    );

    // The clock set back before epoch 5 began drops nothing.
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![], "2026-01-01T00:00:00Z"),
    );
    assert_eq!(answer["pace"], five);

    // The same number with a slower rate does not slow it down.
    let slower = epoch(5, 0.0, "2026-12-01T00:00:00Z");
    let signed_slower = vec![endorse(&a, &slower), endorse(&b, &slower)];
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(slower, signed_slower)], NOW),
    );
    assert_eq!(answer["pace"]["paceLambda"], json!(0.01));
    assert_eq!(answer["changed"], json!(false));

    // A higher epoch signed by a quorum replaces it, and the count goes up.
    let six = epoch(6, 0.02, "2026-12-20T00:00:00Z");
    let signed_six = vec![endorse(&b, &six), endorse(&c, &six)];
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(six.clone(), signed_six)], NOW),
    );
    assert_eq!(
        (answer["pace"].clone(), answer["changed"].clone()),
        (six, json!(true))
    );
    assert!(store.records[&key].contains("\"n\":2,"));
}

#[test]
fn an_unsigned_or_forged_epoch_is_not_accepted() {
    let (a, b, stranger) = (holder(1), holder(2), holder(9));
    let holders = [&a, &b];
    let mut store = Store::default();
    let fast = epoch(9, 0.0, "2026-12-01T00:00:00Z");
    let answer = accept(
        &mut store,
        &first_request(
            &holders,
            vec![
                (fast.clone(), vec![]),
                (
                    fast.clone(),
                    vec![endorse(&a, &fast), endorse(&stranger, &fast)],
                ),
            ],
            NOW,
        ),
    );
    // No pace is in force, so the answer is no.
    assert_eq!(answer["allowed"], json!(false));
    assert_eq!(answer["reasons"], json!(["no_pace_in_force"]));
    assert_eq!(answer["pace"], Value::Null);
    assert_eq!(
        answer["candidates"],
        json!([["quorum_not_met"], ["not_a_holder", "quorum_not_met"]])
    );
    assert!(store.records.is_empty());
}

#[test]
fn a_pace_for_other_activity_is_not_taken() {
    let (a, b) = (holder(1), holder(2));
    let holders = [&a, &b];
    let with_scope = |number: i64, rate: f64, scope: Value| {
        let mut record = epoch(number, rate, "2026-12-01T00:00:00Z");
        record["scope"] = scope;
        let signed = vec![endorse(&a, &record), endorse(&b, &record)];
        (record, signed)
    };
    // The keeper keeps the pace of "frontier" work.
    let mut store = Store::default();
    let (four, signed_four) = with_scope(4, 0.5, json!(["frontier"]));
    let answer = accept(
        &mut store,
        &first_request(&holders, vec![(four.clone(), signed_four)], NOW),
    );
    assert_eq!(answer["pace"], four);
    // A higher epoch for other activity, even well signed, does not replace
    // it.
    let (other, signed_other) = with_scope(5, 0.0, json!(["inference"]));
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(other, signed_other)], NOW),
    );
    assert_eq!(answer["pace"], four);
    assert_eq!(answer["changed"], json!(false));
    assert_eq!(answer["candidates"], json!([["scope_mismatch"]]));
    // One that governs this activity among others, or all activity, does.
    let (wider, signed_wider) = with_scope(5, 0.6, json!(["frontier", "inference"]));
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(wider.clone(), signed_wider)], NOW),
    );
    assert_eq!(answer["pace"], wider);
    let (all, signed_all) = with_scope(6, 0.7, json!([]));
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(all.clone(), signed_all)], NOW),
    );
    assert_eq!(answer["pace"], all);
    // A keeper of all activity takes only a pace for all activity.
    let mut everything = Store::default();
    let mut request = first_request(&holders, vec![], NOW);
    let (narrow, signed_narrow) = with_scope(7, 0.0, json!(["frontier"]));
    request["candidates"] = json!([candidate(&narrow, &signed_narrow)]);
    request["scope"] = json!([]);
    let answer = accept(&mut everything, &request);
    assert_eq!(answer["reasons"], json!(["no_pace_in_force"]));
    assert_eq!(answer["candidates"], json!([["scope_mismatch"]]));

    // A scope written in any shape but a list of names names nothing the
    // keeper can trust, so the record is not taken, however well signed.
    for (number, shape) in [
        (8, json!("frontier")),
        (9, json!("inference")),
        (10, json!({"inference": true})),
        (11, json!(7)),
        (12, json!(["frontier", 7])),
        (13, json!(true)),
    ] {
        let (odd, signed_odd) = with_scope(number, 0.0, shape.clone());
        let answer = accept(
            &mut store,
            &accept_request(&holders, vec![(odd, signed_odd)], NOW),
        );
        assert_eq!(answer["pace"], all, "{shape}");
        assert_eq!(answer["changed"], json!(false), "{shape}");
        assert_eq!(answer["candidates"], json!([["scope_mismatch"]]), "{shape}");
    }
    // A missing or null scope means all activity, and is taken.
    let (null_scope, signed_null) = with_scope(14, 0.8, Value::Null);
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(null_scope.clone(), signed_null)], NOW),
    );
    assert_eq!(answer["pace"], null_scope);
    let mut no_scope = epoch(15, 0.9, "2026-12-01T00:00:00Z");
    no_scope.as_object_mut().unwrap().remove("scope");
    let signed_none = vec![endorse(&a, &no_scope), endorse(&b, &no_scope)];
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(no_scope.clone(), signed_none)], NOW),
    );
    assert_eq!(answer["pace"], no_scope);
}

/// An endorsement of any record, also one the endorse rule would not take.
fn endorse_any(holder: &Holder, record: &Value) -> Value {
    let digest = ok(json!({"fn": "pacing.pace.epochDigest", "record": record}))["digest"].clone();
    let mut unsigned = ok(json!({
        "fn": "pacing.pace.endorseEpoch",
        "holder": holder.did,
        "record": epoch(0, 0.0, "2026-12-01T00:00:00Z"),
        "validFrom": NOW,
    }))["credential"]
        .clone();
    unsigned["credentialSubject"]["id"] = digest;
    unsigned["credentialSubject"]["epoch"] = record["epoch"].clone();
    signed(holder, &unsigned)
}

#[test]
fn one_candidate_that_cannot_be_read_never_stops_another() {
    let (a, b, c) = (holder(1), holder(2), holder(3));
    let holders = [&a, &b, &c];
    let five = epoch(5, 0.001, "2026-12-01T00:00:00Z");
    let nine = epoch(9, 0.5, "2026-12-10T00:00:00Z");
    let good = candidate(&nine, &[endorse(&a, &nine), endorse(&b, &nine)]);
    let one = epoch(1, 0.0, "2026-12-01T00:00:00Z");
    let mut huge = epoch(1, 0.0, "2026-12-01T00:00:00Z");
    huge["epoch"] = json!(1e19);
    let deep = |inner: &str| format!("{}{inner}{}", "[".repeat(126), "]".repeat(126));
    let one_text = one.to_string();
    let raw = [
        // A statement, or an endorsement, nested 126 deep: too deep to read.
        format!(
            r#"{{"record": {{"epoch": 10, "effectiveFrom": "{NOW}", "paceLambda": 0, "statement": {}}}, "endorsements": []}}"#,
            deep("1")
        ),
        format!(
            r#"{{"record": {one_text}, "endorsements": [{}]}}"#,
            deep("1")
        ),
        // A name twice in one object.
        r#"{"record": {"epoch": 1, "epoch": 2}, "endorsements": []}"#.to_string(),
        format!(r#"{{"record": {one_text}, "endorsements": [], "endorsements": []}}"#),
        // A number no double can hold, and a whole number past 64 bits.
        format!(r#"{{"record": {one_text}, "endorsements": [1e400]}}"#),
        format!(r#"{{"record": {one_text}, "endorsements": [123456789012345678901234567890]}}"#),
        // A lone surrogate.
        format!(r#"{{"record": {one_text}, "endorsements": ["\ud800"]}}"#),
        // Not JSON at all, or cut short.
        "not json".to_string(),
        r#"{"record": "#.to_string(),
    ];
    let mut junk: Vec<(Value, Value)> = raw
        .iter()
        .map(|text| (json!(text), json!(["malformed_candidate"])))
        .collect();
    // An entry that is not text is never read.
    junk.push((
        json!({"record": nine, "endorsements": [endorse(&a, &nine), endorse(&b, &nine)]}),
        json!(["malformed_candidate"]),
    ));
    junk.push((json!(5), json!(["malformed_candidate"])));
    junk.push((Value::Null, json!(["malformed_candidate"])));
    for (shape, reasons) in [
        (
            json!({"record": 5, "endorsements": []}),
            json!(["malformed_candidate"]),
        ),
        (json!("x"), json!(["malformed_candidate"])),
        (json!({"record": one}), json!(["malformed_candidate"])),
        (
            json!({"record": one, "endorsements": 5}),
            json!(["malformed_candidate"]),
        ),
        (
            json!({"record": one, "endorsements": [], "extra": 1}),
            json!(["malformed_candidate"]),
        ),
        (
            json!({"record": {"epoch": 1}, "endorsements": []}),
            json!(["malformed_candidate"]),
        ),
        (
            json!({"record": huge, "endorsements": [endorse_any(&a, &huge), endorse_any(&b, &huge)]}),
            json!(["malformed_candidate"]),
        ),
        (
            json!({"record": one, "endorsements": [5]}),
            json!(["invalid_endorsement", "quorum_not_met"]),
        ),
        (
            json!({"record": one, "endorsements": [{"credentialSubject": 5}]}),
            json!(["invalid_endorsement", "quorum_not_met"]),
        ),
        (
            json!({"record": one, "endorsements": [
                {"type": 5, "credentialSubject": {"holder": a.did}}
            ]}),
            json!(["invalid_endorsement", "quorum_not_met"]),
        ),
    ] {
        junk.push((json!(shape.to_string()), reasons));
    }
    for (bad, reasons) in junk {
        let mut store = Store::default();
        let first = accept(
            &mut store,
            &first_request(
                &holders,
                vec![(five.clone(), vec![endorse(&a, &five), endorse(&c, &five)])],
                NOW,
            ),
        );
        assert_eq!(first["pace"], five);
        // The junk comes first and last, around the good one.
        let mut request = accept_request(&holders, vec![], NOW);
        request["candidates"] = json!([bad.clone(), good.clone(), bad.clone()]);
        let answer = accept_as_text(&mut store, &request);
        assert_eq!(answer["allowed"], json!(true), "{bad}");
        assert_eq!(answer["pace"], nine, "{bad}");
        assert_eq!(answer["changed"], json!(true), "{bad}");
        assert_eq!(answer["candidates"], json!([reasons, [], reasons]), "{bad}");
    }
    // An endorsement that cannot be read is judged alone too: it is named in
    // the candidate's reasons, and the call still answers. As with
    // verifyEpoch, a record is taken only with no reason at all, so the same
    // record offered on its own is taken.
    let mut store = Store::default();
    let mut request = first_request(&holders, vec![], NOW);
    let mixed = json!({"record": nine, "endorsements": [
        {"credentialSubject": 5}, endorse(&a, &nine), 7, endorse(&b, &nine)
    ]});
    request["candidates"] = json!([mixed.to_string(), good]);
    let answer = accept(&mut store, &request);
    assert_eq!(answer["pace"], nine, "{answer}");
    assert_eq!(
        answer["candidates"],
        json!([["invalid_endorsement", "invalid_endorsement"], []])
    );
    // The host's own members are still checked as a whole.
    for (name, value) in [
        ("candidates", json!({})),
        ("policy", json!(5)),
        ("holderPublicKeys", json!([])),
        ("at", json!("soon")),
        ("scope", json!("frontier")),
        ("floorEpoch", json!("1")),
        ("floorEpoch", json!(0)),
        ("newKeeper", json!("true")),
    ] {
        let mut request = accept_request(&holders, vec![], NOW);
        request[name] = value;
        refused(request);
    }
}

#[test]
fn a_proof_no_holder_signed_is_taken_off() {
    let (a, b, c) = (holder(1), holder(2), holder(3));
    let holders = [&a, &b, &c];
    let five = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    let eight = epoch(8, 0.9, "2026-12-10T00:00:00Z");
    let signed_eight = vec![endorse(&a, &eight), endorse(&b, &eight)];
    let mut nested = json!(1);
    for _ in 0..20 {
        nested = json!({ "x": nested });
    }
    for proof in [nested, json!({"note": "added later"})] {
        let mut store = Store::default();
        accept(
            &mut store,
            &first_request(
                &holders,
                vec![(five.clone(), vec![endorse(&a, &five), endorse(&c, &five)])],
                NOW,
            ),
        );
        // The same record with a proof added: the holders' endorsements
        // still name it, since they sign it without its proof.
        let mut copy = eight.clone();
        copy["proof"] = proof.clone();
        for offered in [
            vec![
                (eight.clone(), signed_eight.clone()),
                (copy.clone(), signed_eight.clone()),
            ],
            vec![(copy.clone(), signed_eight.clone())],
        ] {
            let mut store = Store {
                records: store.records.clone(),
                ..Store::default()
            };
            let answer = accept(&mut store, &accept_request(&holders, offered, NOW));
            assert_eq!(answer["allowed"], json!(true), "{proof}: {answer}");
            assert_eq!(answer["pace"], eight, "{proof}");
            assert_eq!(answer["storedPace"], eight, "{proof}");
            let text = store.records.values().next().unwrap();
            assert!(!text.contains("proof"), "{proof}: {text}");
        }
    }
}

#[test]
fn a_pace_whose_rate_cannot_be_read_is_never_stored() {
    let (a, b) = (holder(1), holder(2));
    let holders = [&a, &b];
    let signed_pair = |record: &Value| {
        (
            record.clone(),
            vec![endorse(&a, record), endorse(&b, record)],
        )
    };
    let four = epoch(4, 0.01, "2026-12-01T00:00:00Z");

    // Two records of epoch 5, one with a rate nobody can read: the strictest
    // rate is unknown, so the joined pace has none.
    let mut fast = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    fast["statement"] = json!("one");
    let mut unreadable = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    unreadable["paceLambda"] = json!("fast");
    // One record with no rate at all.
    let mut no_rate = epoch(6, 0.01, "2026-12-01T00:00:00Z");
    no_rate.as_object_mut().unwrap().remove("paceLambda");
    // One with a class rate nobody can read, and one with rates by class
    // in a shape that is not an object.
    let mut bad_class = epoch(7, 0.01, "2026-12-01T00:00:00Z");
    bad_class["classOverrides"] = json!({"irreversible": "fast"});
    let mut odd_classes = epoch(8, 0.01, "2026-12-01T00:00:00Z");
    odd_classes["classOverrides"] = json!([0.5]);

    for offered in [
        vec![signed_pair(&fast), signed_pair(&unreadable)],
        vec![signed_pair(&unreadable), signed_pair(&fast)],
        vec![signed_pair(&no_rate)],
        vec![signed_pair(&bad_class)],
        vec![signed_pair(&odd_classes)],
    ] {
        let mut store = Store::default();
        accept(
            &mut store,
            &first_request(&holders, vec![signed_pair(&four)], NOW),
        );
        let before = store.records.clone();
        let answer = accept(&mut store, &accept_request(&holders, offered, NOW));
        assert_eq!(answer["allowed"], json!(false), "{answer}");
        assert_eq!(answer["reasons"], json!(["invalid_pace_rate"]));
        assert_eq!(answer["pace"], Value::Null);
        assert_eq!(store.records, before);
    }
    // A record with rates that read, and a null for no rates by class, is
    // stored.
    let mut plain = epoch(9, 0.02, "2026-12-01T00:00:00Z");
    plain["classOverrides"] = Value::Null;
    let mut store = Store::default();
    let answer = accept(
        &mut store,
        &first_request(&holders, vec![signed_pair(&plain)], NOW),
    );
    assert_eq!(answer["pace"], plain);
}

#[test]
fn a_new_quorum_starts_where_the_old_one_stopped() {
    let (h0, h1, h2, h3) = (holder(1), holder(2), holder(3), holder(4));
    let three = epoch(3, 0.0, "2026-12-01T00:00:00Z");
    let nine = epoch(9, 0.01, "2026-12-10T00:00:00Z");
    let signed_three = vec![endorse(&h0, &three), endorse(&h1, &three)];
    let signed_nine = vec![endorse(&h0, &nine), endorse(&h1, &nine)];
    let mut store = Store::default();
    let old = [&h0, &h1, &h2];
    accept(
        &mut store,
        &first_request(&old, vec![(three.clone(), signed_three.clone())], NOW),
    );
    let answer = accept(
        &mut store,
        &accept_request(&old, vec![(nine.clone(), signed_nine.clone())], NOW),
    );
    assert_eq!(answer["pace"], nine);

    // The quorum changes: h3 takes the place of h2. The caller passes the
    // epoch the old keeper last accepted, so the old, slower epoch 3 is not
    // taken again.
    let new = [&h0, &h1, &h3];
    let mut request = accept_request(&new, vec![(three, signed_three)], NOW);
    request["floorEpoch"] = json!(9);
    let answer = accept(&mut store, &request);
    assert_eq!(answer["reasons"], json!(["no_pace_in_force"]));
    // Epoch 9 itself, signed by holders still in the quorum, carries on.
    let mut request = accept_request(&new, vec![(nine.clone(), signed_nine)], NOW);
    request["floorEpoch"] = json!(9);
    assert_eq!(accept(&mut store, &request)["pace"], nine);
}

#[test]
fn a_keeper_that_finds_nothing_stored_needs_a_floor() {
    let (h0, h1, h2, h3) = (holder(1), holder(2), holder(3), holder(4));
    let three = epoch(3, 0.01, "2026-12-01T00:00:00Z");
    let five = epoch(5, 0.5, "2026-12-10T00:00:00Z");
    let all = [&h0, &h1, &h2];
    let signed_three: Vec<Value> = all.iter().map(|h| endorse(h, &three)).collect();
    let signed_five = vec![endorse(&h0, &five), endorse(&h1, &five)];
    let mut store = Store::default();
    let answer = accept(
        &mut store,
        &first_request(&all, vec![(five.clone(), signed_five)], NOW),
    );
    assert_eq!(answer["pace"], five);

    // The same keeper offered the older, slower epoch 3 keeps epoch 5.
    let answer = accept(
        &mut store,
        &accept_request(&all, vec![(three.clone(), signed_three.clone())], NOW),
    );
    assert_eq!(answer["pace"], five);

    // Each change that moves the key finds nothing stored. With no floor
    // the answer is no, and nothing is written.
    let without_floor = |holders: &[&Holder], minimum: usize, scope: Value| {
        let mut request = accept_request(holders, vec![(three.clone(), signed_three.clone())], NOW);
        request["policy"] = policy(holders, minimum);
        request["scope"] = scope;
        request
    };
    for (name, request) in [
        (
            "a wider scope",
            without_floor(&all, 2, json!(["frontier", "inference"])),
        ),
        ("all activity", without_floor(&all, 2, json!([]))),
        (
            "a higher minimum",
            without_floor(&all, 3, json!(["frontier"])),
        ),
        (
            "a holder replaced",
            without_floor(&[&h0, &h1, &h3], 2, json!(["frontier"])),
        ),
    ] {
        let before = store.records.clone();
        let answer = accept(&mut store, &request);
        assert_eq!(answer["allowed"], json!(false), "{name}");
        assert_eq!(answer["reasons"], json!(["floor_needed"]), "{name}");
        assert_eq!(answer["pace"], Value::Null, "{name}");
        assert_eq!(answer["storedPace"], Value::Null, "{name}");
        assert_eq!(store.records, before, "{name}");
        // A null floor is no floor.
        let mut null_floor = request.clone();
        null_floor["floorEpoch"] = Value::Null;
        assert_eq!(
            accept(&mut store, &null_floor)["reasons"],
            json!(["floor_needed"]),
            "{name}"
        );
        // With the old keeper's epoch as the floor, epoch 3 is not taken.
        let mut floored = request.clone();
        floored["floorEpoch"] = json!(5);
        assert_eq!(
            accept(&mut store, &floored)["reasons"],
            json!(["no_pace_in_force"]),
            "{name}"
        );
        assert_eq!(store.records, before, "{name}");
    }
    // Reordering the holders or naming a class twice keeps the same key, so
    // no floor is needed there.
    let mut same = without_floor(&[&h2, &h0, &h1], 2, json!(["frontier", "frontier"]));
    same["policy"] = policy(&[&h2, &h1, &h0], 2);
    assert_eq!(accept(&mut store, &same)["pace"], five);
    // A keeper that never had a pace says it is new.
    let mut fresh = Store::default();
    let mut first = without_floor(&all, 2, json!(["frontier"]));
    first["newKeeper"] = json!(true);
    assert_eq!(accept(&mut fresh, &first)["pace"], three);
}

#[test]
fn a_floor_nobody_chose_is_refused() {
    let (h0, h1, h2, h3) = (holder(1), holder(2), holder(3), holder(4));
    let three = epoch(3, 0.01, "2026-12-01T00:00:00Z");
    let five = epoch(5, 0.5, "2026-12-10T00:00:00Z");
    let old = [&h0, &h1, &h2];
    let new = [&h0, &h1, &h3];
    let signed_three = vec![endorse(&h0, &three), endorse(&h1, &three)];
    let signed_five = vec![endorse(&h0, &five), endorse(&h1, &five)];
    let mut store = Store::default();
    let answer = accept(
        &mut store,
        &first_request(&old, vec![(five.clone(), signed_five)], NOW),
    );
    assert_eq!(answer["pace"], five);

    // h3 takes the place of h2, so nothing is stored under the new key. A
    // wrapper that fills in 0 (the value every language gives a number
    // nobody set) would let the old, slower epoch 3 back in. 0 and below
    // are never a floor, so that call is refused, and so is every call
    // with such a floor, stored pace or not.
    for floor in [json!(0), json!(-1), json!(-9)] {
        let before = store.records.clone();
        let mut request = accept_request(&new, vec![(three.clone(), signed_three.clone())], NOW);
        request["floorEpoch"] = floor.clone();
        refused(request);
        let mut request = accept_request(&old, vec![], NOW);
        request["floorEpoch"] = floor.clone();
        refused(request);
        assert_eq!(store.records, before, "{floor}");
    }

    // A keeper that never had a pace says so in its own words.
    let mut fresh = Store::default();
    let mut request = accept_request(&new, vec![(three.clone(), signed_three.clone())], NOW);
    request["newKeeper"] = json!(true);
    assert_eq!(accept(&mut fresh, &request)["pace"], three);
    // false or null is not saying so.
    for no in [json!(false), Value::Null] {
        let mut request = accept_request(&new, vec![(three.clone(), signed_three.clone())], NOW);
        request["newKeeper"] = no.clone();
        assert_eq!(
            accept(&mut Store::default(), &request)["reasons"],
            json!(["floor_needed"]),
            "{no}"
        );
    }
    // Both at once, or anything but true or false, is refused.
    for (floor, new_keeper) in [
        (json!(5), json!(true)),
        (Value::Null, json!("yes")),
        (Value::Null, json!(1)),
    ] {
        let mut request = accept_request(&new, vec![], NOW);
        request["floorEpoch"] = floor;
        request["newKeeper"] = new_keeper;
        refused(request);
    }
    // Where a pace is stored, it stays the floor: a keeper that calls itself
    // new still never goes back to epoch 3.
    let mut request = accept_request(&old, vec![(three, signed_three)], NOW);
    request["newKeeper"] = json!(true);
    assert_eq!(accept(&mut store, &request)["pace"], five);
}

#[test]
fn a_refusal_gives_back_the_stored_pace() {
    let (a, b) = (holder(1), holder(2));
    let holders = [&a, &b];
    let five = epoch(5, 0.5, "2026-12-01T00:00:00Z");
    let mut store = Store::default();
    let answer = accept(
        &mut store,
        &first_request(
            &holders,
            vec![(five.clone(), vec![endorse(&a, &five), endorse(&b, &five)])],
            NOW,
        ),
    );
    assert_eq!(answer["storedPace"], five);

    // Epoch 5 again, with a rate nobody can read: refused, and the stored
    // pace is given back so the caller keeps it.
    let mut unreadable = five.clone();
    unreadable["paceLambda"] = json!("fast");
    unreadable["statement"] = json!("two");
    let signed = vec![endorse_any(&a, &unreadable), endorse_any(&b, &unreadable)];
    let answer = accept(
        &mut store,
        &accept_request(&holders, vec![(unreadable, signed)], NOW),
    );
    assert_eq!(answer["reasons"], json!(["invalid_pace_rate"]), "{answer}");
    assert_eq!(answer["pace"], Value::Null);
    assert_eq!(answer["storedPace"], five);

    // A floor above the stored epoch: no pace in force, the stored one given
    // back.
    let mut request = accept_request(&holders, vec![], NOW);
    request["floorEpoch"] = json!(9);
    let answer = accept(&mut store, &request);
    assert_eq!(answer["reasons"], json!(["no_pace_in_force"]));
    assert_eq!(answer["storedPace"], five);

    // A store that fails on the swap: the pace that was read is given back.
    let six = epoch(6, 0.6, "2026-12-01T00:00:00Z");
    store.fail_swaps = 1;
    let answer = accept(
        &mut store,
        &accept_request(
            &holders,
            vec![(six.clone(), vec![endorse(&a, &six), endorse(&b, &six)])],
            NOW,
        ),
    );
    assert_eq!(answer["reasons"], json!(["limit_store_unavailable"]));
    assert_eq!(answer["storedPace"], five);
    // A store that fails on the read: nothing is known.
    store.fail_reads = 1;
    let answer = accept(&mut store, &accept_request(&holders, vec![], NOW));
    assert_eq!(answer["reasons"], json!(["limit_store_unavailable"]));
    assert_eq!(answer["storedPace"], Value::Null);
}

#[test]
fn a_store_that_fails_or_holds_a_strange_record_refuses() {
    let (a, b) = (holder(1), holder(2));
    let holders = [&a, &b];
    let five = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    let request = first_request(
        &holders,
        vec![(five.clone(), vec![endorse(&a, &five), endorse(&b, &five)])],
        NOW,
    );

    for mut failing in [
        Store {
            fail_swaps: 1,
            ..Store::default()
        },
        Store {
            fail_reads: 1,
            ..Store::default()
        },
    ] {
        let answer = accept(&mut failing, &request);
        assert_eq!(answer["allowed"], json!(false));
        assert_eq!(answer["reasons"], json!(["limit_store_unavailable"]));
        assert_eq!(answer["pace"], Value::Null);
        assert!(failing.records.is_empty());
    }
    // A store that gives something other than text.
    let key = ok(request.clone())["key"].as_str().unwrap().to_string();
    let mut not_text = request.clone();
    not_text["stored"] = json!({ key.clone(): 5 });
    assert_eq!(
        ok(not_text)["answer"]["reasons"],
        json!(["limit_record_unreadable"])
    );

    // Lost races are worked out again on what is there now.
    let mut racing = Store {
        lose_races: 3,
        ..Store::default()
    };
    assert_eq!(accept(&mut racing, &request)["pace"], five);
    let mut busy = Store {
        lose_races: 50,
        ..Store::default()
    };
    assert_eq!(
        accept(&mut busy, &request)["reasons"],
        json!(["limit_store_busy"])
    );

    // Find the key, then put strange records under it.
    let mut good = Store::default();
    accept(&mut good, &request);
    let (key, text) = good
        .records
        .iter()
        .next()
        .map(|(k, v)| (k.clone(), v.clone()))
        .unwrap();
    let other_key = text.replace(&key, "vouch-limit:pace:00");
    let mut stored = vec![
        "not json".to_string(),
        text.replace(":1,", ": 1,"),
        text.replace("\"n\":1", "\"n\":1.0"),
        text.replace("\"format\":1", "\"format\":2"),
        other_key,
        text.replace("{\"format\"", "{\"extra\":1,\"format\""),
        "{}".to_string(),
    ];
    stored.push(text.replace("\"epoch\":5", "\"epoch\":\"5\""));
    for bad in stored {
        let mut strange = Store::default();
        strange.records.insert(key.clone(), bad.clone());
        let answer = accept(&mut strange, &request);
        assert_eq!(answer["allowed"], json!(false), "{bad}");
        assert_eq!(
            answer["reasons"],
            json!(["limit_record_unreadable"]),
            "{bad}"
        );
        assert_eq!(
            strange.records[&key], bad,
            "a strange record is never replaced"
        );
    }

    // A stored answer for another key is an error.
    let mut wrong = request.clone();
    wrong["stored"] = json!({"vouch-limit:pace:other": null});
    refused(wrong);
    let mut extra = request.clone();
    extra["stored"] = json!({ key.clone(): null, "x": null });
    refused(extra);
}

#[test]
fn a_record_too_large_to_store_is_refused() {
    let (a, b) = (holder(1), holder(2));
    let holders = [&a, &b];
    let mut big = epoch(5, 0.01, "2026-12-01T00:00:00Z");
    big["statement"] = json!("x".repeat(1_100_000));
    let request = first_request(
        &holders,
        vec![(big.clone(), vec![endorse(&a, &big), endorse(&b, &big)])],
        NOW,
    );
    let mut store = Store::default();
    let answer = accept(&mut store, &request);
    assert_eq!(answer["allowed"], json!(false));
    assert_eq!(answer["reasons"], json!(["no_pace_in_force"]));
    assert_eq!(answer["candidates"], json!([["limit_record_full"]]));
    assert!(store.records.is_empty());

    // A record too large, or nested too deep, to store is judged in its own
    // entry, and never stops a record that can be stored.
    let mut deep = epoch(6, 0.01, "2026-12-01T00:00:00Z");
    let mut nested = json!(1);
    for _ in 0..20 {
        nested = json!({ "x": nested });
    }
    deep["statement"] = nested;
    let four = epoch(4, 0.5, "2026-12-01T00:00:00Z");
    let answer = accept(
        &mut store,
        &first_request(
            &holders,
            vec![
                (big.clone(), vec![endorse(&a, &big), endorse(&b, &big)]),
                (deep.clone(), vec![endorse(&a, &deep), endorse(&b, &deep)]),
                (four.clone(), vec![endorse(&a, &four), endorse(&b, &four)]),
            ],
            NOW,
        ),
    );
    assert_eq!(answer["allowed"], json!(true), "{answer}");
    assert_eq!(answer["pace"], four);
    assert_eq!(
        answer["candidates"],
        json!([["limit_record_full"], ["limit_record_full"], []])
    );

    // A stored text over the limit is not read at all.
    let key = ok(request.clone())["key"].as_str().unwrap().to_string();
    let mut huge = Store::default();
    huge.records.insert(key, " ".repeat(1_048_577));
    assert_eq!(
        accept(&mut huge, &request)["reasons"],
        json!(["limit_record_unreadable"])
    );
}

#[test]
fn values_nested_too_deep_are_refused() {
    let mut deep = json!(1);
    for _ in 0..200 {
        deep = json!({ "a": deep });
    }
    let mut record = epoch(1, 0.01, "2026-12-01T00:00:00Z");
    record["extra"] = deep;
    // Two records with one number are settled by their text, so a record
    // too deep to write is refused there. A digest walks the value without
    // going deeper each step.
    record["classOverrides"] = json!({"irreversible": 0.5});
    let other = epoch(1, 0.02, "2026-12-01T00:00:00Z");
    refused(json!({"fn": "pacing.pace.selectEpoch", "records": [record, other], "at": NOW}));
    ok(json!({"fn": "pacing.pace.epochDigest", "record": record}));
    // Through the text entry, such a request is not even read.
    let text = json!({"fn": "pacing.pace.epochDigest", "record": record}).to_string();
    assert!(vouch_core::limits::rules_json_text(text).is_err());
}

#[test]
fn the_key_names_the_quorum_and_scope_not_the_order() {
    let (a, b) = (holder(1), holder(2));
    let key = |holders: &[&Holder], scope: Value| {
        let mut request = accept_request(holders, vec![], NOW);
        request["scope"] = scope;
        ok(request)["key"].as_str().unwrap().to_string()
    };
    assert_eq!(
        key(&[&a, &b], json!(["x", "y"])),
        key(&[&b, &a], json!(["y", "x", "x"]))
    );
    assert_ne!(key(&[&a, &b], json!(["x"])), key(&[&a, &b], json!(["y"])));
}

// ---------------------------------------------------------------------------
// Load permission
// ---------------------------------------------------------------------------

fn tensors() -> Value {
    json!([{"name": "w", "bytes": "AAEC"}, {"name": "b", "bytes": "AwQF"}])
}

fn authorization(rate: f64, runtimes: Value) -> Value {
    let identifier = ok(json!({"fn": "pacing.loadAuth.identifierFor", "tensors": tensors()}))
        ["identifier"]
        .clone();
    ok(json!({
        "fn": "pacing.loadAuth.loadAuthorization",
        "weightIdentifier": identifier,
        "envelope": {"maxConsequenceClass": "consequential", "rps": 100, "regions": ["eu"]},
        "decayLambda": rate,
        "anchoredAt": "2026-12-24T00:00:00Z",
        "runtimeClasses": runtimes,
    }))["record"]
        .clone()
}

fn endorse_load(holder: &Holder, record: &Value) -> Value {
    let unsigned = ok(json!({
        "fn": "pacing.loadAuth.endorseAuthorization",
        "holder": holder.did,
        "record": record,
        "validFrom": NOW,
    }))["credential"]
        .clone();
    signed(holder, &unsigned)
}

fn check_load(record: &Value, signers: &[&Holder], extra: Value) -> Value {
    let (a, b) = (holder(1), holder(2));
    let mut request = json!({
        "fn": "pacing.loadAuth.checkLoad",
        "record": record,
        "endorsements": signers.iter().map(|h| endorse_load(h, record)).collect::<Vec<_>>(),
        "policy": policy(&[&a, &b], 2),
        "holderPublicKeys": keys(&[&a, &b]),
        "tensors": tensors(),
        "deploymentClass": "elevated",
        "at": NOW,
    });
    for (k, v) in extra.as_object().unwrap() {
        request[k] = v.clone();
    }
    ok(request)
}

#[test]
fn a_load_is_admitted_only_for_the_same_weights_and_a_live_permission() {
    let (a, b) = (holder(1), holder(2));
    let record = authorization(1e-7, json!(["secure"]));
    let yes = check_load(&record, &[&a, &b], json!({"runtimeClass": "secure"}));
    assert_eq!(yes["admitted"], json!(true), "{yes}");
    assert_eq!(
        yes["envelope"]["maxConsequenceClass"],
        json!("consequential")
    );

    let other_weights = check_load(
        &record,
        &[&a, &b],
        json!({"runtimeClass": "secure", "tensors": [{"name": "w", "bytes": "AAED"}]}),
    );
    assert_eq!(
        other_weights["reasons"],
        json!(["weight_identifier_mismatch"])
    );
    assert_eq!(other_weights["admitted"], json!(false));

    let one = check_load(&record, &[&a], json!({"runtimeClass": "secure"}));
    assert_eq!(one["reasons"], json!(["quorum_not_met"]));

    let runtime = check_load(&record, &[&a, &b], json!({"runtimeClass": "edge"}));
    assert_eq!(runtime["reasons"], json!(["runtime_class_not_permitted"]));

    let too_high = check_load(
        &record,
        &[&a, &b],
        json!({"runtimeClass": "secure", "deploymentClass": "irreversible"}),
    );
    assert_eq!(
        too_high["reasons"],
        json!(["deployment_class_not_in_envelope"])
    );

    // A pace epoch can only make the fading faster.
    let paced = check_load(
        &record,
        &[&a, &b],
        json!({"runtimeClass": "secure", "paceLambda": 0.001}),
    );
    assert_eq!(paced["reasons"], json!(["standing_below_class_threshold"]));
    let bad_rate = check_load(
        &record,
        &[&a, &b],
        json!({"runtimeClass": "secure", "paceLambda": true}),
    );
    assert_eq!(bad_rate["reasons"], json!(["invalid_pace_rate"]));

    // Later, the envelope has narrowed.
    let later = check_load(
        &record,
        &[&a, &b],
        json!({"runtimeClass": "secure", "at": "2027-01-24T00:00:00Z"}),
    );
    assert_eq!(later["admitted"], json!(true));
    assert!(later["envelope"]["rps"].as_i64().unwrap() < 100);
}

#[test]
fn a_runtime_list_that_is_not_a_list_admits_no_runtime() {
    let (a, b) = (holder(1), holder(2));
    let record = authorization(1e-6, json!(["secure"]));
    let mut text = record.clone();
    text["runtimeClasses"] = json!(5);
    let answer = check_load(&text, &[&a, &b], json!({"runtimeClass": "secure"}));
    assert_eq!(answer["reasons"], json!(["runtime_class_not_permitted"]));
}

#[test]
fn nothing_is_loaded_before_the_anchor_whatever_the_thresholds() {
    let (a, b) = (holder(1), holder(2));
    let record = authorization(1e-6, json!(["secure"]));
    let zero = json!({"routine": 0, "elevated": 0, "consequential": 0, "irreversible": 0});
    for at in [
        "2026-12-23T23:59:59Z",
        "2026-12-23T23:59:59.999999Z",
        "2026-01-01T00:00:00Z",
    ] {
        let answer = check_load(
            &record,
            &[&a, &b],
            json!({"runtimeClass": "secure", "thresholds": zero, "at": at}),
        );
        assert_eq!(answer["admitted"], json!(false), "{at}");
        assert_eq!(answer["reasons"], json!(["not_yet_anchored"]), "{at}");
        assert_eq!(answer["envelope"], json!({}), "{at}");
        assert_eq!(answer["standing"], json!(0.0), "{at}");
    }
    // At the anchor itself it may load.
    let answer = check_load(
        &record,
        &[&a, &b],
        json!({"runtimeClass": "secure", "thresholds": zero, "at": "2026-12-24T00:00:00Z"}),
    );
    assert_eq!(answer["admitted"], json!(true));
    // A missing quorum is still said before the anchor.
    let answer = check_load(
        &record,
        &[&a],
        json!({"runtimeClass": "secure", "thresholds": zero, "at": "2026-12-23T00:00:00Z"}),
    );
    assert_eq!(
        answer["reasons"],
        json!(["quorum_not_met", "not_yet_anchored"])
    );
}

#[test]
fn an_attenuated_envelope_never_grows() {
    let derived = |d: Value| {
        ok(json!({"fn": "pacing.loadAuth.isAttenuation", "derived": d, "authorized": {"rps": 10, "regions": ["eu"], "maxConsequenceClass": "elevated", "audit": true}}))["attenuation"].clone()
    };
    assert_eq!(derived(json!({"rps": 10, "regions": ["eu"]})), json!(true));
    assert_eq!(derived(json!({"rps": 11})), json!(false));
    assert_eq!(derived(json!({"regions": ["eu", "us"]})), json!(false));
    assert_eq!(
        derived(json!({"maxConsequenceClass": "irreversible"})),
        json!(false)
    );
    assert_eq!(derived(json!({"maxConsequenceClass": null})), json!(true));
    assert_eq!(derived(json!({"new": 1})), json!(false));
    assert_eq!(derived(json!({"audit": false})), json!(false));
    assert_eq!(derived(json!({"audit": 1})), json!(true));
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

#[test]
fn unknown_rules_and_members_are_refused() {
    let e = refused(json!({"fn": "pacing.pace.nope"}));
    assert!(e.contains("pacing.pace.selectEpoch"), "{e}");
    refused(json!({"fn": "pacing.loadAuth.nope"}));
    refused(json!({"fn": "pacing.pace.halfLifeSeconds", "paceLambda": 1, "extra": 1}));
    refused(
        json!({"fn": "pacing.pace.paceEpoch", "epoch": 1, "paceLambda": true, "effectiveFrom": NOW}),
    );
    refused(
        json!({"fn": "pacing.pace.paceEpoch", "epoch": -1, "paceLambda": 0.1, "effectiveFrom": NOW}),
    );
    refused(
        json!({"fn": "pacing.pace.paceEpoch", "epoch": 1, "paceLambda": 0.1, "effectiveFrom": "yesterday"}),
    );
    refused(json!({"fn": "pacing.loadAuth.canonicalTensorDigest", "tensors": []}));
    refused(
        json!({"fn": "pacing.loadAuth.canonicalTensorDigest", "tensors": [{"name": "w", "bytes": "not base64!"}]}),
    );
}

#[test]
fn every_reason_is_listed() {
    let listed = ok(json!({"fn": "limits.reasons"}))["reasons"].clone();
    for reason in [
        "quorum_not_met",
        "invalid_endorsement",
        "epoch_digest_mismatch",
        "weight_identifier_mismatch",
        "invalid_pace_rate",
        "not_yet_anchored",
        "no_pace_in_force",
        "scope_mismatch",
        "malformed_candidate",
        "limit_record_unreadable",
        "limit_store_unavailable",
        "limit_store_busy",
    ] {
        assert!(
            listed.as_array().unwrap().contains(&json!(reason)),
            "{reason}"
        );
    }
}

#[test]
fn a_new_endorsement_gets_its_own_random_id() {
    let a = holder(1);
    let record = epoch(1, 0.0, NOW);
    let request = json!({"fn": "pacing.pace.endorseEpoch", "holder": a.did, "record": record, "validFrom": NOW});
    let one = ok(request.clone())["credential"]["id"].clone();
    let two = ok(request)["credential"]["id"].clone();
    assert_ne!(one, two);
    assert!(one.as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(one.as_str().unwrap().as_bytes()[23], b'4');
}

// ---------------------------------------------------------------------------
// Python's answers
// ---------------------------------------------------------------------------

/// Whether two answers agree. Fading goes through `exp`, where the system
/// library Python uses may differ from the core in the last digit, so a
/// standing may differ by a few parts in 10^15 and what follows from it is
/// not compared digit for digit.
fn same(function: &str, got: &Value, want: &Value) -> bool {
    let close = |a: &Value, b: &Value| match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x == y || (x - y).abs() <= 1e-12 * x.abs().max(y.abs()),
        _ => a == b,
    };
    match function {
        "pacing.pace.effectiveStanding" => close(&got["standing"], &want["standing"]),
        "pacing.loadAuth.checkLoad" => {
            if got["admitted"] != want["admitted"] || got["reasons"] != want["reasons"] {
                return false;
            }
            if got["standing"] == want["standing"] {
                got == want
            } else {
                close(&got["standing"], &want["standing"])
            }
        }
        _ => got == want,
    }
}

fn run_python_cases(text: &str) -> (usize, usize, Vec<String>) {
    let (mut count, mut stricter, mut wrong) = (0, 0, Vec::new());
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case: Value = serde_json::from_str(line).unwrap();
        let function = case["fn"].as_str().unwrap();
        count += 1;
        let strict = case["stricter"] == json!(true);
        match (call(&case["request"]), case["python"].get("ok")) {
            (Ok(got), Some(want)) if same(function, &got, want) => {}
            // A load the core does not admit: the stricter reading of a
            // runtime list.
            (Ok(got), _) if strict && got["admitted"] == json!(false) => stricter += 1,
            (Ok(got), Some(want)) => wrong.push(format!(
                "{function}: got {got} want {want} for {}",
                case["request"]
            )),
            (Err(_), Some(_)) if strict => stricter += 1,
            (Err(e), Some(want)) => wrong.push(format!(
                "{function}: refused ({e}) where Python gave {want} for {}",
                case["request"]
            )),
            (Ok(got), None) => wrong.push(format!(
                "{function}: answered {got} where Python raised {} for {}",
                case["python"]["error"], case["request"]
            )),
            (Err(_), None) => {}
        }
    }
    (count, stricter, wrong)
}

#[test]
fn matches_a_file_of_python_answers() {
    let Ok(path) = std::env::var("VOUCH_PACE_CASES") else {
        return;
    };
    let text = std::fs::read_to_string(path).expect("read the cases");
    let (count, stricter, wrong) = run_python_cases(&text);
    eprintln!(
        "{count} cases, {stricter} refused by the stricter reading, {} differ",
        wrong.len()
    );
    assert!(count > 0);
    assert!(
        wrong.is_empty(),
        "{}",
        wrong[..wrong.len().min(15)].join("\n")
    );
}
