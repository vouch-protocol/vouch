//! Count answers: signed by the vitals service, for one call and one nonce.

use super::*;
use crate::keys::{ed25519_to_did_key, Ed25519KeyPair};

const NOW: &str = "2026-12-28T10:00:00Z";
const NONCE: &str = "4Ld6nMnFzTpTqYz8uY1yLJ";

struct Who {
    seed: String,
    did: String,
}

fn who(n: u8) -> Who {
    let seed = [n; 32];
    let pair = Ed25519KeyPair::from_seed_slice(&seed).unwrap();
    Who {
        seed: seed.iter().map(|b| format!("{b:02x}")).collect(),
        did: ed25519_to_did_key(&pair.public_key()).unwrap(),
    }
}

fn call() -> Value {
    json!({"issuer": "did:key:z6Mkagent", "credentialSubject": {"intent": {"action": "crm_lookup"}},
           "proof": {"type": "DataIntegrityProof", "proofValue": "z1"}})
}

#[test]
fn an_answer_carries_both_signatures_and_both_are_checked() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let v = who(7);
    let keys = || crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
    let (ml, other) = (keys(), keys());
    let multikey = |key: &crate::pq::MlDsaKeyPair| {
        json!(crate::multikey::encode_mldsa_public(&key.public_key()).unwrap())
    };
    let mut sign = json!({
        "fn": "job.countAnswer", "vitals": v.did, "seed": v.seed, "kind": "count",
        "request": count_body(), "store": STORE, "said": {"answer": "allowed"}, "now": NOW,
    });
    // One key signs only when it is said.
    let err = answer_json(&sign).unwrap_err().to_string();
    assert!(err.contains("postQuantum false"), "{err}");
    sign["mldsaSecretKey"] = json!(STANDARD.encode(ml.secret_key().as_slice()));
    sign["mldsaPublicKey"] = json!(STANDARD.encode(ml.public_key()));
    let answer = answer_json(&sign).unwrap()["answer"].clone();
    assert_eq!(answer["proof"].as_array().unwrap().len(), 2);
    let ask = |answer: &Value, key: Value, both: Value| {
        verify_json(&json!({
            "fn": "job.countVerify", "answer": answer, "vitals": v.did, "kind": "count",
            "request": count_body(), "store": STORE, "now": NOW,
            "mldsaPublicKey": key, "requirePostQuantum": both,
        }))
        .map_err(|e| e.to_string())
    };
    assert!(ask(&answer, multikey(&ml), Value::Null).is_ok());
    let err = ask(&answer, Value::Null, Value::Null).unwrap_err();
    assert!(err.contains("mldsa_key_missing"), "{err}");
    let err = ask(&answer, multikey(&other), json!(true)).unwrap_err();
    assert!(err.contains("does not verify"), "{err}");
    let mut one = answer.clone();
    one["proof"] = answer["proof"][0].clone();
    let err = ask(&one, multikey(&ml), json!(true)).unwrap_err();
    assert!(err.contains("post_quantum_required"), "{err}");
    assert!(ask(&one, Value::Null, json!(false)).is_ok());
    let mut changed = answer.clone();
    changed["credentialSubject"]["answer"] = json!("full");
    assert!(ask(&changed, multikey(&ml), json!(true)).is_err());
    assert!(ask(&changed, Value::Null, json!(false)).is_err());
}

const STORE: &str = "st_hub";

fn count_body() -> Value {
    json!({"credential": call(), "arguments": {"customer_id": "C1"}, "nonce": NONCE})
}

fn look_body() -> Value {
    json!({"credential": call(), "nonce": NONCE})
}

fn stop_body() -> Value {
    json!({"stop": {"type": ["VerifiableCredential"], "proof": {"proofValue": "z2"}},
           "card": {"id": "urn:uuid:card", "proof": {"proofValue": "z3"}}})
}

fn signed(vitals: &Who, kind: &str, body: &Value, said: Value, now: &str) -> Result<Value> {
    answer_json(&json!({
        "fn": "job.countAnswer", "vitals": vitals.did, "seed": vitals.seed, "postQuantum": false, "kind": kind,
        "request": body, "store": STORE, "said": said, "now": now,
    }))
    .map(|v| v["answer"].clone())
}

fn answer(vitals: &Who, said: Value, now: &str) -> Value {
    signed(vitals, "count", &count_body(), said, now).unwrap()
}

fn check_as(
    answer: &Value,
    vitals: &str,
    kind: &str,
    body: &Value,
    store: &str,
    now: &str,
) -> Result<Value> {
    verify_json(&json!({
        "fn": "job.countVerify", "requirePostQuantum": false, "answer": answer, "vitals": vitals, "kind": kind,
        "request": body, "store": store, "now": now,
    }))
    .map(|v| v["said"].clone())
}

fn check(answer: &Value, vitals: &str, body: &Value, now: &str) -> Result<Value> {
    check_as(answer, vitals, "count", body, STORE, now)
}

#[test]
fn a_signed_answer_gives_back_what_the_store_said() {
    let v = who(7);
    let full = json!({"used": 20, "limit": 20, "noun": "lookups"});
    let a = answer(
        &v,
        json!({"answer": "full", "full": full, "request": 3, "extra": 1}),
        NOW,
    );
    let said = check(&a, &v.did, &count_body(), NOW).unwrap();
    assert_eq!(said, json!({"answer": "full", "full": full, "request": 3}));
    assert_eq!(a["credentialSubject"]["kind"], "count");
    assert_eq!(a["credentialSubject"]["store"], STORE);
}

#[test]
fn an_answer_for_another_nonce_call_or_body_is_no_answer() {
    let v = who(7);
    let a = answer(&v, json!({"answer": "allowed"}), NOW);
    let mut other = count_body();
    other["nonce"] = json!("5Ld6nMnFzTpTqYz8uY1yLJ");
    let err = check(&a, &v.did, &other, NOW).unwrap_err();
    assert!(err.to_string().contains("another request"), "{err}");
    let mut other = count_body();
    other["credential"]["credentialSubject"]["intent"]["action"] = json!("payroll");
    assert!(check(&a, &v.did, &other, NOW).is_err());
    // The same call and nonce, with other arguments or without the live pass
    // the guard sent: another body, so no answer.
    let mut other = count_body();
    other["arguments"] = json!({"customer_id": "C2"});
    let err = check(&a, &v.did, &other, NOW).unwrap_err();
    assert!(err.to_string().contains("another request"), "{err}");
    let mut sent = count_body();
    sent["livePass"] = json!({"id": "urn:uuid:pass"});
    let err = check(&a, &v.did, &sent, NOW).unwrap_err();
    assert!(err.to_string().contains("another request"), "{err}");
}

#[test]
fn an_answer_of_one_kind_is_no_answer_of_another() {
    let v = who(7);
    // A count body sent to the last look instead: the look signs "allowed"
    // for that very call and nonce, and counts nothing.
    let look = signed(&v, "look", &look_body(), json!({"answer": "allowed"}), NOW).unwrap();
    let err = check(&look, &v.did, &count_body(), NOW).unwrap_err();
    assert!(
        err.to_string().contains("not an answer to a count"),
        "{err}"
    );
    let err = check(&look, &v.did, &look_body(), NOW).unwrap_err();
    assert!(
        err.to_string().contains("not an answer to a count"),
        "{err}"
    );
    // Even with the same body, a look is not a count, and a count not a look.
    let as_look = signed(&v, "look", &count_body(), json!({"answer": "allowed"}), NOW).unwrap();
    assert!(check(&as_look, &v.did, &count_body(), NOW).is_err());
    let count = answer(&v, json!({"answer": "allowed"}), NOW);
    assert!(check_as(&count, &v.did, "look", &count_body(), STORE, NOW).is_err());
    // A stop answer is good only for that stop.
    let stop = signed(&v, "stop", &stop_body(), json!({"answer": "stopped"}), NOW).unwrap();
    assert_eq!(
        check_as(&stop, &v.did, "stop", &stop_body(), STORE, NOW).unwrap(),
        json!({"answer": "stopped"})
    );
    for kind in ["count", "look", "approve", "requests"] {
        assert!(
            check_as(&stop, &v.did, kind, &stop_body(), STORE, NOW).is_err(),
            "{kind}"
        );
    }
    let mut other_card = stop_body();
    other_card["card"]["id"] = json!("urn:uuid:other");
    assert!(check_as(&stop, &v.did, "stop", &other_card, STORE, NOW).is_err());
    // An answer the asker cannot name the kind of is no answer.
    assert!(check_as(&stop, &v.did, "family", &stop_body(), STORE, NOW).is_err());
}

#[test]
fn an_answer_from_another_store_is_no_answer() {
    let v = who(7);
    let a = answer(&v, json!({"answer": "allowed"}), NOW);
    let err = check_as(&a, &v.did, "count", &count_body(), "st_other", NOW).unwrap_err();
    assert!(err.to_string().contains("another store"), "{err}");
}

#[test]
fn each_kind_says_only_its_own_words() {
    let v = who(7);
    assert!(signed(&v, "stop", &stop_body(), json!({"answer": "allowed"}), NOW).is_err());
    assert!(signed(
        &v,
        "approve",
        &stop_body(),
        json!({"answer": "approved"}),
        NOW
    )
    .is_err());
    let yes = signed(
        &v,
        "approve",
        &stop_body(),
        json!({"answer": "approved", "n": 2}),
        NOW,
    )
    .unwrap();
    assert_eq!(
        check_as(&yes, &v.did, "approve", &stop_body(), STORE, NOW).unwrap(),
        json!({"answer": "approved", "n": 2})
    );
    assert!(signed(&v, "look", &look_body(), json!({"answer": "full"}), NOW).is_err());
    assert!(signed(&v, "requests", &stop_body(), json!({"requests": {}}), NOW).is_err());
    let read = signed(
        &v,
        "requests",
        &stop_body(),
        json!({"requests": [{"n": 1}], "open": 1}),
        NOW,
    )
    .unwrap();
    assert_eq!(
        check_as(&read, &v.did, "requests", &stop_body(), STORE, NOW).unwrap(),
        json!({"requests": [{"n": 1}], "open": 1})
    );
    // The owner's notes ride in the same signed read; a note needs words.
    let notes = json!([{"kind": "paused", "words": "did:key:z6Mkh1 is paused."}]);
    let read = signed(
        &v,
        "requests",
        &stop_body(),
        json!({"requests": [], "open": 0, "notes": notes}),
        NOW,
    )
    .unwrap();
    assert_eq!(
        check_as(&read, &v.did, "requests", &stop_body(), STORE, NOW).unwrap()["notes"],
        notes
    );
    for bad in [json!({"kind": "paused"}), json!("paused")] {
        let body = json!({"requests": [], "notes": [bad]});
        assert!(signed(&v, "requests", &stop_body(), body, NOW).is_err());
    }
    assert!(signed(&v, "family", &stop_body(), json!({}), NOW).is_err());
    // A count needs the signed call; a look may name only the card.
    assert!(signed(
        &v,
        "count",
        &json!({"nonce": NONCE}),
        json!({"answer": "allowed"}),
        NOW
    )
    .is_err());
    let card_look = json!({"card": {"id": "urn:uuid:card"}, "nonce": NONCE});
    let a = signed(&v, "look", &card_look, json!({"answer": "stopped"}), NOW).unwrap();
    assert_eq!(
        check_as(&a, &v.did, "look", &card_look, STORE, NOW).unwrap(),
        json!({"answer": "stopped"})
    );
}

#[test]
fn an_answer_from_another_vitals_or_changed_is_no_answer() {
    let v = who(7);
    let thief = who(8);
    let a = answer(&thief, json!({"answer": "allowed"}), NOW);
    assert!(check(&a, &v.did, &count_body(), NOW).is_err());
    // Signed by another key but naming this vitals service.
    let mut forged = a.clone();
    forged["issuer"] = json!(v.did);
    assert!(check(&forged, &v.did, &count_body(), NOW).is_err());
    // A full answer turned into an allowed one, or a look into a count.
    let mut changed = answer(&v, json!({"answer": "full"}), NOW);
    changed["credentialSubject"]["answer"] = json!("allowed");
    let err = check(&changed, &v.did, &count_body(), NOW).unwrap_err();
    assert!(err.to_string().contains("does not verify"), "{err}");
    let mut changed = signed(&v, "look", &count_body(), json!({"answer": "allowed"}), NOW).unwrap();
    changed["credentialSubject"]["kind"] = json!("count");
    let err = check(&changed, &v.did, &count_body(), NOW).unwrap_err();
    assert!(err.to_string().contains("does not verify"), "{err}");
}

#[test]
fn an_old_answer_is_no_answer() {
    let v = who(7);
    let a = answer(&v, json!({"answer": "allowed"}), NOW);
    assert!(check(&a, &v.did, &count_body(), "2026-12-28T10:00:35Z").is_ok());
    let err = check(&a, &v.did, &count_body(), "2026-12-28T10:00:36Z").unwrap_err();
    assert!(err.to_string().contains("not fresh"), "{err}");
    let err = check(&a, &v.did, &count_body(), "2026-12-28T09:59:54Z").unwrap_err();
    assert!(err.to_string().contains("not fresh"), "{err}");
}

#[test]
fn a_slow_answer_that_came_within_the_wait_is_fresh_when_it_came() {
    // Asked at 09:59:50, the answer was signed at 10:00:00: ten seconds of
    // waiting, more than the five a clock may be off.
    let v = who(7);
    let a = answer(&v, json!({"answer": "full"}), NOW);
    let asked = "2026-12-28T09:59:50Z";
    let verify_waited = |waited: Value| {
        verify_json(&json!({
            "fn": "job.countVerify", "requirePostQuantum": false, "answer": a, "vitals": v.did, "kind": "count",
            "request": count_body(), "store": STORE, "now": asked, "waited": waited,
        }))
    };
    let err = check(&a, &v.did, &count_body(), asked).unwrap_err();
    assert!(err.to_string().contains("not fresh"), "{err}");
    assert_eq!(verify_waited(json!(10)).unwrap()["said"]["answer"], "full");
    // Waited too little, or too long for the answer to still hold.
    assert!(verify_waited(json!(4))
        .unwrap_err()
        .to_string()
        .contains("not fresh"));
    assert!(verify_waited(json!(46))
        .unwrap_err()
        .to_string()
        .contains("not fresh"));
    // Whole seconds from 0 to two minutes, nothing else.
    for bad in [json!(-1), json!(121), json!(1.5), json!("10"), json!(null)] {
        let err = verify_waited(bad.clone()).unwrap_err();
        assert!(
            err.to_string().contains("\"waited\" must be"),
            "{bad}: {err}"
        );
    }
}

#[test]
fn the_seed_must_be_the_vitals_services() {
    let v = who(7);
    let err = answer_json(&json!({
        "fn": "job.countAnswer", "vitals": v.did, "seed": who(8).seed, "postQuantum": false, "kind": "count",
        "request": count_body(), "store": STORE, "said": {"answer": "allowed"}, "now": NOW,
    }))
    .unwrap_err();
    assert!(err.to_string().contains("not the key"), "{err}");
}

#[test]
fn only_store_answers_are_signed() {
    let v = who(7);
    let err = signed(&v, "count", &count_body(), json!({"answer": "maybe"}), NOW).unwrap_err();
    assert!(err.to_string().contains("said.answer"), "{err}");
}

#[test]
fn a_request_carries_a_fresh_nonce() {
    let one =
        request_json(&json!({"fn": "job.countRequest", "credential": call(), "arguments": {}}))
            .unwrap();
    let two =
        request_json(&json!({"fn": "job.countRequest", "credential": call(), "arguments": {}}))
            .unwrap();
    assert_ne!(one["nonce"], two["nonce"]);
    assert_eq!(one["request"]["nonce"], one["nonce"]);
    assert!(
        request_json(&json!({"fn": "job.countRequest", "credential": {}, "arguments": {}}))
            .is_err()
    );
    assert!(
        request_json(&json!({"fn": "job.countRequest", "credential": call(),
        "arguments": {}, "nonce": "short"}))
        .is_err()
    );
}

#[test]
fn the_rules_are_in_the_job_table() {
    let v = who(7);
    let out = crate::job::rules_json(&json!({
        "fn": "job.countAnswer", "vitals": v.did, "seed": v.seed, "postQuantum": false, "kind": "count",
        "request": count_body(), "store": STORE, "said": {"answer": "allowed"}, "now": NOW,
    }))
    .unwrap();
    assert_eq!(out["answer"]["credentialSubject"]["answer"], "allowed");
}

fn answer_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/job/answer.json")
}

/// The answer vector's cases: (name, kind, body, said).
fn answer_cases() -> Vec<(&'static str, &'static str, Value, Value)> {
    let card_look = json!({"card": {"id": "urn:uuid:card"}, "nonce": NONCE});
    vec![
        (
            "count allowed",
            "count",
            count_body(),
            json!({"answer": "allowed"}),
        ),
        (
            "count full",
            "count",
            count_body(),
            json!({"answer": "full", "full": {"used": 20, "limit": 20}, "request": 3}),
        ),
        (
            "last look",
            "look",
            look_body(),
            json!({"answer": "allowed"}),
        ),
        (
            "owner's look",
            "look",
            card_look,
            json!({"answer": "stopped"}),
        ),
        ("stop", "stop", stop_body(), json!({"answer": "stopped"})),
        (
            "approve",
            "approve",
            stop_body(),
            json!({"answer": "approved", "n": 2}),
        ),
        (
            "requests",
            "requests",
            stop_body(),
            json!({"requests": [{"n": 1}], "open": 1}),
        ),
    ]
}

/// Write test-vectors/job/answer.json: `cargo test --lib
/// write_the_answer_vector -- --ignored`.
#[test]
#[ignore]
fn write_the_answer_vector() {
    let v = who(7);
    let mut cases = Vec::new();
    for (name, kind, body, said) in answer_cases() {
        let answer = signed(&v, kind, &body, said.clone(), NOW).unwrap();
        let mut wrong = Vec::new();
        for other in KINDS.iter().filter(|k| **k != kind) {
            wrong.push(json!(other));
        }
        cases.push(json!({
            "name": name, "kind": kind, "request": body, "said": said,
            "answer": answer, "asked": asked_digest(kind, &body).unwrap(),
            "notKinds": wrong,
        }));
    }
    let vector = json!({
        "about": [
            "Signed vitals answers. Each case's answer is job.countAnswer of its kind, request and said,",
            "from seed at now for store; job.countVerify of it gives said back for that kind, request",
            "and store, and refuses it as an answer of each kind in notKinds.",
            "Made by the Rust core: cargo test --lib write_the_answer_vector -- --ignored."
        ],
        "seed": v.seed, "vitals": v.did, "store": STORE, "now": NOW, "cases": cases,
    });
    std::fs::write(
        answer_path(),
        serde_json::to_string_pretty(&vector).unwrap() + "\n",
    )
    .unwrap();
}

/// answer.json, as the core makes and checks it today.
#[test]
fn the_answer_vector_holds() {
    let vector: Value =
        serde_json::from_str(&std::fs::read_to_string(answer_path()).unwrap()).unwrap();
    let v = who(7);
    assert_eq!(vector["vitals"], json!(v.did));
    let cases = vector["cases"].as_array().unwrap();
    assert_eq!(cases.len(), answer_cases().len());
    for case in cases {
        let kind = case["kind"].as_str().unwrap();
        let made = signed(&v, kind, &case["request"], case["said"].clone(), NOW).unwrap();
        assert_eq!(made, case["answer"], "{}", case["name"]);
        let said = check_as(&case["answer"], &v.did, kind, &case["request"], STORE, NOW).unwrap();
        assert_eq!(said, case["said"], "{}", case["name"]);
        for other in case["notKinds"].as_array().unwrap() {
            let other = other.as_str().unwrap();
            assert!(
                check_as(&case["answer"], &v.did, other, &case["request"], STORE, NOW).is_err()
            );
        }
    }
}

#[test]
fn pause_resume_and_report_answers_say_only_their_words() {
    let v = who(7);
    let body = json!({"word": {"proof": {"proofValue": "z4"}}, "card": {"id": "urn:uuid:card"}});
    let pause = "pz_4Ld6nMnFzTpTqYz8uY1yLJ";
    for (kind, word) in [("pause", "paused"), ("resume", "resumed")] {
        let said = json!({"answer": word, "pause": pause});
        let a = signed(&v, kind, &body, said.clone(), NOW).unwrap();
        assert_eq!(check_as(&a, &v.did, kind, &body, STORE, NOW).unwrap(), said);
        // An answer of one kind is no answer of the other.
        let other = if kind == "pause" { "resume" } else { "pause" };
        assert!(check_as(&a, &v.did, other, &body, STORE, NOW).is_err());
        assert!(signed(&v, kind, &body, json!({"answer": word}), NOW).is_err());
        assert!(signed(
            &v,
            kind,
            &body,
            json!({"answer": word, "pause": "pz_x"}),
            NOW
        )
        .is_err());
        assert!(signed(
            &v,
            kind,
            &body,
            json!({"answer": "allowed", "pause": pause}),
            NOW
        )
        .is_err());
    }
    let read = json!({"answer": "read", "counted": 2, "pause": pause});
    let a = signed(&v, "report", &body, read.clone(), NOW).unwrap();
    assert_eq!(
        check_as(&a, &v.did, "report", &body, STORE, NOW).unwrap(),
        read
    );
    assert!(signed(&v, "report", &body, json!({"answer": "read"}), NOW).is_err());
    // A count or look may say paused; nothing else may.
    let paused = answer(&v, json!({"answer": "paused"}), NOW);
    assert_eq!(
        check(&paused, &v.did, &count_body(), NOW).unwrap(),
        json!({"answer": "paused"})
    );
    // A count may say frozen too; a last look may not.
    let frozen = answer(&v, json!({"answer": "frozen"}), NOW);
    assert_eq!(
        check(&frozen, &v.did, &count_body(), NOW).unwrap(),
        json!({"answer": "frozen"})
    );
    assert!(signed(&v, "look", &look_body(), json!({"answer": "frozen"}), NOW).is_err());
    let look = signed(&v, "look", &look_body(), json!({"answer": "paused"}), NOW).unwrap();
    assert_eq!(
        check_as(&look, &v.did, "look", &look_body(), STORE, NOW).unwrap(),
        json!({"answer": "paused"})
    );
}

#[test]
fn a_family_answer_holds_one_view_event_or_code_and_checks_like_any_other() {
    let v = who(7);
    let one = SecondProof::Skipped.with_key(None);
    let body = json!({"card": {"id": "urn:x"}, "read": {"id": "urn:read"}});
    for said in [
        json!({"family": {"members": [], "count": 0}}),
        json!({"event": {"seq": 3, "name": "count", "data": {"did": "did:key:z6Mk"}}}),
        json!({"code": "abc123"}),
    ] {
        let answer = signed(&v, "family", &body, said.clone(), NOW).unwrap();
        let back = verify(&answer, &v.did, one, "family", &body, STORE, NOW, 0).unwrap();
        assert_eq!(back, said);
        // The same answer is no answer to another read, nor of another kind.
        let other = json!({"card": {"id": "urn:x"}, "read": {"id": "urn:other"}});
        assert!(verify(&answer, &v.did, one, "family", &other, STORE, NOW, 0).is_err());
        assert!(verify(&answer, &v.did, one, "requests", &body, STORE, NOW, 0).is_err());
        assert!(verify(&answer, &v.did, one, "family", &body, "st_other", NOW, 0).is_err());
        assert!(verify(&answer, &who(8).did, one, "family", &body, STORE, NOW, 0).is_err());
    }
    for bad in [
        json!({}),
        json!({"family": [1]}),
        json!({"family": {}, "code": "x"}),
        json!({"event": {"seq": 1, "name": "count"}}),
        json!({"event": {"seq": -1, "name": "count", "data": {}}}),
        json!({"event": {"seq": 1, "name": "count", "data": {}, "extra": 1}}),
        json!({"code": ""}),
    ] {
        assert!(
            signed(&v, "family", &body, bad.clone(), NOW).is_err(),
            "{bad}"
        );
    }
}

/// Both halves of a session proof travel: a proof alone or a list of two,
/// and nothing else.
#[test]
fn a_count_request_carries_a_session_proof_of_two() {
    let make = |proof: Value| {
        request_json(
            &json!({"fn": "job.countRequest", "credential": {"proof": {}},
            "arguments": {}, "sessionProof": proof}),
        )
    };
    for proof in [json!({"a": 1}), json!([{"a": 1}, {"b": 2}])] {
        let made = make(proof.clone()).unwrap();
        assert_eq!(made["request"]["sessionProof"], proof);
    }
    for proof in [
        json!([]),
        json!([{"a": 1}]),
        json!([{}, {}, {}]),
        json!([{}, 1]),
        json!("x"),
    ] {
        assert!(make(proof).is_err());
    }
}

fn freeze_body() -> Value {
    json!({"did": "did:key:z6Mkagent", "nonce": NONCE})
}

fn unfreeze_body() -> Value {
    json!({"did": "did:key:z6Mkagent", "card": {"id": "urn:uuid:card"},
           "word": {"id": "urn:uuid:word", "proof": {"proofValue": "z4"}}})
}

#[test]
fn a_freeze_answer_is_good_for_one_read_of_one_agent() {
    let v = who(7);
    let said = json!({"did": "did:key:z6Mkagent", "frozen": true,
                      "proofKind": "two_sessions_follow_one", "proofDigest": "sha256:ab"});
    let a = signed(&v, "freeze", &freeze_body(), said.clone(), NOW).unwrap();
    assert_eq!(
        check_as(&a, &v.did, "freeze", &freeze_body(), STORE, NOW).unwrap(),
        said
    );
    assert_eq!(a["credentialSubject"]["nonce"], NONCE);
    // Another read (another nonce) cannot take it: an old "not frozen" is no answer now.
    let mut again = freeze_body();
    again["nonce"] = json!("9Ld6nMnFzTpTqYz8uY1yLJ");
    assert!(check_as(&a, &v.did, "freeze", &again, STORE, NOW).is_err());
    // Nor a read of another agent, nor an answer of another kind.
    let mut other = freeze_body();
    other["did"] = json!("did:key:z6Mkother");
    assert!(check_as(&a, &v.did, "freeze", &other, STORE, NOW).is_err());
    assert!(check_as(&a, &v.did, "unfreeze", &freeze_body(), STORE, NOW).is_err());
    // An answer about another agent than the one read is never signed.
    let wrong = json!({"did": "did:key:z6Mkother", "frozen": false});
    assert!(signed(&v, "freeze", &freeze_body(), wrong, NOW).is_err());
    // A read with no nonce, or more than {did, nonce}, is no freeze read.
    let bare = json!({"did": "did:key:z6Mkagent"});
    assert!(signed(
        &v,
        "freeze",
        &bare,
        json!({"did": "did:key:z6Mkagent", "frozen": false}),
        NOW
    )
    .is_err());
    let mut more = freeze_body();
    more["extra"] = json!(1);
    assert!(signed(
        &v,
        "freeze",
        &more,
        json!({"did": "did:key:z6Mkagent", "frozen": false}),
        NOW
    )
    .is_err());
    // A changed "frozen" does not verify.
    let mut changed = a.clone();
    changed["credentialSubject"]["frozen"] = json!(false);
    assert!(check_as(&changed, &v.did, "freeze", &freeze_body(), STORE, NOW).is_err());
}

#[test]
fn an_unfreeze_answer_is_good_for_that_word_alone() {
    let v = who(7);
    let a = signed(
        &v,
        "unfreeze",
        &unfreeze_body(),
        json!({"answer": "unfrozen", "lifted": true}),
        NOW,
    )
    .unwrap();
    assert_eq!(
        check_as(&a, &v.did, "unfreeze", &unfreeze_body(), STORE, NOW).unwrap(),
        json!({"answer": "unfrozen", "lifted": true})
    );
    let mut other_word = unfreeze_body();
    other_word["word"]["id"] = json!("urn:uuid:other");
    assert!(check_as(&a, &v.did, "unfreeze", &other_word, STORE, NOW).is_err());
    assert!(check_as(&a, &v.did, "stop", &unfreeze_body(), STORE, NOW).is_err());
    assert!(signed(
        &v,
        "unfreeze",
        &unfreeze_body(),
        json!({"answer": "stopped", "lifted": true}),
        NOW
    )
    .is_err());
    assert!(signed(
        &v,
        "unfreeze",
        &unfreeze_body(),
        json!({"answer": "unfrozen"}),
        NOW
    )
    .is_err());
    let mut changed = a.clone();
    changed["credentialSubject"]["lifted"] = json!(false);
    assert!(check_as(&changed, &v.did, "unfreeze", &unfreeze_body(), STORE, NOW).is_err());
}
