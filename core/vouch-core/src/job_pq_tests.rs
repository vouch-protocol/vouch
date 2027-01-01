//! Job cards, yeses and stops with two proofs: Ed25519 and ML-DSA-44, as two
//! separate proofs, when the card names the owner's ML-DSA key. Also
//! writes and plays the `postQuantum` part of test-vectors/job/edge.json.

use super::*;
use crate::issuance::{issue_credential_dual, IssueRequest};
use crate::job::tests::{call_cred, call_of, resign, sign, who, Who, CARD_ID, NOW, STORE_ID};
use crate::job::{check, issue, issue_signed_by, take_step};
use crate::job_counter::Counter;
use crate::pq::MlDsaKeyPair;
use base64::Engine as _;
use std::collections::BTreeMap;

const CARD_B: &str = "7mTaxYJmCZc6bPxYqzUfSJ";

/// An owner who signs with Ed25519 and ML-DSA-44.
struct Owner {
    who: Who,
    ml: MlDsaKeyPair,
    key: String,
}

fn owner(n: u8) -> Owner {
    owner_at(n, crate::pq::MlDsaLevel::L44)
}

fn owner_at(n: u8, level: crate::pq::MlDsaLevel) -> Owner {
    let ml = MlDsaKeyPair::generate(level).unwrap();
    let key = crate::multikey::encode_mldsa_public(&ml.public_key()).unwrap();
    Owner {
        who: who(n),
        ml,
        key,
    }
}

fn body() -> Value {
    json!({
        "title": "Look up customers and deploy once",
        "endsIn": 3600,
        "lines": [
            {"action": "crm_lookup", "different": "customer_id", "max": 20},
            {"action": "deploy", "ask": true},
        ],
    })
}

fn intent(owner: &Owner, agent: &Who, card_id: &str, key: Option<&str>) -> Value {
    issue_signed_by(
        &body(),
        card_id,
        STORE_ID,
        NOW,
        &owner.who.did,
        &agent.did,
        "acme-dev",
        key,
    )
    .unwrap()["intent"]
        .clone()
}

/// `intent` signed with both proofs, the ML-DSA-44 one made with `ml`.
fn dual(by: &Who, ml: &MlDsaKeyPair, intent: Value) -> Value {
    let req = IssueRequest {
        issuer_did: by.did.clone(),
        intent,
        now: NOW.into(),
        valid_seconds: Some(3600),
        ..Default::default()
    };
    issue_credential_dual(&req, &by.seed, ml).unwrap()
}

/// The owner's card for `agent`, signed with both proofs.
fn dual_card(owner: &Owner, agent: &Who, card_id: &str) -> Value {
    dual(
        &owner.who,
        &owner.ml,
        intent(owner, agent, card_id, Some(&owner.key)),
    )
}

fn seed_hex(w: &Who) -> String {
    w.seed.iter().map(|b| format!("{b:02x}")).collect()
}

fn secret_b64(ml: &MlDsaKeyPair) -> String {
    base64::engine::general_purpose::STANDARD.encode(ml.secret_key())
}

/// `doc` with its ML-DSA proof replaced by `other`'s.
fn with_mldsa_of(doc: &Value, other: &Value) -> Value {
    let mut out = doc.clone();
    out["proof"][1] = other["proof"][1].clone();
    out
}

/// `doc` with the Ed25519 proof alone.
fn stripped(doc: &Value) -> Value {
    let mut out = doc.clone();
    out["proof"] = doc["proof"][0].clone();
    out
}

/// `doc` with an ML-DSA proofValue of the right length that no key made.
fn forged(doc: &Value) -> Value {
    let mut out = doc.clone();
    let value = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42u8; 2420]);
    out["proof"][1]["proofValue"] = json!(format!("u{value}"));
    out
}

/// `doc` with its two proofs in the other order.
fn swapped_order(doc: &Value) -> Value {
    let mut out = doc.clone();
    let items = out["proof"].as_array_mut().unwrap();
    items.swap(0, 1);
    out
}

/// `doc` signed again by `by` with both proofs, the ML-DSA-44 one made with
/// `ml`.
fn resigned(doc: &Value, by: &Who, ml: &MlDsaKeyPair) -> Value {
    let mut unsigned = doc.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let method = crate::verification_method::ed25519_method(&by.did);
    crate::hybrid::sign_dual(
        &unsigned,
        &by.seed,
        ml,
        &method,
        &crate::issuance::mldsa_verification_method(&method),
        NOW,
    )
    .unwrap()
}

fn job_check(credential: &Value, card: &Value, call: &Value) -> Value {
    check(
        credential,
        Some(core::slice::from_ref(card)),
        call,
        Some(STORE_ID),
    )
    .unwrap()
}

fn code(answer: &Value) -> &str {
    answer["refusal"]["code"].as_str().unwrap_or_default()
}

/// The request the hub files for `agent`'s deploy under `card`.
fn filed(card: &Value, agent: &Who) -> (Value, Value) {
    let args = json!({"env": "prod"});
    let card_id = card["credentialSubject"]["intent"]["resource"]
        .as_str()
        .unwrap()
        .trim_start_matches("job:");
    let resource = crate::job::call_resource(card_id, &args).unwrap();
    let cred = sign(
        agent,
        json!({"action": "deploy", "target": "acme-dev", "resource": resource}),
        Some(json!([card])),
        300,
    );
    let call = json!({"action": "deploy", "target": "acme-dev", "resource": resource,
                      "arguments": args});
    let checked = check(&cred, None, &call, Some(STORE_ID)).unwrap();
    assert_eq!(checked["kind"], "ask", "{checked}");
    let mut counter = Counter::new(STORE_ID, "").unwrap();
    counter.take(&checked, &args, NOW).unwrap();
    (counter.read()["requests"][0].clone(), checked)
}

fn yes(owner: &Owner, card: &Value, request: &Value) -> Value {
    crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed_hex(&owner.who),
        "mldsaSecretKey": secret_b64(&owner.ml),
    }))
    .unwrap()["approval"]
        .clone()
}

fn stop(owner: &Owner, card: &Value) -> Value {
    crate::job_approval::stop_build_json(&json!({
        "card": card, "seed": seed_hex(&owner.who), "mldsaSecretKey": secret_b64(&owner.ml),
    }))
    .unwrap()["stop"]
        .clone()
}

// --- The card -----------------------------------------------------------------

#[test]
fn a_card_names_the_owners_mldsa_key_and_reads_it_back() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let job = crate::job::job_of(&card).unwrap();
    assert_eq!(job["mldsaPublicKey"], o.key);
    assert_eq!(
        crate::job::Card::read(job).unwrap().mldsa.as_deref(),
        Some(o.key.as_str())
    );
    let kinds: Vec<&str> = card["proof"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["cryptosuite"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    // Without a key, the card is the one it always was.
    let plain = issue(
        &body(),
        CARD_ID,
        STORE_ID,
        NOW,
        &o.who.did,
        &agent.did,
        "acme-dev",
    )
    .unwrap();
    assert!(plain["intent"]["policy"]["job"]
        .get("mldsaPublicKey")
        .is_none());
    // Only an ML-DSA-44 Multikey is a key.
    let ed = crate::multikey::encode_ed25519_public(&[7u8; 32]).unwrap();
    for bad in [ed.as_str(), "zNotAKey", ""] {
        let made = issue_signed_by(
            &body(),
            CARD_ID,
            STORE_ID,
            NOW,
            &o.who.did,
            &agent.did,
            "acme-dev",
            Some(bad),
        );
        assert!(made.is_err(), "{bad}");
    }
}

#[test]
fn an_owner_with_an_mldsa65_key_signs_the_card_the_yes_and_the_stop() {
    let (o, agent) = (owner_at(1, crate::pq::MlDsaLevel::L65), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    assert_eq!(card["proof"][1]["cryptosuite"], "mldsa65-jcs-2024");
    let args = json!({"customer_id": "C1"});
    let cred = call_cred(&agent, core::slice::from_ref(&card), "crm_lookup", &args);
    let call = call_of("crm_lookup", &args);
    let fine = job_check(&cred, &card, &call);
    assert_eq!(fine["kind"], "limited", "{fine}");
    assert_eq!(fine["cardMldsaPublicKey"], o.key);

    let stop = owner_signed(
        &stop_unsigned(&card).unwrap(),
        &card,
        &json!(seed_hex(&o.who)),
        Some(&json!(secret_b64(&o.ml))),
        NOW,
    )
    .unwrap();
    assert_eq!(stop["proof"][1]["cryptosuite"], "mldsa65-jcs-2024");
    verify_stop(&stop, &card, NOW).unwrap();

    // A proof of the other level, or one that names the other level, is no
    // proof for a card that names an ML-DSA-65 key.
    let lower = owner(1);
    let of_lower = resigned(&stop, &o.who, &lower.ml);
    let mut renamed = stop.clone();
    renamed["proof"][1]["cryptosuite"] = json!("mldsa44-jcs-2024");
    for bad in [stripped(&stop), of_lower, renamed, swapped_order(&stop)] {
        assert!(verify_stop(&bad, &card, NOW).is_err(), "{bad}");
    }
    let missing = verify_stop(&stripped(&stop), &card, NOW).unwrap_err();
    assert!(
        missing.to_string().contains("Ed25519 and ML-DSA-65"),
        "{missing}"
    );
}

#[test]
fn a_card_with_both_proofs_is_checked_with_both() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let cred = call_cred(&agent, core::slice::from_ref(&card), "crm_lookup", &args);
    let call = call_of("crm_lookup", &args);
    let fine = job_check(&cred, &card, &call);
    assert_eq!(fine["kind"], "limited", "{fine}");
    assert_eq!(fine["cardMldsaPublicKey"], o.key);
    // The card digest covers both proofs.
    let digest = crate::job::card_digest(&card).unwrap();
    assert_ne!(digest, crate::job::card_digest(&stripped(&card)).unwrap());

    let other = owner(1);
    let card_b = dual_card(&o, &agent, CARD_B);
    let plain_with_set = dual(&o.who, &o.ml, intent(&o, &agent, CARD_ID, None));
    let made_by_other_key = dual(&o.who, &other.ml, intent(&o, &agent, CARD_ID, Some(&o.key)));
    for (what, bad) in [
        ("the ML-DSA proof stripped", stripped(&card)),
        ("an ML-DSA proof from another key", made_by_other_key),
        (
            "the ML-DSA proof of another card",
            with_mldsa_of(&card, &card_b),
        ),
        ("a forged ML-DSA proof", forged(&card)),
        ("the proofs in the other order", swapped_order(&card)),
        ("a proof set on a card that names no key", plain_with_set),
    ] {
        let answer = job_check(&cred, &bad, &call);
        assert_eq!(code(&answer), "job_no_card", "{what}: {answer}");
    }
    // An owner with Ed25519 alone works as before, and its check names no key.
    let plain = sign(&o.who, intent(&o, &agent, CARD_ID, None), None, 3600);
    let cred = call_cred(&agent, core::slice::from_ref(&plain), "crm_lookup", &args);
    let answer = job_check(&cred, &plain, &call);
    assert_eq!(answer["kind"], "limited", "{answer}");
    assert!(answer.get("cardMldsaPublicKey").is_none());
}

// --- The yes ------------------------------------------------------------------

#[test]
fn a_yes_for_a_card_with_both_proofs_carries_both() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let (request, checked) = filed(&card, &agent);
    let good = yes(&o, &card, &request);
    assert_eq!(good["proof"].as_array().unwrap().len(), 2);
    crate::job_approval::verify(&good, &card, &request, NOW).unwrap();

    // The seed alone cannot sign it, and another ML-DSA key is refused.
    let other = owner(1);
    let seed_only = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed_hex(&o.who),
    }));
    assert!(seed_only
        .unwrap_err()
        .to_string()
        .contains("mldsaSecretKey"));
    let wrong_key = crate::job_approval::build_json(&json!({
        "card": card, "request": request, "now": NOW, "seed": seed_hex(&o.who),
        "mldsaSecretKey": secret_b64(&other.ml),
    }));
    assert!(wrong_key
        .unwrap_err()
        .to_string()
        .contains("not the one the job card names"));

    let card_b = dual_card(&o, &agent, CARD_B);
    let (request_b, _) = filed(&card_b, &agent);
    let yes_b = yes(&o, &card_b, &request_b);
    for (what, bad) in [
        ("the ML-DSA proof stripped", stripped(&good)),
        (
            "an ML-DSA proof from another key",
            resigned(&good, &o.who, &other.ml),
        ),
        (
            "the ML-DSA proof of another yes",
            with_mldsa_of(&good, &yes_b),
        ),
        ("a forged ML-DSA proof", forged(&good)),
        ("the proofs in the other order", swapped_order(&good)),
        ("a yes with both proofs for another card", yes_b.clone()),
    ] {
        assert!(
            crate::job_approval::verify(&bad, &card, &request, NOW).is_err(),
            "{what}"
        );
        // At the counter, it is no yes: the call is asked about again.
        let taken = take_step(&json!({
            "fn": "job.takeStep", "check": checked, "arguments": {"env": "prod"},
            "stored": {}, "credentialSeen": false, "stopped": false,
            "request": request, "approval": bad, "now": NOW,
        }))
        .unwrap();
        assert_eq!(taken["answer"], "need_approval", "{what}: {taken}");
    }
    let taken = take_step(&json!({
        "fn": "job.takeStep", "check": checked, "arguments": {"env": "prod"},
        "stored": {}, "credentialSeen": false, "stopped": false,
        "request": request, "approval": good, "now": NOW,
    }))
    .unwrap();
    assert_eq!(taken["answer"], "allowed", "{taken}");
}

#[test]
fn an_owner_with_ed25519_alone_signs_and_checks_as_before() {
    let (owner, agent) = (who(1), who(2));
    let plain = sign(
        &owner,
        issue(
            &body(),
            CARD_ID,
            STORE_ID,
            NOW,
            &owner.did,
            &agent.did,
            "acme-dev",
        )
        .unwrap()["intent"]
            .clone(),
        None,
        3600,
    );
    let (request, _) = filed(&plain, &agent);
    // An ML-DSA-44 secret given for such a card is not used: the yes follows
    // the card.
    let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
    let made = crate::job_approval::build_json(&json!({
        "card": plain, "request": request, "now": NOW, "seed": seed_hex(&owner),
        "mldsaSecretKey": secret_b64(&ml),
    }))
    .unwrap()["approval"]
        .clone();
    assert!(made["proof"].is_object(), "{made}");
    crate::job_approval::verify(&made, &plain, &request, NOW).unwrap();
    // A yes with a proof set for a card that names no ML-DSA key is refused.
    let set = resigned(&made, &owner, &ml);
    assert!(crate::job_approval::verify(&set, &plain, &request, NOW).is_err());
    let stopped =
        crate::job_approval::stop_build_json(&json!({"card": plain, "seed": seed_hex(&owner)}))
            .unwrap()["stop"]
            .clone();
    assert!(stopped["proof"].is_object());
    crate::job_approval::verify_stop(&stopped, &plain, NOW).unwrap();
    let set = resigned(&stopped, &owner, &ml);
    assert!(crate::job_approval::verify_stop(&set, &plain, NOW).is_err());
}

// --- The stop -----------------------------------------------------------------

#[test]
fn a_stop_for_a_card_with_both_proofs_carries_both() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let good = stop(&o, &card);
    crate::job_approval::verify_stop(&good, &card, NOW).unwrap();
    let other = owner(1);
    let card_b = dual_card(&o, &agent, CARD_B);
    let stop_b = stop(&o, &card_b);
    for (what, bad) in [
        ("the ML-DSA proof stripped", stripped(&good)),
        (
            "an ML-DSA proof from another key",
            resigned(&good, &o.who, &other.ml),
        ),
        (
            "the ML-DSA proof of another stop",
            with_mldsa_of(&good, &stop_b),
        ),
        ("a forged ML-DSA proof", forged(&good)),
        ("the proofs in the other order", swapped_order(&good)),
        ("a stop with both proofs for another card", stop_b.clone()),
    ] {
        assert!(
            crate::job_approval::verify_stop(&bad, &card, NOW).is_err(),
            "{what}"
        );
        let mut counter = Counter::new(STORE_ID, "").unwrap();
        assert!(counter.stop_with(&bad, &card, NOW).is_err(), "{what}");
    }
    let mut counter = Counter::new(STORE_ID, "").unwrap();
    counter.stop_with(&good, &card, NOW).unwrap();
}

// --- The guard: the card's key, and a pinned key --------------------------------

/// One round of the core guard loop for `credential` under `policy`, before
/// the mark.
fn guard_says(policy: &Value, credential: &Value, args: &Value) -> Value {
    let call = call_of("crm_lookup", args);
    crate::guard::rules_json(&json!({
        "fn": "step", "policy": policy.to_string(), "credential": credential.to_string(),
        "call": {"action": call["action"], "resource": call["resource"], "target": "acme-dev"},
        "now": NOW, "revokedList": null, "can": [], "answers": {},
        "job": {"storeId": STORE_ID, "arguments": args},
    }))
    .unwrap()
}

#[test]
fn the_guard_checks_both_proofs_and_a_pin_stops_a_downgrade() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let roots = json!([o.who.did]);
    let policy = |pins: Value| {
        // The agent signs with Ed25519 alone here, so this guard opts out
        // for the agent's own call. The card's proofs are still checked.
        json!({"version": 1, "target": "acme-dev", "trust": {"roots": roots, "keys": pins},
               "credential": {"requirePostQuantum": false},
               "rules": [{"did": "*", "allow": [{"action": "*", "resource": "job:*/*"}]}]})
    };
    // An honest signer refuses to sign under a card whose proofs do not fit,
    // so a call under such a card is made by hand: the agent's call under the
    // whole card, with the card in its chain swapped, signed again.
    let whole = call_cred(&agent, core::slice::from_ref(&card), "crm_lookup", &args);
    let on = |grant: &Value| {
        if grant == &card {
            return whole.clone();
        }
        if crate::job::job_of(grant)
            .and_then(|j| j.get("mldsaPublicKey"))
            .is_none()
        {
            return call_cred(&agent, core::slice::from_ref(grant), "crm_lookup", &args);
        }
        let mut made = whole.clone();
        made["credentialSubject"]["delegationChain"][0]["parentCredential"] = grant.clone();
        made.as_object_mut().unwrap().remove("proof");
        let opts = crate::data_integrity::BuildProofOptions::new(
            crate::verification_method::ed25519_method(&agent.did),
            NOW,
        );
        crate::data_integrity::sign(&made, &agent.seed, &opts).unwrap()
    };
    let took = |answer: &Value| answer["next"] == "mark" || answer["next"] == "take";
    // With no pin, the card's own key checks its ML-DSA proof.
    let fine = guard_says(&policy(json!({})), &on(&card), &args);
    assert!(took(&fine), "{fine}");
    let stripped_card = stripped(&card);
    let answer = guard_says(&policy(json!({})), &on(&stripped_card), &args);
    assert_eq!(answer["next"], "done", "{answer}");
    assert_eq!(answer["decision"]["allowed"], false);

    // A pin of the owner's ML-DSA key: the card's own key must be it, and
    // a card that drops the ML-DSA proof (and the key) is refused.
    let ed = crate::multikey::encode_ed25519_public(
        &crate::keys::Ed25519KeyPair::from_seed_slice(&o.who.seed)
            .unwrap()
            .public_key(),
    )
    .unwrap();
    let pinned = |ml: &str| json!({o.who.did.clone(): {"ed25519": ed, "mldsa": ml}});
    let answer = guard_says(&policy(pinned(&o.key)), &on(&card), &args);
    assert!(took(&answer), "{answer}");
    let other = owner(1);
    let answer = guard_says(&policy(pinned(&other.key)), &on(&card), &args);
    assert_eq!(answer["decision"]["allowed"], false, "{answer}");
    let plain = sign(&o.who, intent(&o, &agent, CARD_ID, None), None, 3600);
    let answer = guard_says(&policy(pinned(&o.key)), &on(&plain), &args);
    assert_eq!(answer["decision"]["allowed"], false, "{answer}");
    let answer = guard_says(&policy(json!({})), &on(&plain), &args);
    assert!(took(&answer), "{answer}");
}

/// `credential.requirePostQuantumJobCards` asks for the owner's pinned
/// ML-DSA key and nothing of the agent: a pinned owner's card lets the
/// agent's Ed25519-only calls through, and a card whose owner is not pinned,
/// or is pinned with Ed25519 alone, or under another key, is refused.
#[test]
fn require_post_quantum_job_cards_asks_the_owners_pin_and_not_the_agents() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let call = call_cred(&agent, core::slice::from_ref(&card), "crm_lookup", &args);
    // The agent's call carries the Ed25519 proof alone.
    let suites = crate::proof_json::proof_suites(&call);
    assert_eq!(
        suites,
        vec![crate::data_integrity::CRYPTOSUITE_ID],
        "{call}"
    );
    let ed = crate::multikey::encode_ed25519_public(
        &crate::keys::Ed25519KeyPair::from_seed_slice(&o.who.seed)
            .unwrap()
            .public_key(),
    )
    .unwrap();
    let policy = |pins: Value, on: bool| {
        json!({"version": 1, "target": "acme-dev",
               "trust": {"roots": [o.who.did], "keys": pins},
               "credential": {"requirePostQuantum": false, "requirePostQuantumJobCards": on},
               "rules": [{"did": "*", "allow": [{"action": "*", "resource": "job:*/*"}]}]})
    };
    let took = |answer: &Value| answer["next"] == "mark" || answer["next"] == "take";
    let pinned = json!({o.who.did.clone(): {"ed25519": ed, "mldsa": o.key}});
    let answer = guard_says(&policy(pinned, true), &call, &args);
    assert!(took(&answer), "{answer}");

    let refused = |pins: Value, why: &str| {
        let answer = guard_says(&policy(pins, true), &call, &args);
        assert_eq!(answer["decision"]["allowed"], false, "{answer}");
        assert_eq!(
            answer["decision"]["code"],
            crate::job::CODE_NO_CARD,
            "{answer}"
        );
        let detail = answer["decision"]["detail"].as_str().unwrap_or_default();
        assert!(detail.contains(why), "{answer}");
    };
    refused(json!({}), "has no ML-DSA key pinned");
    refused(
        json!({o.who.did.clone(): {"ed25519": ed}}),
        "has no ML-DSA key pinned",
    );
    // Off, the same unpinned card is used as before.
    assert!(took(&guard_says(&policy(json!({}), false), &call, &args)));

    // The rule itself, as `job.guard` takes it: a pin under another key is
    // refused even where the chain was not checked against it.
    let step = |pins: Value| {
        crate::job_guard::guard_json(&json!({
            "fn": "job.guard", "credential": call,
            "call": call_of("crm_lookup", &args),
            "storeId": STORE_ID, "pinnedOwners": pins,
        }))
        .unwrap()
    };
    assert!(took(&step(json!({o.who.did.clone(): o.key}))));
    assert!(took(&step(Value::Null)));
    let other = owner(9);
    let answer = step(json!({o.who.did.clone(): other.key}));
    assert_eq!(answer["decision"]["allowed"], false, "{answer}");
    assert!(answer["decision"]["detail"]
        .as_str()
        .unwrap_or_default()
        .contains("does not name the ML-DSA key pinned"));
    let answer = step(json!({}));
    assert_eq!(answer["decision"]["allowed"], false, "{answer}");
    assert!(crate::job_guard::guard_json(&json!({
        "fn": "job.guard", "credential": call, "call": {}, "pinnedOwners": "yes"
    }))
    .is_err());
}

// --- The shared vector --------------------------------------------------------

fn edge_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/job/edge.json")
}

/// Write the `postQuantum` part of test-vectors/job/edge.json, keeping the
/// rest: `cargo test --lib write_the_post_quantum_cases -- --ignored`.
#[test]
#[ignore]
fn write_the_post_quantum_cases() {
    let (o, agent) = (owner(1), who(2));
    let other = owner(1);
    let card = dual_card(&o, &agent, CARD_ID);
    let card_b = dual_card(&o, &agent, CARD_B);
    let plain = sign(&o.who, intent(&o, &agent, CARD_ID, None), None, 3600);
    let args = json!({"env": "prod"});
    let call = call_of("deploy", &args);
    let cred = call_cred(&agent, core::slice::from_ref(&card), "deploy", &args);
    let (request, checked) = filed(&card, &agent);
    let (request_b, _) = filed(&card_b, &agent);
    let good = yes(&o, &card, &request);
    let yes_b = yes(&o, &card_b, &request_b);
    let good_stop = stop(&o, &card);
    let stop_b = stop(&o, &card_b);
    let plain_stop =
        crate::job_approval::stop_build_json(&json!({"card": plain, "seed": seed_hex(&o.who)}))
            .unwrap()["stop"]
            .clone();

    let mut cases: Vec<Value> = Vec::new();
    let mut card_case = |what: &str, grant: &Value| {
        let request = json!({"fn": "job.check", "credential": cred, "chain": [grant],
                             "call": call, "storeId": STORE_ID});
        let answer = crate::job::rules_json(&request).unwrap();
        cases.push(json!({"what": what, "request": request, "answer": answer}));
    };
    card_case("a card with both proofs", &card);
    card_case("a card with the ML-DSA proof stripped", &stripped(&card));
    card_case(
        "a card whose ML-DSA proof was made with another key",
        &dual(&o.who, &other.ml, intent(&o, &agent, CARD_ID, Some(&o.key))),
    );
    card_case(
        "a card with the ML-DSA proof of another card",
        &with_mldsa_of(&card, &card_b),
    );
    card_case(
        "a card with a valid Ed25519 proof and a forged ML-DSA proof",
        &forged(&card),
    );
    card_case(
        "a card with its two proofs in the other order",
        &swapped_order(&card),
    );
    card_case(
        "a card with a proof set that names no ML-DSA key",
        &dual(&o.who, &o.ml, intent(&o, &agent, CARD_ID, None)),
    );
    let refused = |request: Value, what: &str| -> Value {
        let error = crate::job::rules_json(&request).unwrap_err().to_string();
        let error = error.trim_start_matches("json error: ").to_string();
        json!({"what": what, "request": request, "error": error})
    };
    let approval = |a: &Value| {
        json!({"fn": "approval.verify", "approval": a, "card": card, "request": request,
               "now": NOW})
    };
    let ok = |request: Value, what: &str| -> Value {
        let answer = crate::job::rules_json(&request).unwrap();
        json!({"what": what, "request": request, "answer": answer})
    };
    cases.push(ok(approval(&good), "a yes with both proofs"));
    cases.push(refused(
        approval(&stripped(&good)),
        "a yes with the ML-DSA proof stripped",
    ));
    cases.push(refused(
        approval(&resigned(&good, &o.who, &other.ml)),
        "a yes whose ML-DSA proof was made with another key",
    ));
    cases.push(refused(
        approval(&with_mldsa_of(&good, &yes_b)),
        "a yes with the ML-DSA proof of another yes",
    ));
    cases.push(refused(
        approval(&forged(&good)),
        "a yes with a valid Ed25519 proof and a forged ML-DSA proof",
    ));
    cases.push(refused(
        approval(&swapped_order(&good)),
        "a yes with its two proofs in the other order",
    ));
    cases.push(refused(
        approval(&yes_b),
        "a yes with both proofs for another card",
    ));
    let stop_req = |s: &Value, c: &Value| json!({"fn": "job.stopVerify", "stop": s, "card": c, "now": NOW, "storeId": STORE_ID});
    cases.push(ok(stop_req(&good_stop, &card), "a stop with both proofs"));
    cases.push(refused(
        stop_req(&stripped(&good_stop), &card),
        "a stop with the ML-DSA proof stripped",
    ));
    cases.push(refused(
        stop_req(&resigned(&good_stop, &o.who, &other.ml), &card),
        "a stop whose ML-DSA proof was made with another key",
    ));
    cases.push(refused(
        stop_req(&with_mldsa_of(&good_stop, &stop_b), &card),
        "a stop with the ML-DSA proof of another stop",
    ));
    cases.push(refused(
        stop_req(&forged(&good_stop), &card),
        "a stop with a valid Ed25519 proof and a forged ML-DSA proof",
    ));
    cases.push(refused(
        stop_req(&stop_b, &card),
        "a stop with both proofs for another card",
    ));
    cases.push(refused(
        stop_req(&resigned(&plain_stop, &o.who, &o.ml), &plain),
        "a stop with a proof set for a card that names no ML-DSA key",
    ));
    let take = |a: &Value| {
        json!({"fn": "job.takeStep", "check": checked, "arguments": args, "stored": {},
               "credentialSeen": false, "stopped": false, "request": request,
               "approval": a, "now": NOW})
    };
    cases.push(ok(take(&good), "the counter takes a yes with both proofs"));
    cases.push(ok(
        take(&stripped(&good)),
        "the counter asks again on a yes with the ML-DSA proof stripped",
    ));
    cases.push(refused(
        json!({"fn": "approval.build", "card": card, "request": request, "now": NOW,
               "seed": seed_hex(&o.who)}),
        "the owner's seed alone cannot sign a yes for a card that names an ML-DSA key",
    ));
    cases.push(ok(
        json!({"fn": "job.issue", "body": body(), "cardId": CARD_ID, "storeId": STORE_ID,
               "nowIso": NOW, "ownerDid": o.who.did, "agentDid": agent.did,
               "target": "acme-dev", "mldsaPublicKey": o.key}),
        "a card that names the owner's ML-DSA key",
    ));
    cases.push(refused(
        json!({"fn": "job.issue", "body": body(), "cardId": CARD_ID, "storeId": STORE_ID,
               "nowIso": NOW, "ownerDid": o.who.did, "agentDid": agent.did,
               "target": "acme-dev", "mldsaPublicKey": "zNotAKey"}),
        "a card that names something that is not an ML-DSA key",
    ));
    // A card on its own, as a screen that shows the owner's jobs checks it.
    let card_verify = |c: &Value| json!({"fn": "job.cardVerify", "card": c});
    cases.push(ok(
        card_verify(&card),
        "the owner signed a card with both proofs",
    ));
    cases.push(ok(
        card_verify(&plain),
        "the owner signed a card with Ed25519 alone",
    ));
    for (what, bad) in [
        ("the ML-DSA proof stripped", stripped(&card)),
        ("a forged ML-DSA proof", forged(&card)),
        (
            "the ML-DSA proof of another card",
            with_mldsa_of(&card, &card_b),
        ),
        ("its two proofs in the other order", swapped_order(&card)),
        (
            "an ML-DSA proof made with another key",
            dual(&o.who, &other.ml, intent(&o, &agent, CARD_ID, Some(&o.key))),
        ),
    ] {
        cases.push(refused(card_verify(&bad), &format!("a card with {what}")));
    }
    // What the verifier knows apart from the card: a pinned key, and
    // requirePostQuantum.
    let mallory = owner(3);
    let theirs = dual(
        &o.who,
        &mallory.ml,
        intent(&o, &agent, CARD_ID, Some(&mallory.key)),
    );
    let pinned =
        |c: &Value| json!({"fn": "job.cardVerify", "card": c, "ownerMldsaPublicKey": o.key});
    cases.push(ok(
        card_verify(&theirs),
        "with no pin, a card that names someone else's ML-DSA key passes on its Ed25519 proof",
    ));
    cases.push(refused(
        pinned(&theirs),
        "a card that names someone else's ML-DSA key, when the owner's key is pinned",
    ));
    cases.push(ok(
        pinned(&card),
        "a card with both proofs under the pinned key",
    ));
    cases.push(refused(
        pinned(&plain),
        "a card with Ed25519 alone, when the owner's ML-DSA key is pinned",
    ));
    cases.push(refused(
        json!({"fn": "job.cardVerify", "card": card, "requirePostQuantum": true}),
        "requirePostQuantum with no pinned key refuses a card with both proofs",
    ));
    cases.push(ok(
        json!({"fn": "job.cardVerify", "card": card, "requirePostQuantum": true,
               "ownerMldsaPublicKey": o.key}),
        "requirePostQuantum with the owner's key pinned",
    ));
    cases.push(refused(
        json!({"fn": "approval.verify", "approval": good, "card": card, "request": request,
               "now": NOW, "requirePostQuantum": true}),
        "requirePostQuantum with no pinned key refuses a yes with both proofs",
    ));
    cases.push(ok(
        json!({"fn": "approval.verify", "approval": good, "card": card, "request": request,
               "now": NOW, "requirePostQuantum": true, "ownerMldsaPublicKey": o.key}),
        "requirePostQuantum with the owner's key pinned, for a yes",
    ));
    cases.push(refused(
        json!({"fn": "job.stopVerify", "stop": good_stop, "card": card, "now": NOW,
               "storeId": STORE_ID, "requirePostQuantum": true}),
        "requirePostQuantum with no pinned key refuses a stop with both proofs",
    ));
    let mut changed = plain.clone();
    changed["credentialSubject"]["intent"]["policy"]["job"]["title"] = json!("Pay everyone");
    cases.push(refused(
        card_verify(&changed),
        "a card with Ed25519 alone whose text was changed",
    ));

    let path = edge_path();
    let mut v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    v["postQuantum"] = json!({
        "about": [
            "Cards, yeses and stops of an owner who signs with Ed25519 and ML-DSA-44: two separate proofs, the Ed25519 proof then the ML-DSA proof, never one composite proof. The card names the owner's ML-DSA key in policy.job.mldsaPublicKey, and every yes and stop for it must carry both proofs, the second under that key.",
            "Each case is one core job rule: run 'request' (its 'fn' names the rule). A case with 'answer' gives exactly that answer. A case with 'error' is refused, and the error says that text.",
            "The cards come with the call apart ('chain'). A card that drops its ML-DSA proof, carries one from another key or another card, carries a forged one, has its two proofs in the other order, or carries a proof set while naming no key, is refused (job_no_card). job.cardVerify checks a card on its own the same way. approval.verify, job.stopVerify and job.cardVerify also take ownerMldsaPublicKey (a pin: the card must name that very key) and requirePostQuantum (refuse when no key is pinned, since a key the card names for itself is only as strong as its Ed25519 proof). The same holds for a yes and for a stop, and a yes or stop with both proofs for another card is refused too. At the counter, a yes with the ML-DSA proof stripped is no yes, and the call is asked about again.",
            "Made by the Rust core: cargo test --lib write_the_post_quantum_cases -- --ignored."
        ],
        "ownerMldsaPublicKey": o.key,
        "card": card,
        "cases": cases,
    });
    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

/// The `postQuantum` cases of the edge vector, played on the core's job rules.
#[test]
fn the_post_quantum_cases_play_on_the_core() {
    let v: Value = serde_json::from_slice(&std::fs::read(edge_path()).unwrap()).unwrap();
    let cases = v["postQuantum"]["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let got = crate::job::rules_json(&case["request"]);
        match case.get("answer") {
            Some(answer) => assert_eq!(&got.unwrap(), answer, "{}", case["what"]),
            None => {
                let error = got.unwrap_err().to_string();
                let want = case["error"].as_str().unwrap();
                assert!(error.contains(want), "{}: {error}", case["what"]);
            }
        }
    }
}

/// Revoking a card file checks its two proofs, the second under the key the
/// card names, unless a pin gives another.
#[test]
fn revoking_a_card_checks_both_proofs() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let none = json!({});
    assert_eq!(crate::revoking::signed_problem(&card, &none, false), None);
    assert!(crate::revoking::signed_problem(&stripped(&card), &none, false).is_some());
    assert!(crate::revoking::signed_problem(&forged(&card), &none, false).is_some());
    let other = owner(1);
    let pinned = json!({o.who.did.clone(): {"mldsa": other.key}});
    assert!(crate::revoking::signed_problem(&card, &pinned, false).is_some());
}

/// Someone who could forge the owner's Ed25519 signature: they sign a card
/// that names their own ML-DSA key, and make its second proof with it.
fn forged_with_own_key(o: &Owner, agent: &Who, mallory: &Owner) -> Value {
    dual(
        &o.who,
        &mallory.ml,
        intent(o, agent, CARD_ID, Some(&mallory.key)),
    )
}

/// A pin is the key: a card that names someone else's ML-DSA key, with
/// both proofs checking out under the keys it names, is refused once the
/// owner's key is pinned. Without a pin it passes: a key the card names for
/// itself is only as strong as its Ed25519 proof.
#[test]
fn a_card_naming_an_attackers_mldsa_key_is_refused_when_the_owner_is_pinned() {
    let (o, agent, mallory) = (owner(1), who(2), owner(3));
    let card = forged_with_own_key(&o, &agent, &mallory);
    let verify = |trust: OwnerTrust<'_>| crate::job_approval::verify_card_with(&card, trust);
    assert!(verify(OwnerTrust::default()).is_ok());
    let pinned = OwnerTrust {
        mldsa: Some(&o.key),
        require_post_quantum: false,
    };
    let why = verify(pinned).unwrap_err().to_string();
    assert!(why.contains("other than the one pinned"), "{why}");
    // The owner's own card passes under the same pin; one that lost its
    // ML-DSA proof and the key name is refused.
    let good = dual_card(&o, &agent, CARD_ID);
    assert!(crate::job_approval::verify_card_with(&good, pinned).is_ok());
    let plain = sign(&o.who, intent(&o, &agent, CARD_ID, None), None, 3600);
    assert!(crate::job_approval::verify_card_with(&plain, pinned).is_err());

    // The chain check: the owner's pinned key refuses the forged card.
    let args = json!({"customer_id": "C1"});
    let mut on = call_cred(&agent, core::slice::from_ref(&good), "crm_lookup", &args);
    on["credentialSubject"]["delegationChain"][0]["parentCredential"] = card.clone();
    let roots = vec![o.who.did.clone()];
    let mut pins = BTreeMap::new();
    pins.insert(
        o.who.did.clone(),
        crate::decision::mldsa_key_from_json(&json!(o.key)).unwrap(),
    );
    let opts = crate::delegation::ChainOptions {
        trusted_root: Some(&roots),
        mldsa_keys: Some(&pins),
        ..Default::default()
    };
    assert!(crate::delegation::verify_delegation_chain_with(&on, NOW, 30, &opts).is_some());
}

/// `requirePostQuantum` refuses a card, a yes or a stop whose owner has no
/// pinned ML-DSA key, even one whose two proofs check out under the key
/// the card names; with the pin, they pass.
#[test]
fn require_post_quantum_with_no_pin_refuses_the_card_the_yes_and_the_stop() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let (request, _) = filed(&card, &agent);
    let good = yes(&o, &card, &request);
    let good_stop = stop(&o, &card);
    let required = OwnerTrust {
        mldsa: None,
        require_post_quantum: true,
    };
    let pinned = OwnerTrust {
        mldsa: Some(&o.key),
        require_post_quantum: true,
    };
    for trust in [required, pinned] {
        let ok = trust.mldsa.is_some();
        let card_ok = crate::job_approval::verify_card_with(&card, trust);
        let yes_ok = crate::job_approval::verify_with(&good, &card, &request, NOW, trust);
        let stop_ok = crate::job_approval::verify_stop_with(&good_stop, &card, NOW, trust);
        assert_eq!(card_ok.is_ok(), ok, "{card_ok:?}");
        assert_eq!(yes_ok.is_ok(), ok, "{yes_ok:?}");
        assert_eq!(stop_ok.is_ok(), ok, "{stop_ok:?}");
        if !ok {
            assert!(card_ok
                .unwrap_err()
                .to_string()
                .contains("no ML-DSA key is pinned"));
        }
    }
    // The chain check with `require_pq`: the card's own key counts for
    // nothing, a pinned one does.
    let args = json!({"customer_id": "C1"});
    let on = call_cred(&agent, core::slice::from_ref(&card), "crm_lookup", &args);
    let roots = vec![o.who.did.clone()];
    let none = crate::delegation::ChainOptions {
        trusted_root: Some(&roots),
        require_pq: true,
        ..Default::default()
    };
    assert!(crate::delegation::verify_delegation_chain_with(&on, NOW, 30, &none).is_some());
    let mut pins = BTreeMap::new();
    pins.insert(
        o.who.did.clone(),
        crate::decision::mldsa_key_from_json(&json!(o.key)).unwrap(),
    );
    let with_pin = crate::delegation::ChainOptions {
        trusted_root: Some(&roots),
        mldsa_keys: Some(&pins),
        require_pq: true,
        ..Default::default()
    };
    assert_eq!(
        crate::delegation::verify_delegation_chain_with(&on, NOW, 30, &with_pin),
        None
    );
}

/// A plain verify of a card with no key handed over checks its second proof
/// under the key the card names, so the proof cannot be stripped; with
/// requirePostQuantum and no pin, the card's own key counts for nothing.
#[test]
fn a_plain_verify_of_a_card_uses_the_key_it_names() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let decide = |c: &Value, extra: Value| {
        let mut request = json!({"credential": c, "now": NOW, "checkStatus": false,
                                 "credentialRole": "grant"});
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        crate::decision::decide_json(&request).unwrap()["valid"] == json!(true)
    };
    let opt_out = || json!({"requirePostQuantum": false});
    assert!(decide(&card, opt_out()));
    assert!(!decide(&stripped(&card), opt_out()));
    assert!(!decide(&forged(&card), opt_out()));
    // By default post-quantum is required: the card's own key counts for nothing.
    assert!(!decide(&card, json!({})));
    assert!(!decide(&card, json!({"requirePostQuantum": true})));
    assert!(decide(
        &card,
        json!({"requirePostQuantum": true, "mldsaKeys": {o.who.did.clone(): o.key}})
    ));
    let mallory = owner(3);
    let theirs = forged_with_own_key(&o, &agent, &mallory);
    assert!(!decide(
        &theirs,
        json!({"mldsaKeys": {o.who.did.clone(): o.key}})
    ));
}

/// With the post-quantum default, the guard checks the card and the agent's
/// call under pinned keys only: the owner's pin and the agent's pin, each
/// with both keys. The key the card names for itself counts for nothing.
#[test]
fn by_default_the_guard_asks_both_pins_and_both_proofs() {
    let (o, agent) = (owner(1), owner(2));
    let card = dual_card(&o, &agent.who, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let resource = crate::job::call_resource(CARD_ID, &args).unwrap();
    let req = IssueRequest {
        issuer_did: agent.who.did.clone(),
        intent: json!({"action": "crm_lookup", "target": "acme-dev", "resource": resource}),
        now: NOW.into(),
        valid_seconds: Some(300),
        parent_credential: Some(Value::Array(vec![card.clone()])),
        ..Default::default()
    };
    let call = issue_credential_dual(&req, &agent.who.seed, &agent.ml).unwrap();
    let ed = |w: &Who| {
        crate::multikey::encode_ed25519_public(
            &crate::keys::Ed25519KeyPair::from_seed_slice(&w.seed)
                .unwrap()
                .public_key(),
        )
        .unwrap()
    };
    let pin = |w: &Owner| json!({"ed25519": ed(&w.who), "mldsa": w.key});
    let policy = |pins: Value| {
        json!({"version": 1, "target": "acme-dev", "trust": {"roots": [o.who.did], "keys": pins},
               "rules": [{"did": "*", "allow": [{"action": "*", "resource": "job:*/*"}]}]})
    };
    let took = |answer: &Value| answer["next"] == "mark" || answer["next"] == "take";
    let both = json!({o.who.did.clone(): pin(&o), agent.who.did.clone(): pin(&agent)});
    let answer = guard_says(&policy(both), &call, &args);
    assert!(took(&answer), "{answer}");
    // The agent is not pinned: under a pinned owner's card its Ed25519 proof
    // decides, and the answer says so.
    let answer = guard_says(&policy(json!({o.who.did.clone(): pin(&o)})), &call, &args);
    assert!(took(&answer), "{answer}");
    // The owner is not pinned: the key the card names is not enough.
    let answer = guard_says(
        &policy(json!({agent.who.did.clone(): pin(&agent)})),
        &call,
        &args,
    );
    assert_eq!(answer["decision"]["allowed"], false, "{answer}");
    // The agent's call with the Ed25519 proof alone is refused.
    let plain = call_cred(
        &agent.who,
        core::slice::from_ref(&card),
        "crm_lookup",
        &args,
    );
    let both = json!({o.who.did.clone(): pin(&o), agent.who.did.clone(): pin(&agent)});
    let answer = guard_says(&policy(both), &plain, &args);
    assert_eq!(answer["decision"]["allowed"], false, "{answer}");
}

/// With the post-quantum default, a call with the Ed25519 proof alone is let
/// through only under a card whose owner the guard pins with the ML-DSA key
/// the card names, and only when nothing names the agent's own ML-DSA key.
#[test]
fn only_a_call_under_a_pinned_owners_card_may_carry_ed25519_alone() {
    let (o, agent) = (owner(1), who(2));
    let card = dual_card(&o, &agent, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let call = call_cred(&agent, core::slice::from_ref(&card), "crm_lookup", &args);
    let ed = |w: &Who| {
        crate::multikey::encode_ed25519_public(
            &crate::keys::Ed25519KeyPair::from_seed_slice(&w.seed)
                .unwrap()
                .public_key(),
        )
        .unwrap()
    };
    let policy = |pins: Value| {
        json!({"version": 1, "target": "acme-dev",
               "trust": {"roots": [o.who.did], "keys": pins},
               "rules": [{"did": "*", "allow": [{"action": "*", "resource": "job:*/*"},
                                                {"action": "*", "resource": "db:customers"}]}]})
    };
    let pinned = json!({o.who.did.clone(): {"ed25519": ed(&o.who), "mldsa": o.key}});
    let refused = |policy: &Value, note: Option<&str>| {
        let answer = guard_says(policy, &call, &args);
        assert_eq!(answer["decision"]["allowed"], false, "{answer}");
        let said = answer["decision"]["note"].as_str().unwrap_or_default();
        assert!(note.is_none_or(|note| said.starts_with(note)), "{answer}");
    };
    refused(&policy(json!({})), None);
    refused(
        &policy(json!({o.who.did.clone(): {"ed25519": ed(&o.who)}})),
        None,
    );
    refused(
        &policy(json!({o.who.did.clone(): {"ed25519": ed(&o.who), "mldsa": owner(1).key}})),
        None,
    );
    // This card names no key of the agent: the owner's pin is enough, and so is
    // a policy that takes one signature.
    let mut lax = policy(pinned.clone());
    lax["credential"] = json!({"requirePostQuantum": false});
    for policy in [&policy(pinned.clone()), &lax] {
        let answer = guard_says(policy, &call, &args);
        assert!(
            answer["next"] == "mark" || answer["next"] == "take",
            "{answer}"
        );
    }
    // A card that names it: the same call is refused, whatever the policy.
    let mut naming = card["credentialSubject"]["intent"].clone();
    naming["delegateeKeys"] = json!({ "mldsa": owner(2).key });
    let naming = dual(&o.who, &o.ml, naming);
    let call = call_cred(
        &agent,
        core::slice::from_ref(&naming),
        "crm_lookup",
        &json!({"customer_id": "C1"}),
    );
    for (policy, note) in [
        (&policy(pinned.clone()), crate::guard::NOTE_ONE_SIGNATURE),
        (&lax, ""),
    ] {
        let answer = guard_says(policy, &call, &args);
        assert_eq!(answer["decision"]["allowed"], false, "{answer}");
        let said = answer["decision"]["note"].as_str().unwrap_or_default();
        assert!(said.starts_with(note), "{answer}");
    }
    let mut policy = policy(pinned);
    policy["trust"]["roots"] = json!([o.who.did, agent.did]);
    // An Ed25519-only call under no card, from a trusted did:key root with no
    // ML-DSA pin: refused too.
    let plain = sign(
        &agent,
        json!({"action": "crm_lookup", "target": "acme-dev", "resource": "db:customers"}),
        None,
        300,
    );
    let answer = crate::guard::rules_json(&json!({
        "fn": "step", "policy": policy.to_string(), "credential": plain.to_string(),
        "call": {"action": "crm_lookup", "resource": "db:customers", "target": "acme-dev"},
        "now": NOW, "revokedList": null, "can": [], "answers": {},
    }))
    .unwrap();
    assert_eq!(answer["decision"]["allowed"], false, "{answer}");
    assert_eq!(
        answer["decision"]["reason"], "credential did not verify",
        "{answer}"
    );
    // The server's own log note names the missing pin and how to add it; the
    // caller's detail says no more than before.
    let note = answer["decision"]["note"].as_str().unwrap_or_default();
    assert!(
        note.starts_with(crate::guard::NOTE_NO_MLDSA_PIN),
        "{answer}"
    );
    assert!(
        note.contains(&format!("\"{}\": {{\"ed25519\"", agent.did)),
        "{answer}"
    );
    assert_eq!(
        answer["decision"]["detail"],
        crate::guard::DETAIL_FAILED,
        "{answer}"
    );
    assert!(
        answer["decision"]["log"]
            .as_str()
            .unwrap_or_default()
            .contains("trust.keys"),
        "{answer}"
    );
}

/// Under a card whose owner's ML-DSA key is held, an agent whose ML-DSA key is
/// not known is checked on its Ed25519 proof, and the answer names it. A
/// caller that does not ask for this, or that lacks the owner's key, or that
/// asks for a post-quantum proof, refuses as before.
#[test]
fn an_unknown_mldsa_key_below_a_pinned_card_is_said_and_never_counted_as_checked() {
    let (o, lead, helper) = (owner(1), owner(2), owner(3));
    let card = dual_card(&o, &lead.who, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let two = |by: &Owner, chain: &[Value], intent: Value| {
        let req = IssueRequest {
            issuer_did: by.who.did.clone(),
            intent,
            now: NOW.into(),
            valid_seconds: Some(300),
            parent_credential: Some(Value::Array(chain.to_vec())),
            ..Default::default()
        };
        issue_credential_dual(&req, &by.who.seed, &by.ml).unwrap()
    };
    let to_run = json!({"action": "crm_lookup", "target": "acme-dev",
                        "resource": crate::job::call_resource(CARD_ID, &args).unwrap()});
    let call = two(&lead, core::slice::from_ref(&card), to_run.clone());
    let ask = |c: &Value, extra: Value| {
        let mut request = json!({
            "credential": c, "now": NOW, "checkStatus": false, "requirePostQuantum": false,
            "trustedRoot": [o.who.did], "mldsaKeys": {o.who.did.clone(): o.key},
            "mldsaMayBeUncheckedUnderCard": true, "callersByName": [],
        });
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        crate::decision::decide_json(&request)
    };
    let valid = |c: &Value, extra: Value| ask(c, extra).is_ok_and(|a| a["valid"] == true);

    let said = ask(&call, json!({})).unwrap();
    assert_eq!(said["valid"], true, "{said}");
    assert_eq!(said["oneSignature"], json!([lead.who.did]));
    assert_eq!(said["mldsaNotChecked"], json!([lead.who.did]));
    assert!(said.get("issuerMldsaKey").is_none(), "{said}");
    // The same call with the ML-DSA proof taken off, and one whose ML-DSA
    // proof no key made: the replay key is the same, so neither runs again.
    for other in [stripped(&call), forged(&call), swapped_order(&call)] {
        let again = ask(&other, json!({})).unwrap();
        assert_eq!(again["valid"], true, "{again}");
        assert_eq!(again["replay"]["key"], said["replay"]["key"]);
        assert_eq!(again["oneSignature"], json!([lead.who.did]));
    }
    assert!(ask(&stripped(&call), json!({}))
        .unwrap()
        .get("mldsaNotChecked")
        .is_none());

    // With the lead's key known, both proofs are needed and nothing is said.
    let known = json!({"mldsaKeys": {o.who.did.clone(): o.key, lead.who.did.clone(): lead.key}});
    let both = ask(&call, known.clone()).unwrap();
    assert_eq!(both["valid"], true, "{both}");
    assert!(both.get("oneSignature").is_none() && both["issuerMldsaKey"] == lead.key);
    assert!(!valid(&stripped(&call), known.clone()));
    assert!(!valid(&forged(&call), known.clone()));
    let wrong = json!({"mldsaKeys": {o.who.did.clone(): o.key, lead.who.did.clone(): helper.key}});
    assert!(!valid(&call, wrong));
    // A key that is there but cannot be used is no "unknown key".
    let unusable = json!({"mldsaKeys": {o.who.did.clone(): o.key, lead.who.did.clone(): "u"}});
    assert!(!valid(&call, unusable));

    // Nothing 5.0.0 refused for another reason is taken now.
    for (why, extra) in [
        (
            "not asked for",
            json!({"mldsaMayBeUncheckedUnderCard": false}),
        ),
        (
            "post-quantum asked for",
            json!({"requirePostQuantum": true}),
        ),
        ("the owner's key is not held", json!({"mldsaKeys": {}})),
        (
            "another key is held",
            json!({"mldsaKeys": {o.who.did.clone(): lead.key}}),
        ),
        (
            "ML-DSA asked for by name",
            json!({"requireSuites": ["mldsa44-jcs-2026"]}),
        ),
        ("another root", json!({"trustedRoot": [helper.who.did]})),
    ] {
        assert!(!valid(&call, extra), "{why}");
    }
    let mut bad = call.clone();
    bad["proof"][0]["proofValue"] = card["proof"][0]["proofValue"].clone();
    assert!(!valid(&bad, json!({})), "the Ed25519 proof does not hold");
    let mut changed = call.clone();
    changed["credentialSubject"]["intent"]["action"] = json!("deploy");
    assert!(!valid(&changed, json!({})));

    // The card itself always needs both proofs.
    let with_grant = |call: &Value, at: usize, grant: Value, by: &Owner| {
        let mut call = call.clone();
        call["credentialSubject"]["delegationChain"][at]["parentCredential"] = grant;
        resign(&call, &by.who)
    };
    assert!(valid(&with_grant(&call, 0, card.clone(), &lead), json!({})));
    for card in [stripped(&card), forged(&card)] {
        assert!(!valid(&with_grant(&call, 0, card, &lead), json!({})));
    }
    // A card that names no key, or a grant that is no card.
    let unnamed = dual(&o.who, &o.ml, intent(&o, &lead.who, CARD_ID, None));
    assert!(!valid(
        &two(&lead, core::slice::from_ref(&unnamed), to_run.clone()),
        json!({})
    ));

    // A card that names the lead's key: both proofs are needed again, and the
    // answer says nothing.
    let mut naming = card["credentialSubject"]["intent"].clone();
    naming["delegateeKeys"] = json!({ "mldsa": lead.key });
    let naming = dual(&o.who, &o.ml, naming);
    let call = two(&lead, core::slice::from_ref(&naming), to_run.clone());
    let said = ask(&call, json!({})).unwrap();
    assert_eq!(said["valid"], true, "{said}");
    assert!(said.get("oneSignature").is_none(), "{said}");
    assert_eq!(said["passport"]["keyNamedBy"], o.who.did.as_str());
    for bad in [stripped(&call), forged(&call)] {
        assert!(!valid(&bad, json!({})));
    }
    // And so does its grant to a helper. One that names the helper's key asks
    // for both of the helper's proofs too.
    for (names, one) in [(false, true), (true, false)] {
        let mut to_helper = naming["credentialSubject"]["intent"].clone();
        to_helper["delegatee"] = json!(helper.who.did);
        to_helper["delegateeKeys"] = json!({ "mldsa": helper.key });
        if !names {
            to_helper.as_object_mut().unwrap().remove("delegateeKeys");
        }
        let grant = two(&lead, core::slice::from_ref(&naming), to_helper);
        let chain = [naming.clone(), grant.clone()];
        let call = two(&helper, &chain, to_run.clone());
        let said = ask(&call, json!({})).unwrap();
        assert_eq!(said["valid"], true, "{said}");
        let alone = json!([helper.who.did]);
        assert_eq!(said.get("oneSignature"), one.then_some(&alone), "{said}");
        assert_eq!(valid(&stripped(&call), json!({})), one);
        for grant in [stripped(&grant), forged(&grant)] {
            assert!(!valid(&with_grant(&call, 1, grant, &helper), json!({})));
        }
        // A helper this server names itself needs a key it has for it.
        let by_name = json!({"callersByName": [helper.who.did]});
        assert!(!valid(&call, by_name.clone()) && !valid(&stripped(&call), by_name));
        // Whom the server names has to be said, as for any other chain.
        assert!(ask(&call, json!({ "callersByName": null })).is_err());
    }

    // A lead's grant with both proofs, below the card.
    let mut to_helper = card["credentialSubject"]["intent"].clone();
    to_helper["delegatee"] = json!(helper.who.did);
    let grant = two(&lead, core::slice::from_ref(&card), to_helper);
    let under = call_cred(
        &helper.who,
        &[card.clone(), grant.clone()],
        "crm_lookup",
        &args,
    );
    let said = ask(&under, json!({})).unwrap();
    assert_eq!(said["valid"], true, "{said}");
    assert_eq!(said["oneSignature"], json!([lead.who.did, helper.who.did]));
    assert_eq!(said["mldsaNotChecked"], json!([lead.who.did]));
    assert!(!valid(
        &under,
        json!({"mldsaMayBeUncheckedUnderCard": false})
    ));
    let with_lead = ask(&under, known.clone()).unwrap();
    assert_eq!(with_lead["oneSignature"], json!([helper.who.did]));
    // A wrong ML-DSA proof, with the lead's key known.
    let wrong = with_grant(&under, 1, forged(&grant), &helper);
    assert!(valid(&wrong, json!({})) && !valid(&wrong, known.clone()));
    assert!(!valid(
        &with_grant(&under, 1, stripped(&grant), &helper),
        known
    ));
    let mut bad = grant;
    bad["proof"][0]["proofValue"] = card["proof"][0]["proofValue"].clone();
    assert!(!valid(&with_grant(&under, 1, bad, &helper), json!({})));
}

/// Under a card that names no key of the lead, the lead's grant counts on its
/// Ed25519 proof. The key it names is then asked for, and vouches for nobody.
#[test]
fn a_key_named_on_an_ed25519_proof_is_asked_for_and_vouches_for_nobody() {
    let (o, lead, helper, last) = (owner(1), owner(2), owner(3), owner(4));
    let card = dual_card(&o, &lead.who, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let ask = |c: &Value, extra: Value| {
        let mut request = json!({
            "credential": c, "now": NOW, "checkStatus": false, "requirePostQuantum": false,
            "trustedRoot": [o.who.did], "mldsaKeys": {o.who.did.clone(): o.key},
            "mldsaMayBeUncheckedUnderCard": true, "callersByName": [],
        });
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        crate::decision::decide_json(&request).unwrap()
    };
    let under = |by: &Owner, chain: &[Value], intent: Value| {
        let req = IssueRequest {
            issuer_did: by.who.did.clone(),
            intent,
            now: NOW.into(),
            valid_seconds: Some(300),
            parent_credential: Some(Value::Array(chain.to_vec())),
            ..Default::default()
        };
        issue_credential_dual(&req, &by.who.seed, &by.ml).unwrap()
    };
    let to = |who: &Owner| {
        let mut intent = card["credentialSubject"]["intent"].clone();
        intent["delegatee"] = json!(who.who.did);
        intent["delegateeKeys"] = json!({ "mldsa": who.key });
        intent
    };
    let work = json!({"action": "crm_lookup", "target": "acme-dev",
                      "resource": crate::job::call_resource(CARD_ID, &args).unwrap()});
    let part = under(&lead, core::slice::from_ref(&card), to(&helper));
    for part in [part.clone(), stripped(&part)] {
        let chain = [card.clone(), part.clone()];
        let call = under(&helper, &chain, work.clone());
        let said = ask(&call, json!({}));
        assert_eq!(said["valid"], true, "{said}");
        // Only the lead was checked on Ed25519 alone, and its word is no proof
        // of who the helper is.
        assert_eq!(said["oneSignature"], json!([lead.who.did]));
        assert!(said["passport"].get("keyNamedBy").is_none(), "{said}");
        for bad in [stripped(&call), forged(&call)] {
            assert_eq!(ask(&bad, json!({}))["valid"], false);
        }
        let by_name = json!({"callersByName": [helper.who.did]});
        assert_eq!(ask(&call, by_name)["valid"], false);
        let other =
            json!({"mldsaKeys": {o.who.did.clone(): o.key, helper.who.did.clone(): last.key}});
        assert_eq!(
            ask(&call, other)["reason"],
            crate::delegatee_keys::REASON_KEY_MISMATCH
        );
        // The helper's own grant is no better than the lead's.
        let next = under(&helper, &chain, to(&last));
        let chain = [card.clone(), part, next.clone()];
        let call = under(&last, &chain, work.clone());
        let said = ask(&call, json!({}));
        assert_eq!(said["valid"], true, "{said}");
        assert_eq!(said["oneSignature"], json!([lead.who.did]));
        assert!(said["passport"].get("keyNamedBy").is_none(), "{said}");
        assert_eq!(ask(&stripped(&call), json!({}))["valid"], false);
        for bad in [stripped(&next), forged(&next)] {
            let chain = [chain[0].clone(), chain[1].clone(), bad];
            let call = under(&last, &chain, work.clone());
            assert_eq!(ask(&call, json!({}))["valid"], false);
        }
    }
}

/// An agent that publishes its keys in a DID document: when the document is
/// not here, the Ed25519 proof does not decide, unless both keys are pinned.
#[test]
fn a_did_document_that_is_not_here_is_no_word_that_it_names_no_key() {
    const WEB: &str = "did:web:agent.example";
    let (o, lead, helper) = (owner(1), owner(2), owner(3));
    let web = Who {
        seed: lead.who.seed,
        did: WEB.into(),
    };
    let card = dual_card(&o, &web, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let pair = crate::keys::Ed25519KeyPair::from_seed_slice(&web.seed).unwrap();
    let ed = crate::multikey::encode_ed25519_public(&pair.public_key()).unwrap();
    let method = |id: &str, key: &str| {
        json!({"id": format!("{WEB}#{id}"), "type": "Multikey", "controller": WEB,
               "publicKeyMultibase": key})
    };
    let document = |methods: Vec<Value>| {
        let ids: Vec<Value> = methods.iter().map(|m| m["id"].clone()).collect();
        json!({WEB: {"id": WEB, "verificationMethod": methods, "assertionMethod": ids}})
    };
    let ask = |c: &Value, extra: Value| {
        let mut request = json!({
            "credential": c, "now": NOW, "checkStatus": false, "requirePostQuantum": false,
            "trustedRoot": [o.who.did], "mldsaKeys": {o.who.did.clone(): o.key},
            "trustedKeys": {WEB: ed},
            "mldsaMayBeUncheckedUnderCard": true, "callersByName": [],
        });
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        crate::decision::decide_json(&request).unwrap()
    };
    let call = call_cred(&web, core::slice::from_ref(&card), "crm_lookup", &args);
    let mut part = card["credentialSubject"]["intent"].clone();
    part["delegatee"] = json!(helper.who.did);
    let req = IssueRequest {
        issuer_did: WEB.into(),
        intent: part,
        now: NOW.into(),
        valid_seconds: Some(300),
        parent_credential: Some(Value::Array(vec![card.clone()])),
        ..Default::default()
    };
    let part = crate::issuance::issue_credential(&req, &web.seed).unwrap();
    let below = call_cred(&helper.who, &[card, part], "crm_lookup", &args);
    let unresolved = "delegation_issuer_key_unresolved";
    for (call, reason, not_own) in [
        (
            &call,
            crate::decision::REASON_NO_DOCUMENT,
            crate::decision::REASON_NO_KEY,
        ),
        (&below, unresolved, unresolved),
    ] {
        let said = ask(call, json!({}));
        assert_eq!(said["reason"], reason, "{said}");
        assert_eq!(said["cause"], crate::decision::REASON_NO_DOCUMENT);
        let plain = document(vec![method("key-1", &ed)]);
        // An answer that is not the DID's own document is refused.
        let mut other = plain[WEB].clone();
        other["id"] = json!("did:web:other.example");
        let mut unnamed = plain[WEB].clone();
        unnamed.as_object_mut().unwrap().remove("id");
        let mut odd = plain[WEB].clone();
        odd["id"] = json!([WEB]);
        for answer in [json!({}), json!([]), json!(WEB), other, unnamed, odd] {
            // Also with both keys pinned.
            for pins in [
                json!({}),
                json!({"mldsaKeys": {o.who.did.clone(): o.key, WEB: lead.key}}),
            ] {
                let mut extra = pins;
                extra["documents"] = json!({WEB: answer});
                let said = ask(call, extra);
                assert_eq!(said["reason"], not_own, "{answer}: {said}");
                assert_eq!(said["valid"], false, "{answer}");
            }
        }
        // The document is here and names no ML-DSA key: Ed25519 decides.
        let said = ask(call, json!({ "documents": plain }));
        assert_eq!(said["valid"], true, "{said}");
        assert_eq!(said["oneSignature"][0], WEB);
        // It names one: its proof is needed.
        let both = document(vec![method("key-1", &ed), method("key-2", &lead.key)]);
        assert_eq!(ask(call, json!({ "documents": both }))["valid"], false);
        // Both keys are pinned: the document is not needed, the proof is.
        let pins = json!({"mldsaKeys": {o.who.did.clone(): o.key, WEB: lead.key}});
        let said = ask(call, pins);
        assert_eq!(said["valid"], false);
        assert_ne!(said["cause"], crate::decision::REASON_NO_DOCUMENT);
    }
}

/// A did:webvh DID whose log came and was refused, or says that the DID is
/// deactivated, is refused whatever keys are pinned.
#[test]
fn a_refused_log_is_not_a_missing_one() {
    use crate::decision::{REASON_DEACTIVATED, REASON_NO_KEY};
    let vector: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/delegatee-keys/vector.json"
    ))
    .unwrap();
    let unresolved = "delegation_issuer_key_unresolved";
    let mut seen = 0;
    for entry in vector["guards"].as_array().unwrap() {
        let Some(logs) = entry["logs"].as_object() else {
            continue;
        };
        let name = entry["name"].as_str().unwrap();
        let (did, log) = logs.iter().next().unwrap();
        let (mut trusted, mut mldsa) = (json!({}), json!({}));
        for (who, pin) in entry["policy"]["trust"]["keys"].as_object().unwrap() {
            trusted[who] = pin["ed25519"].clone();
            if pin["mldsa"].is_string() {
                mldsa[who] = pin["mldsa"].clone();
            }
        }
        let ask = |answer: Value| {
            let mut request = json!({
                "credential": entry["credential"], "now": entry["now"], "checkStatus": false,
                "trustedRoot": entry["policy"]["trust"]["roots"],
                "requirePostQuantum": false, "mldsaMayBeUncheckedUnderCard": true,
                "callersByName": [], "trustedKeys": trusted, "mldsaKeys": mldsa,
            });
            request
                .as_object_mut()
                .unwrap()
                .extend(answer.as_object().unwrap().clone());
            crate::decision::decide_json(&request).unwrap()
        };
        let Some(log) = log.as_str() else {
            assert_eq!(
                ask(json!({}))["valid"],
                entry["expect"]["allowed"],
                "{name}"
            );
            continue;
        };
        seen += 1;
        let ended = name.contains("deactivated");
        // The same from the log itself, and from what a host hands over.
        let stand_in = json!({"deactivated": true});
        let mut answers = vec![json!({"didLogs": {did.as_str(): log}})];
        if entry["expect"]["allowed"] == false {
            let document = if ended { stand_in } else { json!({}) };
            answers.push(json!({"documents": {did.as_str(): document}}));
        }
        for answer in answers {
            let said = ask(answer);
            assert_eq!(said["valid"], entry["expect"]["allowed"], "{name}: {said}");
            if said["valid"] == true {
                continue;
            }
            let own = if ended {
                REASON_DEACTIVATED
            } else {
                REASON_NO_KEY
            };
            let of_a_grant = name.contains("a-grant-with");
            let reason = if of_a_grant { unresolved } else { own };
            assert_eq!(said["reason"], reason, "{name}: {said}");
            if ended {
                assert_eq!(said["cause"], REASON_DEACTIVATED, "{name}: {said}");
            }
        }
    }
    assert!(seen >= 16, "{seen}");
}

/// A guard that checks the caller's workload asks of its binding the proofs
/// it asks of the call. Under a card from a pinned owner, that is the Ed25519
/// one alone for a lead or a helper whose ML-DSA key is not known.
#[test]
fn a_binding_goes_by_the_proofs_of_the_call_that_were_checked() {
    const PEER: &str = "spiffe://example.org/lead";
    const UNSIGNED: &str = "the SPIFFE binding did not verify";
    let (o, lead) = (owner(1), owner(2));
    let card = dual_card(&o, &lead.who, CARD_ID);
    let args = json!({"customer_id": "C1"});
    let resource = crate::job::call_resource(CARD_ID, &args).unwrap();
    let req = IssueRequest {
        issuer_did: lead.who.did.clone(),
        intent: json!({"action": "crm_lookup", "target": "acme-dev", "resource": resource}),
        now: NOW.into(),
        valid_seconds: Some(300),
        parent_credential: Some(Value::Array(vec![card])),
        ..Default::default()
    };
    let both = issue_credential_dual(&req, &lead.who.seed, &lead.ml).unwrap();
    let unsigned = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
        "type": ["VerifiableCredential", "VouchSpiffeBinding"],
        "id": "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",
        "issuer": lead.who.did,
        "validFrom": NOW,
        "validUntil": "2026-12-28T11:00:00Z",
        "credentialSubject": {"id": lead.who.did, "spiffeId": PEER, "trustDomain": "example.org"},
    });
    let binding = |by: &Who| {
        let opts = crate::data_integrity::BuildProofOptions::new(
            crate::verification_method::ed25519_method(&lead.who.did),
            NOW,
        );
        crate::data_integrity::sign(&unsigned, &by.seed, &opts).unwrap()
    };
    let pin = |w: &Owner| {
        let pair = crate::keys::Ed25519KeyPair::from_seed_slice(&w.who.seed).unwrap();
        json!({"ed25519": crate::multikey::encode_ed25519_public(&pair.public_key()).unwrap(),
               "mldsa": w.key})
    };
    let owner_only = json!({o.who.did.clone(): pin(&o)});
    let lead_too = json!({o.who.did.clone(): pin(&o), lead.who.did.clone(): pin(&lead)});
    let ask = |settings: &Value, pins: &Value, call: &Value, binding: Value, peer: &str| {
        let policy = json!({
            "version": 1, "target": "acme-dev", "trust": {"roots": [o.who.did], "keys": pins},
            "credential": settings,
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "job:*/*"}]}],
        });
        crate::guard::rules_json(&json!({
            "fn": "step", "policy": policy.to_string(), "credential": call.to_string(),
            "call": {"action": "crm_lookup", "resource": resource, "target": "acme-dev",
                     "peerSpiffeId": peer},
            "now": NOW, "revokedList": null, "can": [], "answers": {},
            "workspace": {"bindings": [binding]},
            "job": {"storeId": STORE_ID, "arguments": args},
        }))
        .unwrap()
    };
    let refused = |answer: Value, detail: &str| {
        assert_eq!(answer["decision"]["allowed"], false, "{answer}");
        assert_eq!(answer["decision"]["detail"], detail, "{answer}");
    };
    let own = || binding(&lead.who);
    for settings in [json!({}), json!({"requirePostQuantum": false})] {
        for call in [&both, &stripped(&both)] {
            let answer = ask(&settings, &owner_only, call, own(), PEER);
            let took = answer["next"] == "mark" || answer["next"] == "take";
            assert!(took, "{answer}");
        }
        // The lead's ML-DSA key is known: its binding needs both proofs.
        refused(ask(&settings, &lead_too, &both, own(), PEER), UNSIGNED);
        // Another agent's signature, or another workload.
        refused(
            ask(&settings, &owner_only, &both, binding(&o.who), PEER),
            "no SPIFFE binding for this issuer",
        );
        refused(
            ask(
                &settings,
                &owner_only,
                &both,
                own(),
                "spiffe://example.org/other",
            ),
            "the mTLS peer SPIFFE ID does not match the binding",
        );
    }
    // A guard that asks for ML-DSA by name takes no such call at all.
    let by_name = json!({"requireSuites": ["mldsa44-jcs-2024"]});
    refused(
        ask(&by_name, &owner_only, &both, own(), PEER),
        crate::guard::DETAIL_FAILED,
    );
}

/// A verify span names the proofs that were checked.
#[test]
fn a_span_leaves_out_an_ml_dsa_proof_that_was_not_checked() {
    let (o, lead) = (owner(1), owner(2));
    let card = dual_card(&o, &lead.who, CARD_ID);
    let passport = json!({"issuer": o.who.did});
    let span = |not_checked: Value| {
        let decision = json!({"valid": true, "passport": passport, "mldsaNotChecked": not_checked});
        let request = json!({"kind": "verify", "decision": decision, "credential": card});
        crate::span::span_json(&request).unwrap()["attributes"]["vouch.proof"].clone()
    };
    let both = span(json!([]));
    assert!(both.as_str().unwrap().contains("+mldsa"), "{both}");
    assert_eq!(span(json!([o.who.did])), "eddsa-jcs-2022");
    assert_eq!(span(json!([lead.who.did])), both);
}
