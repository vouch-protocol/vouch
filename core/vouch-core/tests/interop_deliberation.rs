//! Proof of deliberation and the check of a justification, through the
//! reasoning entry every language calls (`vouch_reasoning_rules`).
//!
//! The scenarios here pin the answers of the Python reference, and the shared
//! vector `test-vectors/deliberation/vector.json` is run case by case: the
//! core must give the same reason for each.

#![cfg(feature = "std")]

mod common;
use base64::{engine::general_purpose::STANDARD, Engine};
use common::{ed25519_only, ed25519_only_text};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use vouch_core::keys::Ed25519KeyPair;

const NOW: &str = "2026-12-24T12:00:00Z";
const OPENED: &str = "2026-12-23T11:59:00Z";
const DAY: u64 = 86_400;

struct Party {
    n: u8,
    did: &'static str,
}

const AGENT: Party = Party {
    n: 1,
    did: "did:web:agent.example",
};
const BOSS: Party = Party {
    n: 2,
    did: "did:web:boss.example",
};
const OTHER: Party = Party {
    n: 3,
    did: "did:web:other.example",
};
const ESCROW: Party = Party {
    n: 4,
    did: "did:web:escrow.example",
};
const LOG: Party = Party {
    n: 5,
    did: "did:web:log.example",
};

impl Party {
    fn seed(&self) -> String {
        STANDARD.encode([self.n; 32])
    }
    fn key(&self) -> String {
        STANDARD.encode(Ed25519KeyPair::from_seed(&[self.n; 32]).public_key())
    }
    fn vm(&self) -> String {
        format!("{}#key-1", self.did)
    }
    fn signer(&self) -> Value {
        json!({"did": self.did, "verificationMethod": self.vm(), "seed": self.seed()})
    }
    /// Sign `credential` again, after a member was changed by hand.
    fn sign(&self, credential: &Value) -> Value {
        self.sign_as(credential, &self.vm())
    }
    fn sign_as(&self, credential: &Value, vm: &str) -> Value {
        let mut body = credential.clone();
        body.as_object_mut().unwrap().remove("proof");
        let options = vouch_core::data_integrity::BuildProofOptions::new(vm, NOW);
        let proof =
            vouch_core::data_integrity::build_proof(&body, &[self.n; 32], &options).unwrap();
        body["proof"] = proof;
        body
    }
}

/// The members that hold one signed record, and those that hold a list.
const RECORDS: [&str; 6] = [
    "executeCredential",
    "intentCredential",
    "escrowReceipt",
    "logReceipt",
    "credential",
    "justification",
];
const RECORD_LISTS: [&str; 2] = ["vetoes", "otherIntents"];

/// A request with every record given as JSON text, as the rules take it. A
/// member that is already text, or that is not a record, stays as it is.
fn records_as_text(request: &Value) -> Value {
    let mut out = request.clone();
    let text = |v: &Value| match v {
        Value::Object(_) => json!(v.to_string()),
        other => other.clone(),
    };
    // The older reasoning rules take their records as objects.
    let older = [
        "evidenceAnchor",
        "buildJustification",
        "signReasonedAction",
        "justificationDigest",
        "buildEscrowReceipt",
    ];
    if older.contains(&request["fn"].as_str().unwrap_or_default()) {
        return out;
    }
    for name in RECORDS {
        if let Some(v) = out.get(name).cloned() {
            out[name] = text(&v);
        }
    }
    for name in RECORD_LISTS {
        if let Some(Value::Array(items)) = out.get(name).cloned() {
            out[name] = Value::Array(items.iter().map(text).collect());
        }
    }
    out
}

/// One request through the entry, as text, as a binding sends it. A builder's
/// answer is its record, read back.
fn call(request: &Value) -> Result<Value, String> {
    call_as_given(&ed25519_only(request))
}

/// [`call`] with the real defaults: both signatures.
fn call_as_given(request: &Value) -> Result<Value, String> {
    let answer = vouch_core::reasoning_json::rules_json_text(records_as_text(request).to_string())
        .map_err(|e| e.to_string())?;
    Ok(match answer.get("document").and_then(Value::as_str) {
        Some(document) => serde_json::from_str(document).unwrap(),
        None => answer,
    })
}

fn announce_with(class: &str, wait: u64, people: Value) -> Value {
    call(&json!({
        "fn": "commitIntent", "signer": AGENT.signer(),
        "intent": {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"},
        "reversibilityClass": class, "minSeconds": wait, "vetoAuthorities": people,
        "opensAt": OPENED, "credentialId": "urn:uuid:intent-1",
    }))
    .unwrap()
}

fn announce() -> Value {
    announce_with("irreversible-financial", DAY, json!([BOSS.did]))
}

fn execute(intent: &Value, closed: &str) -> Value {
    call(&json!({
        "fn": "execute", "signer": AGENT.signer(), "intentCredential": intent, "closedAt": closed,
        "credentialId": "urn:uuid:ex-1",
    }))
    .unwrap()
}

fn veto(by: &Party, intent: &Value) -> Value {
    call(&json!({
        "fn": "vetoIntent", "signer": by.signer(),
        "intentCredential": intent, "reason": "too risky", "validFrom": NOW,
        "credentialId": "urn:uuid:veto-1",
    }))
    .unwrap()
}

/// The check at `NOW`, seen long ago, with `extra` members on top. The
/// reason, or "error: ..." when the request is refused as unusable.
fn check_with(execution: &Value, intent: &Value, extra: Value) -> Value {
    let mut request = json!({
        "fn": "checkExecution", "executeCredential": execution, "intentCredential": intent,
        "executorPublicKey": AGENT.key(), "now": NOW, "seenAt": "2026-12-15T12:00:00Z",
    });
    for (name, value) in extra.as_object().unwrap() {
        request[name] = value.clone();
    }
    match call(&request) {
        Ok(answer) => {
            assert_eq!(
                answer["ok"],
                json!(answer["reason"].is_null()),
                "ok and reason disagree: {answer}"
            );
            // An accepted one names who signed once; a refused one does not.
            let members = if answer["ok"] == true { 3 } else { 2 };
            assert_eq!(answer.as_object().unwrap().len(), members, "{answer}");
            answer["reason"].clone()
        }
        Err(e) => json!(format!("error: {e}")),
    }
}

fn check(extra: Value) -> Value {
    let intent = announce();
    check_with(&execute(&intent, NOW), &intent, extra)
}

fn is_error(answer: &Value) -> bool {
    answer.as_str().is_some_and(|a| a.starts_with("error: "))
}

#[test]
fn an_announced_waited_and_witnessed_action_is_accepted() {
    assert_eq!(check(json!({})), Value::Null);
    let intent = announce();
    let subject =
        call(&json!({"fn": "verifyIntent", "credential": intent, "publicKey": AGENT.key()}))
            .unwrap();
    assert_eq!(subject["ok"], json!(true));
    assert_eq!(subject["reason"], Value::Null);
    let text = subject["subject"].as_str().expect("the subject as text");
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap(),
        intent["credentialSubject"]
    );
}

#[test]
fn the_records_are_written_as_the_reference_writes_them() {
    let intent = announce();
    let subject = &intent["credentialSubject"];
    assert_eq!(
        intent["type"],
        json!(["VerifiableCredential", "VouchIntentCredential"])
    );
    assert_eq!(
        subject["challengeWindow"],
        json!({
            "minSeconds": DAY, "opensAt": OPENED, "vetoAuthorities": [BOSS.did]
        })
    );
    let action = br#"{"action":"transfer_funds","resource":"usd:5000","target":"acct:vendor-1"}"#;
    let digest = format!(
        "u{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(action))
    );
    assert_eq!(
        subject["actionDigest"],
        json!({"algorithm": "sha-256-jcs", "digest": digest})
    );
    let names: Vec<&String> = intent.as_object().unwrap().keys().collect();
    assert_eq!(
        names,
        [
            "@context",
            "type",
            "id",
            "issuer",
            "validFrom",
            "credentialSubject",
            "proof"
        ]
    );
    let execution = execute(&intent, "2026-12-24T12:00:00.75+00:00");
    assert_eq!(execution["validFrom"], json!(NOW));
    assert_eq!(
        execution["credentialSubject"]["intentRef"],
        json!("urn:uuid:intent-1")
    );
    assert_eq!(
        execution["credentialSubject"]["windowEvidence"],
        json!({"mode": "timestamp", "closedAt": NOW})
    );
    // Without a seed, the unsigned record for the host to sign.
    let unsigned = call(&json!({
        "fn": "vetoIntent", "signer": {"did": BOSS.did, "verificationMethod": BOSS.vm()},
        "intentCredential": intent, "reason": "too risky", "validFrom": NOW,
        "credentialId": "urn:uuid:veto-1",
    }))
    .unwrap();
    assert!(unsigned.get("proof").is_none());
    assert_eq!(BOSS.sign(&unsigned), veto(&BOSS, &intent));
    // The reference refuses a wait or a reason given as null.
    let mut no_wait = json!({
        "fn": "commitIntent", "signer": AGENT.signer(),
        "intent": {"action": "a", "target": "b"},
        "reversibilityClass": "reversible", "minSeconds": null, "opensAt": OPENED,
    });
    assert!(call(&no_wait).is_err());
    no_wait.as_object_mut().unwrap().remove("minSeconds");
    assert_eq!(
        call(&no_wait).unwrap()["credentialSubject"]["challengeWindow"]["minSeconds"],
        json!(0)
    );
    assert!(call(&json!({
        "fn": "vetoIntent", "signer": {"did": BOSS.did, "verificationMethod": BOSS.vm()},
        "intentCredential": intent, "reason": null, "validFrom": NOW,
    }))
    .is_err());
    // The builder's own answer: the record as text, and whether it is signed.
    let answer = vouch_core::reasoning_json::rules_json_text(
        ed25519_only(&records_as_text(&json!({
            "fn": "vetoIntent", "signer": BOSS.signer(), "intentCredential": intent,
            "validFrom": NOW,
        })))
        .to_string(),
    )
    .unwrap();
    assert_eq!(answer["signed"], json!(true));
    assert!(answer["document"].is_string());
    assert_eq!(answer.as_object().unwrap().len(), 2);
}

#[test]
fn a_closing_time_of_tomorrow_is_refused_today() {
    let intent = announce();
    let tomorrow = execute(&intent, "2026-12-25T12:00:00Z");
    assert_eq!(
        check_with(&tomorrow, &intent, json!({})),
        json!("closed_in_future")
    );
    let ahead = execute(&intent, "2026-12-24T12:00:30Z");
    assert_eq!(check_with(&ahead, &intent, json!({})), Value::Null);
    assert_eq!(
        check_with(&ahead, &intent, json!({"clockSkewSeconds": 0})),
        json!("closed_in_future")
    );
    let late = execute(&intent, "2026-12-24T12:00:31Z");
    assert_eq!(
        check_with(&late, &intent, json!({})),
        json!("closed_in_future")
    );
    for skew in [json!(121), json!(-1), json!(true), json!("30"), json!(1.5)] {
        assert!(
            is_error(&check(json!({"clockSkewSeconds": skew}))),
            "{skew}"
        );
    }
}

#[test]
fn a_risky_action_needs_a_witness_unless_the_caller_says_otherwise() {
    assert_eq!(
        check(json!({"seenAt": null})),
        json!("window_not_witnessed")
    );
    assert_eq!(
        check(json!({"seenAt": null, "requireWitness": null})),
        json!("window_not_witnessed")
    );
    assert_eq!(
        check(json!({"seenAt": null, "requireWitness": false})),
        Value::Null
    );
    assert_eq!(check(json!({"requireWitness": true})), Value::Null);
    for odd in [json!("no"), json!(0), json!([])] {
        assert!(is_error(&check(json!({"requireWitness": odd}))), "{odd}");
    }
    // An action that can be undone needs no witness and no wait.
    let intent = announce_with("reversible", 0, json!([]));
    let execution = execute(&intent, NOW);
    assert_eq!(
        check_with(&execution, &intent, json!({"seenAt": null})),
        Value::Null
    );
}

#[test]
fn the_wait_counts_from_the_latest_witness_on_the_checkers_clock() {
    assert_eq!(
        check(json!({"seenAt": "2026-12-23T12:00:00Z"})),
        Value::Null
    );
    assert_eq!(
        check(json!({"seenAt": "2026-12-23T12:00:00.000000001Z"})),
        json!("challenge_window_not_elapsed")
    );
    assert_eq!(
        check(json!({"seenAt": NOW})),
        json!("challenge_window_not_elapsed")
    );
    for odd in [json!("yesterday"), json!(5), json!("2026-12-23")] {
        assert!(is_error(&check(json!({"seenAt": odd}))), "{odd}");
    }
    // The agent's own opening time still counts: the later of the two.
    let intent = announce();
    let early = execute(&intent, "2026-12-24T11:58:59Z");
    assert_eq!(
        check_with(&early, &intent, json!({"now": "2026-12-25T00:00:00Z"})),
        json!("challenge_window_not_elapsed")
    );
}

#[test]
fn an_announcement_dated_back_does_not_shorten_the_wait() {
    let intent = call(&json!({
        "fn": "commitIntent", "signer": AGENT.signer(),
        "intent": {"action": "transfer_funds", "target": "acct:vendor-1", "resource": "usd:5000"},
        "reversibilityClass": "irreversible-financial", "minSeconds": DAY,
        "opensAt": "2026-12-22T00:00:00Z", "credentialId": "urn:uuid:intent-1",
    }))
    .unwrap();
    let execution = execute(&intent, NOW);
    // Seen only an hour ago: the date in the announcement is the agent's word.
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"seenAt": "2026-12-24T11:00:00Z"})
        ),
        json!("challenge_window_not_elapsed")
    );
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"seenAt": null, "requireWitness": false})
        ),
        Value::Null
    );
}

#[test]
fn the_wrong_key_a_changed_signature_and_a_missing_key_never_pass() {
    assert_eq!(
        check(json!({"executorPublicKey": OTHER.key()})),
        json!("invalid_proof")
    );
    assert_eq!(
        check(json!({"executorPublicKey": ""})),
        json!("invalid_proof")
    );
    assert!(is_error(&check(json!({"executorPublicKey": null}))));
    assert_eq!(
        check(json!({"executorPublicKey": 5})),
        json!("invalid_proof")
    );
    // Text that is no key checks nothing.
    assert_eq!(
        check(json!({"executorPublicKey": "not base64!"})),
        json!("invalid_proof")
    );
    // The same key as Multikey text checks the same.
    let multikey = vouch_core::multikey::encode_ed25519_public(
        &Ed25519KeyPair::from_seed(&[AGENT.n; 32]).public_key(),
    )
    .unwrap();
    assert_eq!(check(json!({"executorPublicKey": multikey})), Value::Null);
    // A small-order point is never a key.
    let weak = STANDARD.encode(
        [1u8]
            .iter()
            .chain([0u8; 31].iter())
            .copied()
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        check(json!({"executorPublicKey": weak})),
        json!("invalid_proof")
    );

    let intent = announce();
    let mut execution = execute(&intent, NOW);
    let proof = execution["proof"]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = format!(
        "{}{}",
        &proof[..20],
        if &proof[20..21] == "a" { "b" } else { "a" }
    );
    execution["proof"]["proofValue"] = json!(format!("{flipped}{}", &proof[21..]));
    assert_eq!(
        check_with(&execution, &intent, json!({})),
        json!("invalid_proof")
    );

    // The announcement's key: none checked it, or the one given did not.
    let other_intent = OTHER.sign_as(&announce(), &AGENT.vm());
    let execution = execute(&other_intent, NOW);
    assert_eq!(
        check_with(&execution, &other_intent, json!({})),
        json!("intent_not_checked")
    );
    assert_eq!(
        check_with(
            &execution,
            &other_intent,
            json!({"intentPublicKey": AGENT.key()})
        ),
        json!("invalid_proof")
    );
    assert_eq!(
        check_with(
            &execution,
            &other_intent,
            json!({"intentPublicKey": OTHER.key()})
        ),
        Value::Null
    );
}

#[test]
fn a_record_must_name_a_key_of_its_own_issuer() {
    let intent = announce();
    let named_other = AGENT.sign_as(&execute(&intent, NOW), &OTHER.vm());
    assert_eq!(
        check_with(&named_other, &intent, json!({})),
        json!("invalid_proof")
    );
    let intent_named_other = AGENT.sign_as(&intent, &OTHER.vm());
    let execution = execute(&intent_named_other, NOW);
    assert_eq!(
        check_with(&execution, &intent_named_other, json!({})),
        json!("intent_not_checked")
    );
    let verified = call(&json!({
        "fn": "verifyIntent", "credential": intent_named_other, "publicKey": AGENT.key()
    }))
    .unwrap();
    assert_eq!(
        verified,
        json!({"ok": false, "reason": "invalid_proof", "subject": null})
    );
}

#[test]
fn only_the_announcing_agent_may_execute_it() {
    let intent = announce();
    let mut execution = execute(&intent, NOW);
    execution["issuer"] = json!(OTHER.did);
    let by_other = OTHER.sign(&execution);
    assert_eq!(
        check_with(
            &by_other,
            &intent,
            json!({"executorPublicKey": OTHER.key()})
        ),
        json!("unauthorized_executor")
    );
    let mut not_execution = execute(&intent, NOW);
    not_execution["type"] = json!(["VerifiableCredential"]);
    let not_execution = AGENT.sign(&not_execution);
    assert_eq!(
        check_with(&not_execution, &intent, json!({})),
        json!("not_execute_credential")
    );
}

#[test]
fn an_execution_is_for_one_announcement_and_one_action() {
    let intent = announce();
    let execution = execute(&intent, NOW);
    // Replayed against another announcement of the same action.
    let mut second = announce();
    second["id"] = json!("urn:uuid:intent-2");
    let second = AGENT.sign(&second);
    assert_eq!(
        check_with(&execution, &second, json!({})),
        json!("intent_mismatch")
    );
    let edits: [(&str, Value); 4] = [
        ("intentRef", json!("urn:uuid:other")),
        (
            "intentDigest",
            json!({"algorithm": "sha-256-jcs", "digest": "uAAAA"}),
        ),
        (
            "intent",
            json!({"action": "transfer_funds", "target": "acct:thief"}),
        ),
        ("intent", Value::Null),
    ];
    for (name, value) in edits {
        let mut changed = execution.clone();
        changed["credentialSubject"][name] = value;
        let changed = AGENT.sign(&changed);
        assert_eq!(
            check_with(&changed, &intent, json!({})),
            json!("intent_mismatch"),
            "{name}"
        );
    }
    // The announcement shows another action than its digest fixes.
    let mut shown = intent.clone();
    shown["credentialSubject"]["intent"]["target"] = json!("acct:thief");
    let shown = AGENT.sign(&shown);
    assert_eq!(
        check_with(&execution, &shown, json!({})),
        json!("intent_mismatch")
    );
    // The builders refuse to sign for it at all.
    for request in [
        json!({"fn": "execute", "signer": AGENT.signer(), "intentCredential": shown, "closedAt": NOW}),
        json!({"fn": "vetoIntent", "signer": BOSS.signer(), "intentCredential": shown, "validFrom": NOW}),
    ] {
        assert!(call(&request).is_err());
    }
}

#[test]
fn a_risky_class_needs_a_wait_that_can_be_read() {
    for wait in [
        json!(0),
        json!(null),
        json!(-1),
        json!(1.5),
        json!("60"),
        json!(true),
    ] {
        let mut intent = announce();
        intent["credentialSubject"]["challengeWindow"]["minSeconds"] = wait.clone();
        let intent = AGENT.sign(&intent);
        assert_eq!(
            check_with(&execute(&intent, NOW), &intent, json!({})),
            json!("window_missing"),
            "{wait}"
        );
    }
    let mut intent = announce();
    intent["credentialSubject"]["challengeWindow"]["vetoAuthorities"] =
        json!("did:web:boss.example");
    let intent = AGENT.sign(&intent);
    assert_eq!(
        check_with(&execute(&intent, NOW), &intent, json!({})),
        json!("window_missing")
    );
    // A wait past 64 bits never ends.
    let mut intent = announce();
    intent["credentialSubject"]["challengeWindow"]["minSeconds"] =
        serde_json::from_str("100000000000000000001").unwrap();
    let intent = AGENT.sign(&intent);
    assert_eq!(
        check_with(&execute(&intent, NOW), &intent, json!({})),
        json!("challenge_window_not_elapsed")
    );
    let refused = call(&json!({
        "fn": "commitIntent", "signer": AGENT.signer(), "intent": {"action": "a", "target": "b"},
        "reversibilityClass": "irreversible-external", "minSeconds": 0, "opensAt": NOW,
    }));
    assert!(refused.is_err());
}

#[test]
fn times_that_cannot_be_read_are_refused() {
    let mut intent = announce();
    intent["credentialSubject"]["challengeWindow"]["opensAt"] = json!("soon");
    let intent = AGENT.sign(&intent);
    assert_eq!(
        check_with(&execute(&intent, NOW), &intent, json!({})),
        json!("malformed_time")
    );
    let intent = announce();
    let mut execution = execute(&intent, NOW);
    execution["credentialSubject"]["windowEvidence"]["closedAt"] = json!(5);
    let execution = AGENT.sign(&execution);
    assert_eq!(
        check_with(&execution, &intent, json!({})),
        json!("malformed_time")
    );
    assert!(is_error(&check(json!({"now": "now"}))));
    assert!(is_error(&check(json!({"now": null}))));
}

#[test]
fn a_named_persons_no_stops_the_action() {
    let intent = announce();
    let execution = execute(&intent, NOW);
    let no = veto(&BOSS, &intent);
    let keys = json!({BOSS.did: BOSS.key()});
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [no], "vetoPublicKeys": keys})
        ),
        json!("vetoed")
    );
    // Without that person's key nobody can tell, so it refuses and says whose.
    let unchecked = json!(format!("veto_not_checked:issuer={}", BOSS.did));
    assert_eq!(
        check_with(&execution, &intent, json!({"vetoes": [no]})),
        unchecked
    );
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [no], "vetoPublicKeys": {BOSS.did: ""}})
        ),
        unchecked
    );
    // A no that names that person and fails under the key given may be
    // signed with another key of theirs: nobody here can tell, so it refuses.
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [no], "vetoPublicKeys": {BOSS.did: OTHER.key()}})
        ),
        unchecked
    );
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [no], "vetoPublicKeys": {BOSS.did: 5}})
        ),
        unchecked
    );
    // A no in that person's name that their key does not verify holds the
    // action, whatever key its proof names: nobody here can tell it is not
    // theirs.
    let named_other = OTHER.sign_as(&no, &OTHER.vm());
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [named_other], "vetoPublicKeys": {BOSS.did: BOSS.key()}})
        ),
        unchecked
    );
    // A change after signing, to its decision, its type or its subject, holds
    // the action too.
    let mut allow = no.clone();
    allow["credentialSubject"]["decision"] = json!("allow");
    let mut other_type = no.clone();
    other_type["type"] = json!(["VerifiableCredential", "VouchVetoCredentialX"]);
    let mut listed = no.clone();
    listed["credentialSubject"] = json!([no["credentialSubject"].clone()]);
    for changed in [allow, other_type, listed] {
        assert_eq!(
            check_with(
                &execution,
                &intent,
                json!({"vetoes": [changed], "vetoPublicKeys": {BOSS.did: BOSS.key()}})
            ),
            unchecked
        );
    }
    // A proof set counts when one of its eddsa-jcs-2022 proofs verifies, and
    // only the first eight are looked at.
    let mut set = no.clone();
    set["proof"] = json!([no["proof"].clone()]);
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [set], "vetoPublicKeys": keys})
        ),
        json!("vetoed")
    );
    let mut late = no.clone();
    let mut proofs = vec![json!({"cryptosuite": "eddsa-jcs-2022"}); 8];
    proofs.push(no["proof"].clone());
    late["proof"] = json!(proofs);
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [late], "vetoPublicKeys": keys})
        ),
        unchecked
    );
    // One from someone not named and given no key is not a no.
    let stranger = veto(&OTHER, &intent);
    assert_eq!(
        check_with(&execution, &intent, json!({"vetoes": [stranger]})),
        Value::Null
    );
    // Given that person's key, their no counts even when not named.
    assert_eq!(
        check_with(
            &execution,
            &intent,
            json!({"vetoes": [stranger], "vetoPublicKeys": {OTHER.did: OTHER.key()}})
        ),
        json!("vetoed")
    );
    for odd in [
        json!({"a": no}),
        json!([5]),
        json!("no"),
        json!(["[]"]),
        json!(["{"]),
    ] {
        assert!(is_error(&check_with(
            &execution,
            &intent,
            json!({"vetoes": odd})
        )));
    }
}

fn escrow_receipt(by: &Party, agent: &str, digest: &str, when: &str) -> Value {
    call(&json!({
        "fn": "buildEscrowReceipt", "escrowSeed": by.seed(), "escrowDid": by.did,
        "escrowVerificationMethod": by.vm(), "agentDid": agent, "committedDigest": digest,
        "depositedAt": when, "credentialId": "urn:uuid:escrow-1", "created": when,
        // This receipt carries the Ed25519 proof alone, so the checks below
        // opt out of the post-quantum rule for it.
        "postQuantum": false,
    }))
    .unwrap()
}

#[test]
fn an_escrow_receipt_is_a_witness_when_it_holds_up() {
    let intent = announce();
    let execution = execute(&intent, NOW);
    let digest = vouch_core::deliberation::announcement_digest(&intent).unwrap();
    let ask = |receipt: Value, key: Value| {
        check_with(
            &execution,
            &intent,
            json!({"seenAt": null, "escrowReceipt": receipt, "escrowPublicKey": key,
                   "requirePostQuantum": false}),
        )
    };
    let good = escrow_receipt(&ESCROW, AGENT.did, &digest, "2026-12-23T11:59:00Z");
    assert_eq!(ask(good.clone(), json!(ESCROW.key())), Value::Null);
    // By default an action signed once is refused.
    let by_default = check_with(
        &execution,
        &intent,
        json!({"seenAt": null, "escrowReceipt": good, "escrowPublicKey": ESCROW.key(),
               "requirePostQuantum": true}),
    );
    assert_eq!(by_default, json!("post_quantum_required"));
    assert_eq!(
        ask(good.clone(), Value::Null),
        json!("escrow_receipt_invalid")
    );
    assert_eq!(
        ask(good, json!(BOSS.key())),
        json!("escrow_receipt_invalid")
    );
    assert_eq!(
        ask(json!("\"receipt\""), json!(ESCROW.key())),
        json!("escrow_receipt_invalid")
    );
    assert!(is_error(&ask(json!("receipt"), json!(ESCROW.key()))));
    let theirs = escrow_receipt(&ESCROW, BOSS.did, &digest, "2026-12-23T11:59:00Z");
    assert_eq!(
        ask(theirs, json!(ESCROW.key())),
        json!("escrow_agent_mismatch")
    );
    let other = escrow_receipt(&ESCROW, AGENT.did, "uAAAA", "2026-12-23T11:59:00Z");
    assert_eq!(
        ask(other, json!(ESCROW.key())),
        json!("escrow_digest_mismatch")
    );
    let late = escrow_receipt(&ESCROW, AGENT.did, &digest, "2026-12-24T00:00:00Z");
    assert_eq!(
        ask(late, json!(ESCROW.key())),
        json!("challenge_window_not_elapsed")
    );
    // The agent cannot be its own witness, by name or by key.
    let own = escrow_receipt(&AGENT, AGENT.did, &digest, "2026-12-20T00:00:00Z");
    assert_eq!(ask(own, json!(AGENT.key())), json!("window_not_witnessed"));
    let alias = Party {
        n: 1,
        did: "did:web:escrow-alias.example",
    };
    let alias_receipt = escrow_receipt(&alias, AGENT.did, &digest, "2026-12-20T00:00:00Z");
    assert_eq!(
        ask(alias_receipt, json!(AGENT.key())),
        json!("window_not_witnessed")
    );
}

/// A public log of one entry (the announcement) and its signed tree head.
fn log_receipt(intent: &Value, signer: &Party) -> Value {
    let digest: [u8; 32] = Sha256::digest(vouch_core::jcs::canonicalize(intent)).into();
    let root = vouch_core::merkle::hash_leaf(&digest);
    let head = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
        "type": ["VerifiableCredential", "SignedTreeHead"],
        "id": "urn:uuid:sth-1", "issuer": signer.did, "validFrom": "2026-12-20T00:00:00Z",
        "credentialSubject": {
            "logId": "log-1", "treeSize": 1,
            "rootHash": format!("u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(root)),
        },
    });
    json!({"index": 0, "proof": [], "sth": signer.sign(&head)})
}

/// Whether this build has the public log rules yet.
fn log_rules_built() -> bool {
    match vouch_core::accountability_json::rules_json(&json!({"fn": "checkInclusion"})) {
        Err(e) => !e.to_string().contains("is not in this build"),
        Ok(_) => true,
    }
}

#[test]
fn a_public_log_receipt_never_says_yes_by_mistake() {
    let intent = announce();
    let execution = execute(&intent, NOW);
    let ask = |receipt: Value, key: Value| {
        check_with(
            &execution,
            &intent,
            json!({"seenAt": null, "logReceipt": receipt, "logPublicKey": key}),
        )
    };
    let good = log_receipt(&intent, &LOG);
    if log_rules_built() {
        assert_eq!(ask(good.clone(), json!(LOG.key())), Value::Null);
    } else {
        // Until the public log rules are in this build, a log receipt refuses.
        assert_eq!(
            ask(good.clone(), json!(LOG.key())),
            json!("invalid_signed_tree_head")
        );
    }
    assert_eq!(
        ask(good.clone(), Value::Null),
        json!("invalid_signed_tree_head")
    );
    assert_eq!(
        ask(good.clone(), json!(OTHER.key())),
        json!("invalid_signed_tree_head")
    );
    assert_eq!(
        ask(json!({}), json!(LOG.key())),
        json!("invalid_signed_tree_head")
    );
    let mut bad_index = good.clone();
    bad_index["index"] = json!(true);
    assert_ne!(ask(bad_index, json!(LOG.key())), Value::Null);
    let mut moved = good;
    moved["index"] = json!(1);
    assert_ne!(ask(moved, json!(LOG.key())), Value::Null);
    let own = log_receipt(&intent, &AGENT);
    assert_ne!(ask(own, json!(AGENT.key())), Value::Null);
}

#[test]
fn an_announcement_made_twice_with_less_care_is_refused() {
    let intent = announce();
    let execution = execute(&intent, NOW);
    let careful = announce_with("irreversible-financial", 2 * DAY, json!([BOSS.did]));
    let mut careful = careful;
    careful["id"] = json!("urn:uuid:intent-9");
    let careful = AGENT.sign(&careful);
    assert_eq!(
        check_with(&execution, &intent, json!({"otherIntents": [careful]})),
        json!("intent_weakened")
    );
    let same = announce();
    assert_eq!(
        check_with(&execution, &intent, json!({"otherIntents": [same]})),
        Value::Null
    );
    let more_people = announce_with("irreversible-financial", DAY, json!([BOSS.did, OTHER.did]));
    assert_eq!(
        check_with(&execution, &intent, json!({"otherIntents": [more_people]})),
        json!("intent_weakened")
    );
    // Signed with another key of the agent: nobody checked it.
    let other_key = OTHER.sign_as(&careful, "did:web:agent.example#key-2");
    assert_eq!(
        check_with(&execution, &intent, json!({"otherIntents": [other_key]})),
        json!("other_intent_not_checked")
    );
    // Reversible first, then the real class: the weaker one is refused.
    let weak = announce_with("reversible", 0, json!([]));
    let weak_run = execute(&weak, NOW);
    assert_eq!(
        check_with(&weak_run, &weak, json!({"otherIntents": [intent]})),
        json!("intent_weakened")
    );
    for odd in [json!([5]), json!({"a": 1}), json!(["[1]"])] {
        assert!(is_error(&check_with(
            &execution,
            &intent,
            json!({"otherIntents": odd})
        )));
    }
}

#[test]
fn the_caller_sets_the_shortest_wait() {
    // A one-second pause for money that cannot be brought back passes the
    // agent's own rule, and not the caller's.
    let short = announce_with("irreversible-financial", 1, json!([]));
    let execution = execute(&short, NOW);
    assert_eq!(check_with(&execution, &short, json!({})), Value::Null);
    for floor in [json!(0), json!(1), json!(null)] {
        let answer = check_with(&execution, &short, json!({ "minWaitSeconds": floor }));
        assert_eq!(answer, Value::Null, "{floor}");
    }
    for floor in [2, 3600, DAY, u64::MAX] {
        assert_eq!(
            check_with(&execution, &short, json!({ "minWaitSeconds": floor })),
            json!("wait_below_minimum"),
            "{floor}"
        );
    }
    // The usual day-long wait meets a floor of a day.
    assert_eq!(check(json!({ "minWaitSeconds": DAY })), Value::Null);
    assert_eq!(
        check(json!({ "minWaitSeconds": DAY + 1 })),
        json!("wait_below_minimum")
    );
}

#[test]
fn verify_intent_names_why_and_keeps_every_number() {
    let big = call(&json!({
        "fn": "commitIntent", "signer": AGENT.signer(),
        "intent": {"action": "wire", "target": "acct:1", "amount": 9_007_199_254_740_993u64},
        "reversibilityClass": "irreversible-financial", "minSeconds": DAY,
        "opensAt": OPENED, "credentialId": "urn:uuid:big-1",
    }))
    .unwrap();
    let answer =
        call(&json!({"fn": "verifyIntent", "credential": big, "publicKey": AGENT.key()})).unwrap();
    assert_eq!(answer["ok"], json!(true), "{answer}");
    let text = answer["subject"].as_str().unwrap();
    assert!(text.contains("\"amount\":9007199254740993"), "{text}");

    let intent = announce();
    let execution = execute(&intent, NOW);
    let not_intent =
        call(&json!({"fn": "verifyIntent", "credential": execution, "publicKey": AGENT.key()}))
            .unwrap();
    assert_eq!(
        not_intent,
        json!({"ok": false, "reason": "not_intent_credential", "subject": null})
    );
    let wrong_key =
        call(&json!({"fn": "verifyIntent", "credential": intent, "publicKey": BOSS.key()}))
            .unwrap();
    assert_eq!(wrong_key["reason"], json!("invalid_proof"));
    let mut changed = intent.clone();
    changed["credentialSubject"]["intent"]["target"] = json!("acct:other");
    let changed = AGENT.sign_as(&changed, &AGENT.vm());
    let shown_other =
        call(&json!({"fn": "verifyIntent", "credential": changed, "publicKey": AGENT.key()}))
            .unwrap();
    assert_eq!(
        shown_other,
        json!({"ok": false, "reason": "intent_mismatch", "subject": null})
    );
}

#[test]
fn an_unknown_rule_name_is_cut_in_the_message() {
    let name = "x\n".repeat(3000);
    let error = vouch_core::reasoning_json::rules_json_text(json!({ "fn": name }).to_string())
        .unwrap_err()
        .to_string();
    assert!(error.contains("unknown reasoning function"), "{error}");
    assert!(error.chars().count() < 200, "{error}");
    let short = vouch_core::reasoning_json::rules_json_text(json!({"fn": "nope"}).to_string())
        .unwrap_err()
        .to_string();
    assert!(short.ends_with("\"nope\""), "{short}");
}

#[test]
fn a_request_that_cannot_be_used_is_an_error() {
    let intent = announce();
    let execution = execute(&intent, NOW);
    for extra in [
        json!({"seenAT": NOW}),
        json!({"ok": true}),
        json!({"executeCredential": null}),
        json!({"intentCredential": null}),
        json!({"vetoPublicKeys": [BOSS.key()]}),
        json!({"minClass": "risky"}),
        json!({"minClass": 2}),
        json!({"minWaitSeconds": -1}),
        json!({"minWaitSeconds": 1.5}),
        json!({"minWaitSeconds": "60"}),
        json!({"minWaitSeconds": true}),
    ] {
        assert!(
            is_error(&check_with(&execution, &intent, extra.clone())),
            "{extra}"
        );
    }
    for request in [
        json!({"fn": "commitIntent"}),
        json!({"fn": "verifyIntent", "credential": intent}),
        json!({"fn": "execute", "intentCredential": intent}),
        json!({"fn": "vetoIntent", "intentCredential": {}}),
        json!({"fn": "verifyJustification"}),
    ] {
        assert!(call(&request).is_err(), "{request}");
    }
}

// ---------------------------------------------------------------------------
// The justification
// ---------------------------------------------------------------------------

fn anchor(claim: &str, reference: &str, evidence: Value) -> Value {
    call(
        &json!({"fn": "evidenceAnchor", "claim": claim, "reference": reference,
                 "evidence": evidence, "anchorType": "record"}),
    )
    .unwrap()
}

/// A signed action for `intent`, committed to a justification for `justified`.
fn reasoned(intent: &Value, justified: &Value) -> (Value, Value) {
    let anchors = json!([
        anchor(
            "the owner asked",
            "urn:msg:42",
            json!({"text": "please pay"})
        ),
        anchor(
            "the invoice is due",
            "urn:note:7",
            json!("invoice 7 is due")
        ),
    ]);
    let justification =
        call(&json!({"fn": "buildJustification", "intent": justified, "anchors": anchors}))
            .unwrap();
    let same =
        call(&json!({"fn": "buildJustification", "intent": intent, "anchors": anchors})).unwrap();
    let mut credential = call(&json!({
        "fn": "signReasonedAction", "seed": AGENT.seed(), "issuerDid": AGENT.did,
        "verificationMethod": AGENT.vm(), "intent": intent, "justification": same,
        "validFrom": NOW, "credentialId": "urn:uuid:r-1", "created": NOW,
        "postQuantum": false,
    }))
    .unwrap();
    // Commit to the justification given, signed as the agent.
    let digest = call(&json!({"fn": "justificationDigest", "justification": justification}))
        .unwrap()["digest"]
        .clone();
    credential["credentialSubject"]["justification"]["commitment"]["digest"] = digest;
    (AGENT.sign(&credential), justification)
}

fn justify(credential: &Value, justification: &Value, artifacts: Value) -> Value {
    call(&json!({
        "fn": "verifyJustification", "justification": justification, "credential": credential,
        "publicKey": AGENT.key(), "artifacts": artifacts,
        // These records carry the Ed25519 proof alone: the verifier opts out.
        "requirePostQuantum": false,
    }))
    .unwrap_or_else(|e| json!({"error": e}))
}

fn found() -> Value {
    json!({"urn:msg:42": {"json": {"text": "please pay"}}, "urn:note:7": {"text": "invoice 7 is due"}})
}

#[test]
fn a_justification_is_checked_after_the_host_fetches_its_evidence() {
    let pay = json!({"action": "pay", "target": "account:9911"});
    let (credential, justification) = reasoned(&pay, &pay);
    let first = justify(&credential, &justification, Value::Null);
    assert_eq!(
        first,
        json!({"ask": {"refs": ["urn:msg:42", "urn:note:7"]}})
    );
    let done = justify(&credential, &justification, found());
    assert_eq!(done, json!({"ok": true, "reason": null}));
    let mut missing = found();
    missing["urn:msg:42"] = Value::Null;
    assert_eq!(
        justify(&credential, &justification, missing),
        json!({"ok": false, "reason": "evidence_unresolved"})
    );
    let mut forged = found();
    forged["urn:note:7"] = json!({"bytesB64": STANDARD.encode(b"invoice 8 is due")});
    assert_eq!(
        justify(&credential, &justification, forged)["reason"],
        json!("evidence_hash_mismatch")
    );
    let as_bytes = json!({"urn:msg:42": {"json": {"text": "please pay"}},
                          "urn:note:7": {"bytesB64": STANDARD.encode(b"invoice 7 is due")}});
    assert_eq!(
        justify(&credential, &justification, as_bytes)["ok"],
        json!(true)
    );
}

#[test]
fn a_justification_for_another_action_is_refused() {
    let pay = json!({"action": "pay", "target": "account:9911"});
    let weather = json!({"action": "read", "target": "weather"});
    let (credential, justification) = reasoned(&pay, &weather);
    for artifacts in [Value::Null, found()] {
        assert_eq!(
            justify(&credential, &justification, artifacts),
            json!({"ok": false, "reason": "justification_intent_mismatch"})
        );
    }
}

#[test]
fn a_justification_is_opened_only_under_the_agents_signature() {
    let pay = json!({"action": "pay", "target": "account:9911"});
    let (credential, justification) = reasoned(&pay, &pay);
    let other_key = call(&json!({
        "fn": "verifyJustification", "justification": justification, "credential": credential,
        "publicKey": OTHER.key(),
    }))
    .unwrap();
    assert_eq!(other_key["reason"], json!("invalid_proof"));
    let mut changed = credential.clone();
    changed["credentialSubject"]["intent"]["target"] = json!("account:1");
    assert_eq!(
        justify(&changed, &justification, found())["reason"],
        json!("invalid_proof")
    );
    let named_other = AGENT.sign_as(&credential, &OTHER.vm());
    assert_eq!(
        justify(&named_other, &justification, found())["reason"],
        json!("invalid_proof")
    );
    let mut not_reasoned = credential.clone();
    not_reasoned["type"] = json!(["VerifiableCredential"]);
    let not_reasoned = AGENT.sign(&not_reasoned);
    assert_eq!(
        justify(&not_reasoned, &justification, found())["reason"],
        json!("not_reasoned_action")
    );
    let mut rewritten = justification.clone();
    rewritten["commitmentLevel"] = json!(9);
    assert_eq!(
        justify(&credential, &rewritten, found())["reason"],
        json!("justification_digest_mismatch")
    );
}

// ---------------------------------------------------------------------------
// Numbers and names read exactly
// ---------------------------------------------------------------------------

/// A whole number past 64 bits cannot be signed: a reader would round it,
/// and the signature would hold for another number.
#[test]
fn a_number_no_reader_can_hold_is_refused() {
    for number in [
        "18446744073709551616",
        "100000000000000000001",
        "-9223372036854775809",
    ] {
        let request = format!(
            r#"{{"fn":"commitIntent","signer":{},"intent":{{"action":"a","target":"b","amount":{number}}},"reversibilityClass":"reversible","minSeconds":0,"vetoAuthorities":[],"opensAt":"{NOW}"}}"#,
            AGENT.signer()
        );
        let error =
            vouch_core::reasoning_json::rules_json_text(ed25519_only_text(request)).unwrap_err();
        assert!(error.to_string().contains("number"), "{number}: {error}");
    }
    // The largest whole numbers still sign.
    let request = format!(
        r#"{{"fn":"commitIntent","signer":{},"intent":{{"action":"a","target":"b","amount":18446744073709551615}},"reversibilityClass":"reversible","minSeconds":0,"vetoAuthorities":[],"opensAt":"{NOW}"}}"#,
        AGENT.signer()
    );
    let answer = vouch_core::reasoning_json::rules_json_text(ed25519_only_text(request)).unwrap();
    assert_eq!(answer["signed"], json!(true));
}

/// A record with a name given twice, or a number past 64 bits, is refused
/// before any check, even inside a record given as text.
#[test]
fn a_record_read_two_ways_is_refused() {
    let text = announce().to_string();
    let twice = text.replacen("{", r#"{"id":"urn:x","#, 1);
    let big = text.replacen("{", r#"{"n":100000000000000000001,"#, 1);
    for credential in [twice, big] {
        let request = json!({"fn": "verifyIntent", "credential": credential,
                             "publicKey": AGENT.key()});
        assert!(
            vouch_core::reasoning_json::rules_json_text(request.to_string()).is_err(),
            "{credential}"
        );
    }
    let request = json!({"fn": "verifyIntent", "credential": text, "publicKey": AGENT.key()});
    let answer =
        vouch_core::reasoning_json::rules_json_text(ed25519_only(&request).to_string()).unwrap();
    assert_eq!(answer["ok"], json!(true), "{answer}");
}

// ---------------------------------------------------------------------------
// The shared vector
// ---------------------------------------------------------------------------

/// Every case of `test-vectors/deliberation/vector.json` gives the reason the
/// reference gives. The vector writes records as JSON objects; they are sent
/// as text, as the rules take them.
#[test]
fn the_shared_vector_gives_the_same_reasons() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/deliberation/vector.json"
    );
    let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(
        vector["requireWitnessByDefault"],
        json!(vouch_core::deliberation::REQUIRE_WITNESS_BY_DEFAULT)
    );
    let cases = vector["cases"].as_array().unwrap();
    assert!(cases.len() >= 68);
    let mut differences = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let answer = call_as_given(&case["request"]);
        match answer {
            Ok(answer) if answer["reason"] == case["expected"] => {
                assert_eq!(answer["ok"], json!(answer["reason"].is_null()), "{name}");
            }
            other => differences.push(format!(
                "{name}: expected {}, got {other:?}",
                case["expected"]
            )),
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
