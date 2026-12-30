//! Pausing one agent: the owner's word, what it covers and what is a try.

use serde_json::{json, Value};

use super::*;
use crate::job::tests::{sign, who, Who, CARD_ID, NOW, STORE_ID};
use crate::job::{issue, Card};

const PAUSE: &str = "pz_4Ld6nMnFzTpTqYz8uY1yLJ";
const OTHER_PAUSE: &str = "pz_9QmAqGjPA3PbbJ1ZcDw5Hr";

fn at(offset: i64) -> String {
    crate::time::epoch_seconds_to_iso(crate::time::iso_to_epoch_seconds(NOW).unwrap() + offset)
}

fn hex(seed: &[u8; 32]) -> String {
    seed.iter().map(|b| format!("{b:02x}")).collect()
}

fn card_for(owner: &Who, agent: &Who, vitals: &Who, title: &str) -> Value {
    let issued = issue(
        &json!({"title": title, "endsIn": 3600, "vitals": vitals.did,
                "lines": [{"action": "run_tests"}]}),
        CARD_ID,
        STORE_ID,
        NOW,
        &owner.did,
        &agent.did,
        "acme-dev",
    )
    .unwrap();
    sign(owner, issued["intent"].clone(), None, 3600)
}

struct Setup {
    owner: Who,
    vitals: Who,
    card: Value,
    helper: String,
}

fn setup() -> Setup {
    let (owner, agent, vitals) = (who(1), who(2), who(3));
    let card = card_for(&owner, &agent, &vitals, "Run the tests");
    Setup {
        owner,
        vitals,
        card,
        helper: who(4).did,
    }
}

fn store(s: &Setup) -> String {
    Card::read(crate::job::job_of(&s.card).unwrap())
        .unwrap()
        .store
}

fn build(
    card: &Value,
    by: &Who,
    did: &str,
    pause: &str,
    decision: &str,
    now: &str,
) -> Result<Value> {
    build_json(
        &json!({"fn": "job.pauseBuild", "card": card, "did": did, "pause": pause,
                       "decision": decision, "now": now, "seed": hex(&by.seed)}),
    )
    .map(|v| v["word"].clone())
}

fn verify(word: &Value, card: &Value, store: &str, now: &str) -> Result<Value> {
    verify_json(&json!({"fn": "job.pauseVerify", "word": word, "card": card,
                        "storeId": store, "now": now}))
}

/// `doc` signed with `by`'s key, by hand, whoever it names as issuer.
fn signed_by(doc: &Value, by: &Who) -> Value {
    let opts = crate::data_integrity::BuildProofOptions::new(
        crate::verification_method::ed25519_method(&by.did),
        doc["validFrom"].as_str().unwrap(),
    );
    crate::data_integrity::sign(doc, &by.seed, &opts).unwrap()
}

#[test]
fn the_owners_word_pauses_and_lets_go_on() {
    let s = setup();
    let st = store(&s);
    assert_eq!(
        st, s.vitals.did,
        "a vitals card counts under the vitals DID"
    );
    for decision in ["pause", "resume"] {
        let word = build(&s.card, &s.owner, &s.helper, PAUSE, decision, NOW).unwrap();
        let said = verify(&word, &s.card, &st, &at(10)).unwrap();
        assert_eq!(said["did"], json!(s.helper));
        assert_eq!(said["pause"], json!(PAUSE));
        assert_eq!(said["decision"], json!(decision));
        assert_eq!(
            said["cardDigest"],
            json!(crate::job::card_digest(&s.card).unwrap())
        );
    }
}

#[test]
fn a_word_from_anyone_but_the_cards_owner_is_refused() {
    let s = setup();
    let st = store(&s);
    // Signed with another key, so the owner's signature does not verify.
    assert!(build(&s.card, &who(9), &s.helper, PAUSE, "resume", NOW).is_err());
    let doc = word_unsigned(&s.card, &s.helper, PAUSE, Decision::Resume, NOW, 300).unwrap();
    let forged = signed_by(&doc, &who(9));
    assert!(verify(&forged, &s.card, &st, NOW).is_err());
    // Another owner names themselves as issuer, signs properly: not the owner.
    let mut theirs = doc.clone();
    theirs["issuer"] = json!(who(9).did);
    let err = verify(&signed_by(&theirs, &who(9)), &s.card, &st, NOW).unwrap_err();
    assert!(
        err.to_string()
            .contains("not signed by the job card's owner"),
        "{err}"
    );
    // Another owner's own card, counted at the same vitals: its word lets go
    // on only under that card.
    let other_card = card_for(&who(9), &who(2), &s.vitals, "Run the tests");
    let word = build(&other_card, &who(9), &s.helper, PAUSE, "resume", NOW).unwrap();
    assert!(verify(&word, &s.card, &st, NOW).is_err());
    let theirs = verify(&word, &other_card, &st, NOW).unwrap();
    assert_ne!(
        theirs["cardDigest"],
        json!(crate::job::card_digest(&s.card).unwrap())
    );
}

#[test]
fn a_changed_word_is_refused() {
    let s = setup();
    let st = store(&s);
    let word = build(&s.card, &s.owner, &s.helper, PAUSE, "resume", NOW).unwrap();
    for (path, value) in [
        ("id", json!(who(5).did)),
        ("approves", json!(format!("pause:{OTHER_PAUSE}"))),
        ("decision", json!("stop")),
        ("job", json!("sha256:00")),
    ] {
        let mut changed = word.clone();
        changed["credentialSubject"][path] = value;
        assert!(verify(&changed, &s.card, &st, NOW).is_err(), "{path}");
    }
    let mut longer = word.clone();
    longer["validUntil"] = json!(at(600));
    assert!(verify(&longer, &s.card, &st, NOW).is_err());
    let mut extra = word.clone();
    extra["credentialSubject"]["also"] = json!("this");
    assert!(verify(&extra, &s.card, &st, NOW).is_err());
}

#[test]
fn a_word_is_good_only_in_its_time() {
    let s = setup();
    let st = store(&s);
    let word = build(&s.card, &s.owner, &s.helper, PAUSE, "resume", NOW).unwrap();
    assert!(verify(&word, &s.card, &st, &at(299)).is_ok());
    assert!(verify(&word, &s.card, &st, &at(400)).is_err(), "ended");
    assert!(verify(&word, &s.card, &st, &at(-400)).is_err(), "not yet");
    // At most 15 minutes, built or by hand.
    assert!(build_json(
        &json!({"fn": "job.pauseBuild", "card": s.card, "did": s.helper,
        "pause": PAUSE, "decision": "resume", "now": NOW, "seconds": 901,
        "seed": hex(&s.owner.seed)})
    )
    .is_err());
    let mut doc = word_unsigned(&s.card, &s.helper, PAUSE, Decision::Resume, NOW, 300).unwrap();
    doc["validUntil"] = json!(at(901));
    assert!(verify(&signed_by(&doc, &s.owner), &s.card, &st, NOW).is_err());
}

#[test]
fn a_word_for_a_card_counted_elsewhere_or_a_forged_card_is_refused() {
    let s = setup();
    let word = build(&s.card, &s.owner, &s.helper, PAUSE, "pause", NOW).unwrap();
    assert!(verify(&word, &s.card, STORE_ID, NOW).is_err());
    assert!(verify(&word, &s.card, &who(8).did, NOW).is_err());
    let mut forged = s.card.clone();
    forged["credentialSubject"]["intent"]["target"] = json!("prod");
    assert!(verify(&word, &forged, &store(&s), NOW).is_err());
}

#[test]
fn pause_ids_and_words_are_checked() {
    let id = new_pause_id().unwrap();
    assert!(pause_id_ok(&id));
    assert_ne!(id, new_pause_id().unwrap());
    for bad in [
        "",
        "pz_",
        "pz_0OIl",
        "st_4Ld6nMnFzTpTqYz8uY1yLJ",
        "pz_4Ld6nMnFzTpTqYz8uY1yLJx",
    ] {
        assert!(!pause_id_ok(bad), "{bad}");
    }
    let s = setup();
    assert!(build(&s.card, &s.owner, &s.helper, "pz_bad", "pause", NOW).is_err());
    assert!(build(&s.card, &s.owner, "someone", PAUSE, "pause", NOW).is_err());
    assert!(build(&s.card, &s.owner, &s.helper, PAUSE, "stop", NOW).is_err());
    assert!(new_json(&json!({"fn": "job.pauseNew", "x": 1})).is_err());
}

fn check(card: &str, chain: &[&str]) -> Value {
    let mut family = Vec::new();
    let mut parent = Value::Null;
    for did in chain {
        family.push(json!({"did": did, "parent": parent}));
        parent = json!(did);
    }
    json!({"cardDigest": card, "family": family, "caller": chain.last().unwrap()})
}

#[test]
fn a_pause_covers_the_agent_and_every_helper_under_it_only() {
    let pauses = vec![json!({"pause": PAUSE, "did": "did:key:h1", "card": "sha256:card"})];
    let covered =
        |chain: &[&str]| covering(&pauses, &check("sha256:card", chain), &json!({})).is_some();
    assert!(
        covered(&["did:key:lead", "did:key:h1"]),
        "the paused helper"
    );
    assert!(
        covered(&["did:key:lead", "did:key:h1", "did:key:h1a"]),
        "its helper"
    );
    assert!(covered(&[
        "did:key:lead",
        "did:key:h1",
        "did:key:h1a",
        "did:key:h1b"
    ]));
    assert!(!covered(&["did:key:lead"]), "the agent above it");
    assert!(!covered(&["did:key:lead", "did:key:h2"]), "a sibling");
    assert!(
        !covered(&["did:key:lead", "did:key:h2", "did:key:h2a"]),
        "a sibling's helper"
    );
    // Another card's calls are not covered, even by the same agent.
    assert!(covering(
        &pauses,
        &check("sha256:other", &["did:key:lead", "did:key:h1"]),
        &json!({})
    )
    .is_none());
    // The rule: the pause highest in the chain is named.
    let two = vec![
        json!({"pause": OTHER_PAUSE, "did": "did:key:h1a", "card": "sha256:card"}),
        json!({"pause": PAUSE, "did": "did:key:h1", "card": "sha256:card"}),
    ];
    let said = covers_json(&json!({"fn": "job.pauseCovers", "pauses": two,
        "check": check("sha256:card", &["did:key:lead", "did:key:h1", "did:key:h1a"])}))
    .unwrap();
    assert_eq!(
        said,
        json!({"pause": PAUSE, "did": "did:key:h1", "reach": "below"})
    );
    let none = covers_json(&json!({"fn": "job.pauseCovers", "pauses": [],
        "check": check("sha256:card", &["did:key:lead"])}))
    .unwrap();
    assert_eq!(none, json!({"pause": null}));
    assert!(
        covers_json(&json!({"fn": "job.pauseCovers", "pauses": [{"did": "x"}],
        "check": {}}))
        .is_err()
    );
}

#[test]
fn a_rules_pause_reaches_its_agent_alone_and_a_family_pause_reaches_every_call() {
    let one =
        vec![json!({"pause": PAUSE, "did": "did:key:h1", "card": "sha256:card", "reach": "self"})];
    let covered = |pauses: &[Value], chain: &[&str]| {
        covering(pauses, &check("sha256:card", chain), &json!({})).is_some()
    };
    assert!(
        covered(&one, &["did:key:lead", "did:key:h1"]),
        "the agent the rule paused"
    );
    assert!(
        !covered(&one, &["did:key:lead", "did:key:h1", "did:key:h1a"]),
        "not its helper"
    );
    assert!(!covered(&one, &["did:key:lead"]), "not the lead");
    // A rule's pause of the lead pauses the lead alone.
    let lead = vec![
        json!({"pause": PAUSE, "did": "did:key:lead", "card": "sha256:card", "reach": "self"}),
    ];
    assert!(covered(&lead, &["did:key:lead"]));
    assert!(
        !covered(&lead, &["did:key:lead", "did:key:h2"]),
        "the lead's helpers go on"
    );
    // A family pause reaches every call under the card, and only that card.
    let family = vec![
        json!({"pause": PAUSE, "did": "did:key:lead", "card": "sha256:card", "reach": "family"}),
    ];
    for chain in [
        &["did:key:lead"][..],
        &["did:key:lead", "did:key:h2"],
        &["did:key:lead", "did:key:h2", "did:key:h2a"],
    ] {
        assert!(covered(&family, chain), "{chain:?}");
    }
    assert!(covering(
        &family,
        &check("sha256:other", &["did:key:lead"]),
        &json!({})
    )
    .is_none());
    // Reach is one of three words.
    assert!(covers_json(&json!({"fn": "job.pauseCovers",
        "pauses": [{"pause": PAUSE, "did": "did:key:h1", "card": "sha256:card", "reach": "all"}],
        "check": check("sha256:card", &["did:key:lead"])}))
    .is_err());
}

#[test]
fn a_rules_pause_covers_a_helper_first_seen_after_it_and_not_one_from_before() {
    let pauses = vec![
        json!({"pause": PAUSE, "did": "did:key:h1", "card": "sha256:card",
                             "reach": "self", "since": "2026-12-30T10:00:00Z"}),
    ];
    let covered = |chain: &[&str], seen: Value| {
        covering(&pauses, &check("sha256:card", chain), &seen).is_some()
    };
    let chain = ["did:key:lead", "did:key:h1", "did:key:h1a"];
    // Made before the pause: it did nothing wrong, and keeps working.
    assert!(!covered(
        &chain,
        json!({"did:key:h1a": "2026-12-30T09:59:59Z"})
    ));
    // To the millisecond.
    assert!(!covered(
        &chain,
        json!({"did:key:h1a": "2026-12-30T09:59:59.999Z"})
    ));
    assert!(covered(
        &chain,
        json!({"did:key:h1a": "2026-12-30T10:00:00.001Z"})
    ));
    // First seen at or after the pause, or never seen: a way round it.
    assert!(covered(
        &chain,
        json!({"did:key:h1a": "2026-12-30T10:00:00Z"})
    ));
    assert!(covered(&chain, json!({})));
    // A helper made later by a helper from before: still below the pause.
    let deeper = ["did:key:lead", "did:key:h1", "did:key:h1a", "did:key:h1a1"];
    assert!(covered(
        &deeper,
        json!({"did:key:h1a": "2026-12-30T09:00:00Z"})
    ));
    // Never above or beside the paused agent.
    assert!(!covered(&["did:key:lead"], json!({})));
    assert!(!covered(&["did:key:lead", "did:key:h2"], json!({})));
    // The answer says how far the pause reaches; a bad time is refused.
    let said = covers_json(&json!({"fn": "job.pauseCovers", "pauses": pauses,
        "check": check("sha256:card", &chain), "seen": {}}))
    .unwrap();
    assert_eq!(
        said,
        json!({"pause": PAUSE, "did": "did:key:h1", "reach": "self"})
    );
    let bad = json!([{"pause": PAUSE, "did": "did:key:h1", "card": "sha256:card",
                      "reach": "self", "since": "yesterday"}]);
    assert!(covers_json(&json!({"fn": "job.pauseCovers", "pauses": bad,
        "check": check("sha256:card", &chain)}))
    .is_err());
    assert!(covers_json(&json!({"fn": "job.pauseCovers", "pauses": [],
        "check": check("sha256:card", &chain), "seen": {"did:key:h1a": 5}}))
    .is_err());
}

#[test]
fn only_off_card_calls_and_full_lines_after_being_told_are_tries() {
    use crate::job::*;
    assert!(is_try(CODE_OUTSIDE, false));
    assert!(is_try(CODE_FULL, true));
    assert!(!is_try(CODE_FULL, false), "the first time it is told");
    for code in [
        CODE_ALREADY_USED,
        CODE_PASS_MISSING,
        CODE_PASS_STALE,
        CODE_PROOF_INVALID,
        CODE_PROOF_MISSING,
        CODE_UNAVAILABLE,
        CODE_WRONG_STORE,
        CODE_STOPPED,
        CODE_PAUSED,
        CODE_FROZEN,
        CODE_ASK,
        "nonce_replay",
        "signature_invalid",
    ] {
        assert!(!is_try(code, true), "{code}");
    }
    let said = is_try_json(&json!({"fn": "job.isTry", "code": "job_outside"})).unwrap();
    assert_eq!(said, json!({"try": true}));
    assert!(is_try_json(&json!({"fn": "job.isTry", "code": "job_full", "told": "yes"})).is_err());
}

#[test]
fn a_paused_answer_gives_the_paused_refusal() {
    let said = crate::job::rules_json(&json!({"fn": "job.answer",
        "check": {"kind": "limited"}, "taken": {"answer": "paused"}}))
    .unwrap();
    assert_eq!(said["allowed"], json!(false));
    assert_eq!(said["code"], json!("job_paused"));
    assert_eq!(said["reason"], json!("agent paused"));
    let free = crate::job::rules_json(&json!({"fn": "job.answer",
        "check": {"kind": "free"}, "taken": {"answer": "paused"}}))
    .unwrap();
    assert_eq!(free["code"], json!("job_paused"));
}

#[test]
fn a_frozen_answer_gives_the_frozen_refusal() {
    for kind in ["limited", "free", "ask"] {
        let said = crate::job::rules_json(&json!({"fn": "job.answer",
            "check": {"kind": kind}, "taken": {"answer": "frozen"}}))
        .unwrap();
        assert_eq!(said["allowed"], json!(false), "{kind}");
        assert_eq!(said["code"], json!("job_frozen"), "{kind}");
        assert_eq!(said["reason"], json!("agent frozen"), "{kind}");
    }
}

#[test]
fn the_rules_are_in_the_job_table() {
    for name in [
        "job.pauseNew",
        "job.pauseBuild",
        "job.pauseVerify",
        "job.pauseCovers",
        "job.isTry",
    ] {
        assert!(
            crate::job::rules_json(&json!({"fn": name}))
                .map_or_else(|e| !e.to_string().contains("must be one of"), |_| true),
            "{name}"
        );
    }
}
