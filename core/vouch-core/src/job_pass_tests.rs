//! Job passes and session proofs at the guard: a card counted at a vitals
//! service, and every way a call under it can come without the right pass.

use serde_json::{json, Value};

use crate::data_integrity::{self, BuildProofOptions};
use crate::job::tests::{call_cred, sign, who, Who, CARD_ID, NOW, STORE_ID};
use crate::job::{self, issue, Card};
use crate::live_pass_build::{build_live_pass, JobPassParts, LivePassParts};
use crate::multikey::encode_mldsa_public;
use crate::pq::{MlDsaKeyPair, MlDsaLevel};
use crate::session_proof;

const SESSION: [u8; 32] = [11u8; 32];
const THIEF: [u8; 32] = [12u8; 32];

/// An ML-DSA key for each name used here, made once.
fn mldsa(name: &str) -> &'static MlDsaKeyPair {
    use std::sync::OnceLock;
    static KEYS: OnceLock<Vec<MlDsaKeyPair>> = OnceLock::new();
    let names = ["session", "thief", "vitals", "other"];
    let keys = KEYS.get_or_init(|| {
        let made = names.map(|_| MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap());
        made.into()
    });
    &keys[names.iter().position(|n| *n == name).unwrap()]
}

fn mldsa_text(name: &str) -> String {
    encode_mldsa_public(&mldsa(name).public_key()).unwrap()
}

/// A session proof with one signature, as 5.0.0 makes it.
fn proof_one(call: &Value, seed: &[u8], created: &str) -> Value {
    session_proof::build_with(call, seed, None, created).unwrap()
}

/// A session proof with both signatures.
fn proof_two(call: &Value, seed: &[u8], second: &str, created: &str) -> Value {
    session_proof::build_with(call, seed, Some(mldsa(second)), created).unwrap()
}

fn at(offset: i64) -> String {
    crate::time::epoch_seconds_to_iso(crate::time::iso_to_epoch_seconds(NOW).unwrap() + offset)
}

fn vitals_body(vitals: &Who) -> Value {
    json!({
        "title": "Run the tests",
        "endsIn": 3600,
        "vitals": vitals.did,
        "lines": [{"action": "run_tests"}, {"action": "crm_lookup", "max": 5}],
    })
}

fn vitals_card(owner: &Who, agent: &Who, vitals: &Who) -> Value {
    let issued = issue(
        &vitals_body(vitals),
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

/// A job pass with one signature, as 5.0.0 makes it.
fn pass(vitals: &Who, agent: &Who, card_digest: &str, from: i64, seconds: u64) -> Value {
    let unsigned = unsigned_pass(vitals, agent, card_digest, None, from, seconds);
    let opts = BuildProofOptions::new(
        crate::verification_method::ed25519_method(&vitals.did),
        unsigned["validFrom"].as_str().unwrap(),
    );
    data_integrity::sign(&unsigned, &vitals.seed, &opts).unwrap()
}

/// A job pass with both signatures, the second by the ML-DSA key `second`,
/// that names the session's ML-DSA key.
fn pass_two(
    (vitals, second): (&Who, &str),
    agent: &Who,
    card_digest: &str,
    from: i64,
    seconds: u64,
) -> Value {
    let named = mldsa_text("session");
    let unsigned = unsigned_pass(vitals, agent, card_digest, Some(&named), from, seconds);
    two_proofs(&unsigned, vitals, second)
}

fn two_proofs(unsigned: &Value, vitals: &Who, second: &str) -> Value {
    let signer = crate::hybrid::PqSigner {
        key: mldsa(second),
        verification_method: &format!("{}#key-2", vitals.did),
    };
    crate::hybrid::sign_set(
        unsigned,
        &vitals.seed,
        &crate::verification_method::ed25519_method(&vitals.did),
        Some(signer),
        None,
        unsigned["validFrom"].as_str().unwrap(),
    )
    .unwrap()
}

/// The pass before it is signed, starting `from` seconds after NOW.
fn unsigned_pass(
    vitals: &Who,
    agent: &Who,
    card_digest: &str,
    session_mldsa_key: Option<&str>,
    from: i64,
    seconds: u64,
) -> Value {
    let issuers = [vitals.did.clone()];
    let scope = ["agent_actions".to_string()];
    let key = session_proof::session_key_of(&SESSION).unwrap();
    let start = crate::time::iso_to_epoch_seconds(NOW).unwrap() + from;
    let parts = LivePassParts {
        subject_did: &agent.did,
        vitals_dids: &issuers,
        decay_lambda: 0.0,
        initial_trust: 1.0,
        max_ttl_seconds: 3600,
        scope: &scope,
        valid_seconds: seconds.min(30),
        authority_epoch: None,
        issued_at_ns: i128::from(start) * 1_000_000_000,
        live_pass_id: Some("urn:uuid:00000000-0000-4000-8000-0000000000aa"),
        authority: None,
        session_id: Some("urn:uuid:s"),
        job: Some(JobPassParts {
            session_key: &key,
            session_mldsa_key,
            card_digest,
        }),
    };
    let mut unsigned = Value::Object(build_live_pass(&parts).unwrap());
    if seconds > 30 {
        // A pass that claims more than a job pass may: the builder refuses
        // it, so a forger writes it by hand.
        unsigned["validUntil"] = json!(crate::time::epoch_seconds_to_iso(start + seconds as i64));
    }
    unsigned
}

struct Setup {
    owner: Who,
    lead: Who,
    vitals: Who,
    card: Value,
    digest: String,
}

fn setup() -> Setup {
    let owner = who(1);
    let lead = who(2);
    let vitals = who(5);
    let card = vitals_card(&owner, &lead, &vitals);
    let digest = job::card_digest(&card).unwrap();
    Setup {
        owner,
        lead,
        vitals,
        card,
        digest,
    }
}

/// One round of the core guard loop. `extra` goes into the policy.
fn round(
    s: &Setup,
    credential: &Value,
    live_pass: Option<&Value>,
    proof: Option<&Value>,
    extra: Value,
    now: &str,
) -> Value {
    // These calls carry the Ed25519 proof alone: the guard opts out.
    let mut policy = json!({"version": 1, "target": "acme-dev", "trust": {"roots": [s.owner.did]},
        "credential": {"requirePostQuantum": false},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "job:*/*"}]}]});
    if let Value::Object(more) = extra {
        for (k, v) in more {
            match (k.as_str(), v) {
                ("credential", Value::Object(given)) => {
                    for (name, value) in given {
                        policy["credential"][name] = value;
                    }
                }
                (name, v) => policy[name] = v,
            }
        }
    }
    let resource = credential["credentialSubject"]["intent"]["resource"].clone();
    crate::guard::rules_json(&json!({
        "fn": "step", "policy": policy.to_string(), "credential": credential.to_string(),
        "call": {"action": "run_tests", "resource": resource, "target": "acme-dev",
                 "livePass": live_pass, "sessionProof": proof},
        "now": now, "revokedList": null, "can": [], "answers": {},
        "job": {"storeId": s.vitals.did, "arguments": {}},
    }))
    .unwrap()
}

fn code(reply: &Value) -> Value {
    reply["decision"]["code"].clone()
}

#[test]
fn a_call_with_its_job_pass_and_session_proof_goes_on() {
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let lp = pass(&s.vitals, &s.lead, &s.digest, -10, 30);
    let proof = proof_one(&credential, &SESSION, NOW);
    let reply = round(&s, &credential, Some(&lp), Some(&proof), json!({}), NOW);
    assert_eq!(reply["next"], "mark", "{reply}");
}

#[test]
fn a_call_with_no_job_pass_is_refused() {
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let proof = proof_one(&credential, &SESSION, NOW);
    let reply = round(&s, &credential, None, Some(&proof), json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PASS_MISSING, "{reply}");
    assert_eq!(
        reply["decision"]["reason"],
        job::reason_for(job::CODE_PASS_MISSING)
    );
}

#[test]
fn a_copied_did_key_with_the_agents_pass_but_no_session_key_is_refused() {
    // The thief has the agent's DID key and its pass, so it can sign a call,
    // but not the session key, which never left the running agent.
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let lp = pass(&s.vitals, &s.lead, &s.digest, -10, 30);
    let reply = round(&s, &credential, Some(&lp), None, json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PROOF_MISSING, "{reply}");
    let forged = proof_one(&credential, &THIEF, NOW);
    let reply = round(&s, &credential, Some(&lp), Some(&forged), json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PROOF_INVALID, "{reply}");
}

#[test]
fn a_session_proof_replayed_on_another_call_is_refused() {
    let s = setup();
    let first = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let second = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    assert_ne!(first, second);
    let lp = pass(&s.vitals, &s.lead, &s.digest, -10, 30);
    let proof = proof_one(&first, &SESSION, NOW);
    let reply = round(&s, &second, Some(&lp), Some(&proof), json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PROOF_INVALID, "{reply}");
}

#[test]
fn a_pass_from_a_second_trusted_vitals_is_refused() {
    let s = setup();
    let other = who(6);
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let lp = pass(&other, &s.lead, &s.digest, -10, 30);
    let proof = proof_one(&credential, &SESSION, NOW);
    // The guard trusts both vitals services; the card names one.
    let trusts_both = json!({"heartbeat": {"vitals": [s.vitals.did, other.did]}});
    let reply = round(&s, &credential, Some(&lp), Some(&proof), trusts_both, NOW);
    assert_eq!(code(&reply), job::CODE_PASS_WRONG_VITALS, "{reply}");
}

#[test]
fn a_pass_for_another_card_is_refused() {
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let lp = pass(&s.vitals, &s.lead, "uANOTHERCARD", -10, 30);
    let proof = proof_one(&credential, &SESSION, NOW);
    let reply = round(&s, &credential, Some(&lp), Some(&proof), json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PASS_MISSING, "{reply}");
}

#[test]
fn an_old_or_early_pass_is_refused_whatever_the_guards_clock_skew() {
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let proof = proof_one(&credential, &SESSION, NOW);
    let loose = json!({"credential": {"clockSkew": "120s"}});
    for (from, why) in [(-31, "31 s old"), (6, "6 s ahead"), (-35, "35 s old")] {
        let lp = pass(&s.vitals, &s.lead, &s.digest, from, 30);
        for extra in [json!({}), loose.clone()] {
            let reply = round(&s, &credential, Some(&lp), Some(&proof), extra, NOW);
            assert_eq!(code(&reply), job::CODE_PASS_STALE, "{why}: {reply}");
        }
    }
    // 30 s old and 5 s ahead are still good.
    for from in [-30, 5] {
        let lp = pass(&s.vitals, &s.lead, &s.digest, from, 30);
        let reply = round(&s, &credential, Some(&lp), Some(&proof), json!({}), NOW);
        assert_eq!(reply["next"], "mark", "{from}: {reply}");
    }
}

#[test]
fn a_pass_that_widens_its_card_is_refused() {
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let proof = proof_one(&credential, &SESSION, NOW);
    // Signed by the right vitals, but good for an hour.
    let long = pass(&s.vitals, &s.lead, &s.digest, -10, 3600);
    let reply = round(&s, &credential, Some(&long), Some(&proof), json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PASS_STALE, "{reply}");
    // A pass that runs past the card's end.
    let lp = pass(&s.vitals, &s.lead, &s.digest, -10, 30);
    let request = json!({
        "requirePostQuantum": false,
        "livePass": lp, "issuer": s.lead.did, "now": NOW, "trustThreshold": 0.5, "quorum": 1,
        "vitals": [s.vitals.did], "sessionProof": proof, "call": credential,
        "job": {"vitals": s.vitals.did, "cardDigest": s.digest, "cardUntil": at(10)},
    });
    let reply = crate::live_pass::session_refusal_json(&request).unwrap();
    assert_eq!(reply["refusal"]["code"], job::CODE_PASS_STALE, "{reply}");
    let mut fits = request.clone();
    fits["job"]["cardUntil"] = json!(at(3600));
    let reply = crate::live_pass::session_refusal_json(&fits).unwrap();
    assert_eq!(reply["refusal"], Value::Null, "{reply}");
}

#[test]
fn a_pass_the_session_key_was_used_after_is_refused() {
    // The session key's pass ended: the agent can still sign with the key,
    // but the guard wants a pass it can show now.
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let lp = pass(&s.vitals, &s.lead, &s.digest, -60, 30);
    let proof = proof_one(&credential, &SESSION, NOW);
    let reply = round(&s, &credential, Some(&lp), Some(&proof), json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PASS_STALE, "{reply}");
    // A fresh pass, but a proof made with the key long before it.
    let fresh = pass(&s.vitals, &s.lead, &s.digest, -5, 30);
    let old = proof_one(&credential, &SESSION, &at(-60));
    let reply = round(&s, &credential, Some(&fresh), Some(&old), json!({}), NOW);
    assert_eq!(code(&reply), job::CODE_PROOF_INVALID, "{reply}");
}

#[test]
fn a_vitals_the_guard_has_no_key_for_gives_no_job_pass() {
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let lp = pass(&s.vitals, &s.lead, &s.digest, -10, 30);
    let proof = proof_one(&credential, &SESSION, NOW);
    let request = json!({
        "requirePostQuantum": false,
        "livePass": lp, "issuer": s.lead.did, "now": NOW, "trustThreshold": 0.5, "quorum": 1,
        "sessionProof": proof, "call": credential,
        "job": {"vitals": s.vitals.did, "cardDigest": s.digest},
    });
    assert_eq!(
        crate::live_pass::session_refusal_json(&request).unwrap()["refusal"],
        Value::Null
    );
    // A did:web vitals the guard has no key for.
    let mut unknown = request.clone();
    unknown["job"]["vitals"] = json!("did:web:vitals.example.com");
    let reply = crate::live_pass::session_refusal_json(&unknown).unwrap();
    assert_eq!(
        reply["refusal"]["code"],
        job::CODE_PASS_WRONG_VITALS,
        "{reply}"
    );
}

#[test]
fn a_plain_card_needs_no_job_pass() {
    let owner = who(1);
    let lead = who(2);
    let card = crate::job::tests::card(&owner, &lead);
    let credential = call_cred(&lead, &[card], "run_tests", &json!({}));
    assert_eq!(job::pass_context(&credential), None);
    let s = setup();
    let credential = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let context = job::pass_context(&credential).unwrap();
    assert_eq!(context["vitals"], json!(s.vitals.did));
    assert_eq!(context["cardDigest"], json!(s.digest));
}

// --- The card's Stage 2 members ---------------------------------------------

fn card_with(more: Value) -> crate::error::Result<Card> {
    let vitals = who(5);
    let mut job = json!({
        "format": 1, "title": "t",
        "lines": [{"id": "f1", "action": "run_tests"}, {"id": "f2", "action": "read_file"},
                  {"id": "l1", "action": "crm_lookup", "max": 5}],
        "countedAt": {"vitals": vitals.did},
    });
    if let Value::Object(m) = more {
        for (k, v) in m {
            job[k] = v;
        }
    }
    Card::read(&job)
}

#[test]
fn a_card_counted_at_a_vitals_reads_back_the_same() {
    let card = card_with(json!({
        "watchedBy": ["did:key:z6MkA", "did:key:z6MkB"],
        "offline": [{"after": 0, "lines": ["f1", "f2"]}, {"after": 600, "lines": ["f1"]},
                    {"after": 3600, "lines": []}],
    }))
    .unwrap();
    assert_eq!(card.vitals.as_deref(), Some(who(5).did.as_str()));
    assert_eq!(card.store, who(5).did);
    assert_eq!(card.watched_by.len(), 2);
    assert_eq!(card.offline.len(), 3);
    assert_eq!(Card::read(&card.to_json()).unwrap(), card);
}

#[test]
fn the_cards_stage2_members_are_read_strictly() {
    for (bad, why) in [
        (json!({"watchedBy": []}), "empty watchers"),
        (
            json!({"watchedBy": ["did:key:z6MkB", "did:key:z6MkA"]}),
            "unsorted watchers",
        ),
        (
            json!({"watchedBy": ["did:key:z6MkA", "did:key:z6MkA"]}),
            "a watcher twice",
        ),
        (
            json!({"watchedBy": ["guard-1"]}),
            "a watcher that is not a DID",
        ),
        (
            json!({"watchedBy": (0..17).map(|i| format!("did:key:z{i:03}")).collect::<Vec<_>>()}),
            "17 watchers",
        ),
        (json!({"offline": []}), "no steps"),
        (
            json!({"offline": [{"after": 600, "lines": []}, {"after": 600, "lines": []}]}),
            "steps that do not go up",
        ),
        (
            json!({"offline": [{"after": 1.5, "lines": []}]}),
            "a step at a fraction",
        ),
        (
            json!({"offline": [{"after": -1, "lines": []}]}),
            "a step before 0",
        ),
        (
            json!({"offline": [{"after": 0, "lines": ["x9"]}]}),
            "a line not on the card",
        ),
        (
            json!({"offline": [{"after": 0, "lines": ["f1", "f1"]}]}),
            "a line twice",
        ),
        (
            json!({"offline": [{"after": 0, "lines": [], "more": 1}]}),
            "a step member",
        ),
        (
            json!({"countedAt": {"vitals": "did:example:x"}}),
            "a vitals that is not did:key or did:web",
        ),
        (
            json!({"countedAt": {"vitals": "did:key:zNotAKey"}}),
            "a did:key with no Ed25519 key",
        ),
        (
            json!({"countedAt": {"vitals": "did:web:v.example", "store": STORE_ID}}),
            "two counters",
        ),
    ] {
        assert!(card_with(bad.clone()).is_err(), "{why}: {bad}");
    }
    // Watchers and offline steps are for a card counted at a vitals.
    let plain = json!({"format": 1, "title": "t", "lines": [{"id": "f1", "action": "run_tests"}],
        "countedAt": {"store": STORE_ID}, "watchedBy": ["did:key:z6MkA"]});
    assert!(Card::read(&plain).is_err());
    assert!(card_with(json!({"countedAt": {"vitals": "did:web:vitals.example.com"}})).is_ok());
}

#[test]
fn issue_puts_the_vitals_on_the_card() {
    let owner = who(1);
    let lead = who(2);
    let vitals = who(5);
    let mut body = vitals_body(&vitals);
    body["watchedBy"] = json!(["did:key:z6MkB", "did:key:z6MkA", "did:key:z6MkB"]);
    body["offline"] = json!([{"after": 600, "lines": ["f1"]}]);
    let issued = issue(
        &body, CARD_ID, STORE_ID, NOW, &owner.did, &lead.did, "acme-dev",
    )
    .unwrap();
    let card = &issued["intent"]["policy"]["job"];
    assert_eq!(card["countedAt"], json!({"vitals": vitals.did}));
    assert_eq!(card["watchedBy"], json!(["did:key:z6MkA", "did:key:z6MkB"]));
    assert_eq!(card["offline"], json!([{"after": 600, "lines": ["f1"]}]));
    body["vitals"] = json!("did:example:nope");
    assert!(issue(&body, CARD_ID, STORE_ID, NOW, &owner.did, &lead.did, "acme-dev").is_err());
}

// --- The vectors ---------------------------------------------------------------

fn vectors_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/job")
}

/// The session refusal cases: each a request for `guard_session_refusal` and
/// the job code it gives (null when the call goes on).
fn pass_cases() -> Value {
    let s = setup();
    let first = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let second = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let ours = (&s.vitals, "vitals");
    let good = pass_two(ours, &s.lead, &s.digest, -10, 30);
    let proof = proof_two(&first, &SESSION, "session", NOW);
    let pin = |vitals: &Who, second: &str| json!({"ed25519": vitals.did.trim_start_matches("did:key:"), "mldsa": mldsa_text(second)});
    let mut pins = json!({});
    pins[&s.vitals.did] = pin(&s.vitals, "vitals");
    let base = json!({
        "requireSession": false, "trustThreshold": 0.5, "quorum": 1, "issuer": s.lead.did,
        "now": NOW, "vitals": pins, "livePass": good, "sessionProof": proof, "call": first,
        "job": {"vitals": s.vitals.did, "cardDigest": s.digest, "cardUntil": at(3600)},
    });
    let with = |name: &str, value: Value| {
        let mut r = base.clone();
        r[name] = value;
        r
    };
    let other = who(6);
    let mut past_end = base.clone();
    past_end["job"]["cardUntil"] = json!(at(10));
    let mut unknown = base.clone();
    unknown["job"]["vitals"] = json!("did:web:vitals.example.com");
    // What an agent and a vitals service of 5.0.0 send: one signature each,
    // and no ML-DSA key for the session.
    let mut older = base.clone();
    older["livePass"] = pass(&s.vitals, &s.lead, &s.digest, -10, 30);
    older["sessionProof"] = proof_one(&base["call"], &SESSION, NOW);
    let mut older_read = older.clone();
    older_read["requirePostQuantum"] = json!(false);
    let mut one_read = base.clone();
    one_read["requirePostQuantum"] = json!(false);
    let unnamed = unsigned_pass(&s.vitals, &s.lead, &s.digest, None, -10, 30);
    let mut no_pin = base.clone();
    no_pin["vitals"] = json!({});
    let mut other_pin = base.clone();
    other_pin["vitals"][&s.vitals.did] = pin(&s.vitals, "other");
    let cases: Vec<(&str, Value)> = vec![
        (
            "the call has its job pass and a session proof",
            base.clone(),
        ),
        ("no live pass", with("livePass", Value::Null)),
        (
            "no session proof: a copied DID key cannot make one",
            with("sessionProof", Value::Null),
        ),
        (
            "a session proof by another key",
            with("sessionProof", proof_two(&first, &THIEF, "thief", NOW)),
        ),
        (
            "a session proof made for another call",
            with("call", second),
        ),
        (
            "a session proof made a minute before",
            with(
                "sessionProof",
                proof_two(&first, &SESSION, "session", &at(-60)),
            ),
        ),
        (
            "a pass from another vitals service",
            with(
                "livePass",
                pass_two((&other, "other"), &s.lead, &s.digest, -10, 30),
            ),
        ),
        (
            "a pass for another card",
            with("livePass", pass_two(ours, &s.lead, "uANOTHERCARD", -10, 30)),
        ),
        (
            "a pass 31 seconds old",
            with("livePass", pass_two(ours, &s.lead, &s.digest, -31, 30)),
        ),
        (
            "a pass 6 seconds ahead",
            with("livePass", pass_two(ours, &s.lead, &s.digest, 6, 30)),
        ),
        (
            "a pass 30 seconds old",
            with("livePass", pass_two(ours, &s.lead, &s.digest, -30, 30)),
        ),
        (
            "a pass 5 seconds ahead",
            with("livePass", pass_two(ours, &s.lead, &s.digest, 5, 30)),
        ),
        (
            "a pass good for an hour",
            with("livePass", pass_two(ours, &s.lead, &s.digest, -10, 3600)),
        ),
        ("a pass that runs past the card's end", past_end),
        ("a did:web vitals the guard has no key for", unknown),
        ("a pass and a session proof with one signature", older),
        (
            "a pass and a session proof with one signature, read with requirePostQuantum false",
            older_read,
        ),
        (
            "both signatures, read with requirePostQuantum false",
            one_read,
        ),
        (
            "a pass that names no sessionMldsaKey",
            with("livePass", two_proofs(&unnamed, &s.vitals, "vitals")),
        ),
        (
            "a session proof with one signature under a pass that names sessionMldsaKey",
            with("sessionProof", proof_one(&base["call"], &SESSION, NOW)),
        ),
        (
            "a session proof whose ML-DSA signature is by another key",
            with(
                "sessionProof",
                proof_two(&base["call"], &SESSION, "thief", NOW),
            ),
        ),
        (
            "a pass whose ML-DSA signature is by another key",
            with(
                "livePass",
                pass_two((&s.vitals, "other"), &s.lead, &s.digest, -10, 30),
            ),
        ),
        ("a vitals service whose ML-DSA key is not pinned", no_pin),
        ("a vitals service pinned with another ML-DSA key", other_pin),
    ];
    Value::Array(
        cases
            .into_iter()
            .map(|(what, request)| {
                let answer = crate::live_pass::session_refusal_json(&request).unwrap();
                json!({"what": what, "request": request, "code": answer["refusal"]["code"],
                       "detail": answer["refusal"]["detail"]})
            })
            .collect(),
    )
}

fn proof_cases() -> Value {
    let s = setup();
    let call = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let other = call_cred(&s.lead, &[s.card.clone()], "run_tests", &json!({}));
    let key = session_proof::session_key_of(&SESSION).unwrap();
    let proof = proof_two(&call, &SESSION, "session", NOW);
    let one = proof_one(&call, &SESSION, NOW);
    let other_key = proof_two(&call, &SESSION, "thief", NOW);
    let mut relabeled = proof_two(&call, &THIEF, "session", NOW);
    relabeled[0]["verificationMethod"] = json!(session_proof::method_of(&key));
    let mut extra = proof.clone();
    extra[0]["domain"] = json!("example.com");
    let checks: Vec<(&str, Value, &Value, String, bool)> = vec![
        (
            "the proof of its call",
            proof.clone(),
            &call,
            NOW.to_string(),
            true,
        ),
        (
            "the proof on another call",
            proof.clone(),
            &other,
            NOW.to_string(),
            false,
        ),
        (
            "another key's proof, named as the session key's",
            relabeled,
            &call,
            NOW.to_string(),
            false,
        ),
        (
            "a proof with a member more",
            extra,
            &call,
            NOW.to_string(),
            false,
        ),
        ("35 seconds later", proof.clone(), &call, at(35), true),
        ("36 seconds later", proof.clone(), &call, at(36), false),
        (
            "5 seconds before it was made",
            proof.clone(),
            &call,
            at(-5),
            true,
        ),
        ("6 seconds before it was made", proof, &call, at(-6), false),
        (
            "the Ed25519 signature alone",
            one.clone(),
            &call,
            NOW.to_string(),
            false,
        ),
        (
            "a second signature by another ML-DSA key",
            other_key,
            &call,
            NOW.to_string(),
            false,
        ),
    ];
    use base64::Engine as _;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let pair = mldsa("session");
    json!({
        "sessionMldsaKey": mldsa_text("session"),
        "mldsaSecretKey": b64(&pair.secret_key()),
        "mldsaPublicKey": b64(&pair.public_key()),
        "oneSignature": one,
        "sessionSeed": SESSION.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "sessionKey": key,
        "created": NOW,
        "call": call,
        "sessionProof": proof_two(&call, &SESSION, "session", NOW),
        "checks": checks.into_iter().map(|(what, p, c, now, ok)| json!({
            "what": what, "sessionProof": p, "call": c, "now": now, "ok": ok,
        })).collect::<Vec<_>>(),
    })
}

/// Writes test-vectors/job/job-pass.json and session-proof.json:
/// `cargo test --lib write_the_job_pass_vectors -- --ignored`.
#[test]
#[ignore]
fn write_the_job_pass_vectors() {
    let dir = vectors_dir();
    let pass = json!({
        "about": "guard_session_refusal for calls under a job card counted at a vitals service. Each case gives the request and the job code of the refusal and its words, or null when the call goes on.",
        "cases": pass_cases(),
    });
    std::fs::write(
        dir.join("job-pass.json"),
        serde_json::to_string_pretty(&pass).unwrap() + "\n",
    )
    .unwrap();
    let mut proof = proof_cases();
    proof["about"] = json!("sessionProof has two signatures: job.sessionProofBuild makes it from sessionSeed, mldsaSecretKey, mldsaPublicKey, call and created. Its ML-DSA signature is different each time. With postQuantum false it makes oneSignature, byte for byte. job.sessionProofVerify gives ok for each check, with sessionKey and sessionMldsaKey.");
    std::fs::write(
        dir.join("session-proof.json"),
        serde_json::to_string_pretty(&proof).unwrap() + "\n",
    )
    .unwrap();
}

#[test]
fn the_job_pass_vectors_give_the_same_answers() {
    let text = std::fs::read_to_string(vectors_dir().join("job-pass.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 24);
    for case in cases {
        let answer = crate::live_pass::session_refusal_json(&case["request"]).unwrap();
        assert_eq!(answer["refusal"]["code"], case["code"], "{}", case["what"]);
        assert_eq!(
            answer["refusal"]["detail"], case["detail"],
            "{}",
            case["what"]
        );
    }
    let text = std::fs::read_to_string(vectors_dir().join("session-proof.json")).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap();
    let mut request = json!({
        "fn": "job.sessionProofBuild", "call": file["call"], "sessionSeed": file["sessionSeed"],
        "created": file["created"], "postQuantum": false,
    });
    let built = session_proof::build_json(&request).unwrap();
    assert_eq!(built["sessionProof"], file["oneSignature"]);
    assert_eq!(built["sessionKey"], file["sessionKey"]);
    // By default both keys sign, and a session with no ML-DSA key is refused.
    request.as_object_mut().unwrap().remove("postQuantum");
    assert!(session_proof::build_json(&request).is_err());
    for name in ["mldsaSecretKey", "mldsaPublicKey"] {
        request[name] = file[name].clone();
    }
    let built = session_proof::build_json(&request).unwrap();
    assert_eq!(built["sessionProof"][0], file["sessionProof"][0]);
    assert_eq!(built["sessionMldsaKey"], file["sessionMldsaKey"]);
    for check in file["checks"].as_array().unwrap() {
        let answer = session_proof::verify_json(&json!({
            "fn": "job.sessionProofVerify", "sessionProof": check["sessionProof"],
            "call": check["call"], "sessionKey": file["sessionKey"], "now": check["now"],
            "sessionMldsaKey": file["sessionMldsaKey"],
        }))
        .unwrap();
        assert_eq!(answer["ok"], check["ok"], "{}", check["what"]);
    }
}

#[test]
fn the_card_screen_says_where_it_is_counted_and_what_runs_offline() {
    let card = card_with(json!({
        "watchedBy": ["did:key:z6MkA", "did:key:z6MkB"],
        "offline": [{"after": 0, "lines": ["f1", "f2"]}, {"after": 600, "lines": ["f1"]},
                    {"after": 3600, "lines": []}],
    }))
    .unwrap();
    let shown = crate::job::rules_json(&json!({
        "fn": "job.show", "card": card.to_json(), "agentDid": who(2).did,
    }))
    .unwrap();
    let text = shown["text"].as_str().unwrap();
    assert!(
        text.contains("Counted at: the vitals service did:key:z6Mk"),
        "{text}"
    );
    assert!(text.contains("Watched by: 2 guards"), "{text}");
    assert!(text.contains("  at once: run_tests, read_file\n"), "{text}");
    assert!(text.contains("  after 10 minutes: run_tests\n"), "{text}");
    assert!(text.contains("  after 1 hour: nothing\n"), "{text}");
}
