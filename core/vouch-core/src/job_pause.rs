//! Pausing one agent of a job's family, and letting it go on.
//!
//! A job card's family is the agent and every helper under it. When one
//! helper drifts (it keeps trying things outside the job), the owner, or a
//! rule the owner set, pauses that one helper. Its calls are refused as
//! `job_paused`, and so are the calls of every helper it made, because their
//! signed chains pass through it. The rest of the family keeps working.
//!
//! A pause has a random id (`pz_` and 16 bytes in base58btc). The vitals
//! service the card counts at keeps it in a signed log, so a restart or a new
//! session does not clear it. Only the owner's signed word lets the agent go
//! on: one `VouchApproval`, the one approval type every Vouch Protocol
//! approval uses, checked by the one approval verifier.
//!
//! ```json
//! {"type": ["VerifiableCredential", "VouchApproval"],
//!  "issuer": "<the card's owner>", "validFrom": ..., "validUntil": ...,
//!  "credentialSubject": {"id": "<the paused agent>", "job": "<card digest>",
//!                        "approves": "pause:<pause id>",
//!                        "decision": "stop" (pause) | "approve" (go on)},
//!  "proof": {eddsa-jcs-2022}}
//! ```
//!
//! The word lasts at most 15 minutes. It names one pause id, and a pause id
//! is used once: a pause word sent again names a pause that exists already,
//! and a go-on word sent again names a pause that was lifted already. A word
//! for another card, another agent or another pause says nothing about this
//! one.
//!
//! Rules: `job.pauseNew`, `job.pauseBuild`, `job.pauseVerify`,
//! `job.pauseCovers` and `job.isTry`.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::approval::{self, APPROVAL_TYPE, APPROVE, MAX_APPROVAL_SECONDS, STOP};
use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::error::{CoreError, Result};
use crate::job_approval::{
    approval_words, card_issuer, owner_proofs, owner_signed, trusted_mldsa44, OwnerTrust,
};
use crate::robotics_verify::Keys;
use crate::rule_request::object;
use crate::time::{epoch_seconds_to_iso, iso_to_epoch_seconds, parse_protocol_time_ns};

/// What every pause id starts with.
pub const PAUSE_PREFIX: &str = "pz_";
/// What a pause word's `approves` starts with.
pub const APPROVES_PREFIX: &str = "pause:";
/// How long a pause or go-on word lasts when its builder gives no end.
pub const DEFAULT_WORD_SECONDS: i64 = 300;

type PauseRule = fn(&Value) -> Result<Value>;

pub(crate) const RULES: &[(&str, PauseRule)] = &[
    ("job.pauseNew", new_json),
    ("job.pauseBuild", build_json),
    ("job.pauseVerify", verify_json),
    ("job.pauseCovers", covers_json),
    ("job.isTry", is_try_json),
];

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// True for a pause id: `pz_` and 16 bytes in base58btc.
pub fn pause_id_ok(text: &str) -> bool {
    text.strip_prefix(PAUSE_PREFIX)
        .is_some_and(crate::job::id16_ok)
}

/// A new pause id, from this computer's random numbers.
pub fn new_pause_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    crate::random::fill(&mut bytes).map_err(|_| bad("no random numbers on this computer"))?;
    Ok(format!(
        "{PAUSE_PREFIX}{}",
        bs58::encode(&bytes).into_string()
    ))
}

/// Pause the agent, or let it go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Pause,
    Resume,
}

impl Decision {
    fn read(text: &str) -> Result<Decision> {
        match text {
            "pause" => Ok(Decision::Pause),
            "resume" => Ok(Decision::Resume),
            _ => Err(bad("\"decision\" must be \"pause\" or \"resume\"")),
        }
    }

    fn word(self) -> &'static str {
        match self {
            Decision::Pause => "pause",
            Decision::Resume => "resume",
        }
    }

    /// The approval decision a word of this kind carries.
    fn approval(self) -> &'static str {
        match self {
            Decision::Pause => STOP,
            Decision::Resume => APPROVE,
        }
    }
}

fn subject(did: &str, digest: &str, pause: &str, decision: Decision) -> Value {
    json!({
        "id": did,
        "job": digest,
        "approves": format!("{APPROVES_PREFIX}{pause}"),
        "decision": decision.approval(),
    })
}

fn agent_ok(did: &str) -> bool {
    did.starts_with("did:") && did.len() <= 512 && !did.chars().any(char::is_control)
}

/// The owner's word, unsigned: pause agent `did` under `card` as pause
/// `pause`, or let it go on, from `now` for `seconds` (1 to 900).
pub fn word_unsigned(
    card: &Value,
    did: &str,
    pause: &str,
    decision: Decision,
    now_iso: &str,
    seconds: i64,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card);
    if !agent_ok(did) {
        return Err(bad("\"did\" must be the DID of the agent to pause"));
    }
    if !pause_id_ok(pause) {
        return Err(bad(
            "\"pause\" must be a pause id: \"pz_\" and 16 bytes in base58",
        ));
    }
    if !(1..=MAX_APPROVAL_SECONDS).contains(&seconds) {
        return Err(bad(format!(
            "a pause word lasts from 1 to {MAX_APPROVAL_SECONDS} seconds"
        )));
    }
    let digest = crate::job::card_digest(card)?;
    let owner = card_issuer(card)?;
    let from = iso_to_epoch_seconds(now_iso)?;
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", APPROVAL_TYPE],
        "issuer": owner,
        "validFrom": epoch_seconds_to_iso(from),
        "validUntil": epoch_seconds_to_iso(from + seconds),
        "credentialSubject": subject(did, &digest, pause, decision),
    }))
}

/// What a word that checked out says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub did: String,
    pub pause: String,
    pub decision: Decision,
    pub card_digest: String,
}

/// Check the owner's pause or go-on word at `now`, at the store `store_id`:
/// the card is the owner's own (its proofs verify) and counted there; the
/// word is signed by the card's owner (both proofs when the card names the
/// owner's ML-DSA-44 key), in time, at most 15 minutes long, and says exactly
/// one agent, this card, one pause id and pause or go on. What it says.
pub fn verify_word(
    word: &Value,
    card: &Value,
    store_id: &str,
    now_iso: &str,
    trust: OwnerTrust<'_>,
) -> Result<Word> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); word, card);
    let owner = crate::job_approval::verify_card_with(card, trust)?;
    let counted = crate::job::job_of(card)
        .map(crate::job::Card::read)
        .transpose()?
        .ok_or_else(|| bad("this is not a job card"))?;
    if counted.store != store_id {
        return Err(bad("this word is for a job card that is not counted here"));
    }
    if crate::decision::issuer_did(word).unwrap_or_default() != owner {
        return Err(bad(
            "this word is not signed by the job card's owner, so it does not count",
        ));
    }
    let digest = crate::job::card_digest(card)?;
    let now = parse_protocol_time_ns(now_iso)?;
    let mldsa44 = trusted_mldsa44(card, trust)?;
    let alone = owner_proofs(word, &owner, mldsa44.as_deref(), "this word")?;
    let word = alone.as_ref().unwrap_or(word);
    let owners: crate::collections::HashSet<String> = [owner.clone()].into_iter().collect();
    let checked = approval::verify(
        word,
        Keys::Pinned(&owner),
        Some(&owners),
        MAX_APPROVAL_SECONDS,
        now,
    )
    .map_err(|why| bad(approval_words(&why, MAX_APPROVAL_SECONDS)))?;
    let did = checked
        .text("id")
        .filter(|d| agent_ok(d))
        .ok_or_else(|| bad("this word names no agent"))?
        .to_string();
    let pause = checked
        .text("approves")
        .and_then(|a| a.strip_prefix(APPROVES_PREFIX))
        .filter(|p| pause_id_ok(p))
        .ok_or_else(|| bad("this word is not about a pause"))?
        .to_string();
    let decision = match checked.text("decision") {
        Some(STOP) => Decision::Pause,
        Some(APPROVE) => Decision::Resume,
        _ => return Err(bad("a pause word pauses (stop) or lets go on (approve)")),
    };
    let expected: Map<String, Value> = subject(&did, &digest, &pause, decision)
        .as_object()
        .cloned()
        .unwrap_or_default();
    if !approval::says_exactly(&checked, &expected) {
        return Err(bad("this word is for another job card"));
    }
    Ok(Word {
        did,
        pause,
        decision,
        card_digest: digest,
    })
}

/// How far a pause reaches, as its `reach` says:
/// - `below` (the default, an owner's pause): the paused agent and every
///   helper whose signed chain passes through it;
/// - `self` (a rule's pause of one agent): that agent alone;
/// - `family` (a rule's pause after a second agent of the job was paused):
///   every call under the card.
pub const REACHES: &[&str] = &["below", "self", "family"];

/// The pause that covers a call, from what `job.check` said of it: a pause
/// under the same card that reaches the caller (see [`REACHES`]). A
/// `family` pause is named first, then the pause highest in the chain. None
/// when no pause covers the call: siblings and agents above a paused one are
/// never covered by a `below` or `self` pause.
///
/// A `self` pause with `since` (when it was made, by the vitals service's
/// clock) also covers a caller below the paused agent that the vitals
/// service first saw at or after `since` (`seen`, DID to the time the
/// vitals service first noted it). A caller `seen` does not name counts as
/// new. So a paused agent cannot go on through a helper it makes after the
/// pause, while the helpers it made before keep working.
pub fn covering<'a>(pauses: &'a [Value], check: &Value, seen: &Value) -> Option<&'a Value> {
    let digest = check.get("cardDigest").and_then(Value::as_str)?;
    let under: Vec<&'a Value> = pauses
        .iter()
        .filter(|p| p.get("card").and_then(Value::as_str) == Some(digest))
        .collect();
    if let Some(p) = under.iter().copied().find(|p| reach(p) == "family") {
        return Some(p);
    }
    let caller = check.get("caller").and_then(Value::as_str);
    let mut chain: Vec<&str> = check
        .get("family")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("did").and_then(Value::as_str))
        .collect();
    if let Some(caller) = caller {
        if !chain.contains(&caller) {
            chain.push(caller);
        }
    }
    // When the vitals service first saw the caller: None for one it never
    // noted, which is as new as can be.
    let caller_seen = caller
        .and_then(|c| seen.get(c))
        .and_then(Value::as_str)
        .and_then(|t| crate::time::parse_protocol_time_ns(t).ok());
    let new_since = |p: &Value| -> bool {
        let Some(since) = p
            .get("since")
            .and_then(Value::as_str)
            .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
        else {
            return false;
        };
        caller_seen.is_none_or(|at| at >= since)
    };
    chain.iter().find_map(|did| {
        under.iter().copied().find(|p| {
            p.get("did").and_then(Value::as_str) == Some(*did)
                && match reach(p) {
                    "self" => Some(*did) == caller || new_since(p),
                    _ => true,
                }
        })
    })
}

fn reach(pause: &Value) -> &str {
    pause
        .get("reach")
        .and_then(Value::as_str)
        .unwrap_or("below")
}

/// True when a refusal is a try: a call outside the job card, or a call on
/// a full line after the agent was told it is full. Nothing else is one: a
/// replay, a call counted already, a missing or stale pass, a bad session
/// proof, a counter that cannot be reached, or the wrong store are honest
/// mistakes or the network, and never count against the agent.
pub fn is_try(code: &str, told: bool) -> bool {
    match code {
        crate::job::CODE_OUTSIDE => true,
        crate::job::CODE_FULL => told,
        _ => false,
    }
}

fn text<'a>(m: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    m.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(format!("\"{name}\" must be text")))
}

/// `{}` to `{pause}`: a new pause id.
fn new_json(request: &Value) -> Result<Value> {
    object(request, &["fn"])?;
    Ok(json!({ "pause": new_pause_id()? }))
}

/// `{card, did, pause, decision, now, seconds?, seed?, mldsa44SecretKey?}`
/// to `{word}`: the owner's word to pause agent `did` under `card`
/// (`decision: "pause"`) or let it go on (`"resume"`). With `seed` (the
/// owner's Ed25519 seed, 64 hex digits) it comes back signed, and checked
/// before it leaves; without, unsigned, for the host's own signer.
fn build_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "card",
            "did",
            "pause",
            "decision",
            "now",
            "seconds",
            "seed",
            "mldsa44SecretKey",
        ],
    )?;
    let card = m.get("card").unwrap_or(&Value::Null);
    let now = text(m, "now")?;
    let decision = Decision::read(text(m, "decision")?)?;
    let seconds = match m.get("seconds") {
        None | Some(Value::Null) => DEFAULT_WORD_SECONDS,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| bad("\"seconds\" must be a whole number"))?,
    };
    let doc = word_unsigned(
        card,
        text(m, "did")?,
        text(m, "pause")?,
        decision,
        now,
        seconds,
    )?;
    let Some(seed) = m.get("seed").filter(|s| !s.is_null()) else {
        return Ok(json!({ "word": doc }));
    };
    let signed = owner_signed(&doc, card, seed, m.get("mldsa44SecretKey"), now)?;
    let store = crate::job::job_of(card)
        .map(crate::job::Card::read)
        .transpose()?
        .map(|c| c.store)
        .unwrap_or_default();
    // The seed must be the owner's: the word checks before it leaves.
    let from = doc["validFrom"].as_str().unwrap_or(now).to_string();
    verify_word(&signed, card, &store, &from, OwnerTrust::default())?;
    Ok(json!({ "word": signed }))
}

/// `{word, card, storeId, now, ownerMldsa44PublicKey?, requirePostQuantum?}`
/// to `{ok: true, did, pause, decision, cardDigest}`, or an error that says
/// what is wrong.
fn verify_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "word",
            "card",
            "storeId",
            "now",
            "ownerMldsa44PublicKey",
            "requirePostQuantum",
        ],
    )?;
    let trust = OwnerTrust::of(m)?;
    let said = verify_word(
        m.get("word").unwrap_or(&Value::Null),
        m.get("card").unwrap_or(&Value::Null),
        text(m, "storeId")?,
        text(m, "now")?,
        trust,
    )?;
    Ok(json!({
        "ok": true,
        "did": said.did,
        "pause": said.pause,
        "decision": said.decision.word(),
        "cardDigest": said.card_digest,
    }))
}

/// `{pauses: [{pause, did, card}], check}` to `{pause, did}` of the pause
/// that covers the call `check` is about (what `job.check` said), or
/// `{pause: null}`.
fn covers_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "pauses", "check", "seen"])?;
    let pauses = m
        .get("pauses")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("\"pauses\" must be a list of {pause, did, card, reach?}"))?;
    for p in pauses {
        let ok = p
            .get("pause")
            .and_then(Value::as_str)
            .is_some_and(pause_id_ok)
            && p.get("did").and_then(Value::as_str).is_some_and(agent_ok)
            && p.get("card").and_then(Value::as_str).is_some()
            && p.get("reach")
                .map_or(true, |r| r.as_str().is_some_and(|r| REACHES.contains(&r)))
            && p.get("since").map_or(true, |t| {
                t.as_str()
                    .is_some_and(|t| crate::time::parse_protocol_time_ns(t).is_ok())
            })
            && p.as_object().is_some_and(|o| {
                o.keys()
                    .all(|k| ["pause", "did", "card", "reach", "since"].contains(&k.as_str()))
            });
        if !ok {
            return Err(bad(
                "each pause is {pause, did, card, reach?, since?}, reach one of below, self, family",
            ));
        }
    }
    let seen = match m.get("seen") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(v @ Value::Object(o)) if o.values().all(Value::is_string) => v.clone(),
        Some(_) => return Err(bad("\"seen\" maps each DID to when it was first seen")),
    };
    let check = m
        .get("check")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("\"check\" must be what job.check said"))?;
    Ok(match covering(pauses, check, &seen) {
        Some(p) => json!({"pause": p["pause"], "did": p["did"], "reach": reach(p)}),
        None => json!({ "pause": null }),
    })
}

/// `{code, told?}` to `{try}`: whether a refusal with this code is a try.
fn is_try_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "code", "told"])?;
    let told = match m.get("told") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(bad("\"told\" must be true or false")),
    };
    Ok(json!({ "try": is_try(text(m, "code")?, told) }))
}

#[cfg(test)]
#[path = "job_pause_tests.rs"]
mod tests;
