//! The owner's yes to one request: an approval of one exact call under one
//! job card, signed by the card's owner. It is the one approval type every
//! Vouch Protocol approval uses ([`crate::approval`]), checked by the one
//! approval verifier.
//!
//! ```json
//! {"type": ["VerifiableCredential", "VouchApproval"],
//!  "issuer": "<the card's issuer>", "validFrom": ..., "validUntil": ...,
//!  "credentialSubject": {"id": "<the agent that asked>", "job": "<card digest>",
//!                        "request": "<random request id>",
//!                        "approves": "call:<call digest>", "decision": "approve"},
//!  "proof": {eddsa-jcs-2022}}
//! ```
//!
//! It lasts at most 15 minutes ([`crate::approval::MAX_APPROVAL_SECONDS`], the
//! robotics approval's own limit). It is used once: the counter keeps it, and
//! the first take of that call marks it used.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Value};

use crate::approval::{self, APPROVAL_TYPE, APPROVE, MAX_APPROVAL_SECONDS, STOP};
use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::robotics_verify::Keys;
use crate::rule_request::object;
use crate::time::{epoch_seconds_to_iso, iso_to_epoch_seconds, parse_protocol_time_ns};

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn card_issuer(card: &Value) -> Result<String> {
    crate::decision::issuer_did(card)
        .map(String::from)
        .ok_or_else(|| bad("the job card names no issuer"))
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad(format!("the request has no \"{name}\"")))
}

/// The call digest of a filed request, worked out again from the action,
/// target and arguments it shows. A request whose shown values are not the
/// call it names is refused, so the owner never says yes to one call while
/// reading another.
fn shown_call_digest(request: &Value) -> Result<String> {
    let resource = crate::job::call_resource(
        text(request, "cardId")?,
        request.get("arguments").unwrap_or(&Value::Null),
    )?;
    let digest = crate::job::call_digest(
        text(request, "action")?,
        text(request, "target")?,
        &resource,
    );
    if digest != text(request, "callDigest")? {
        return Err(bad(
            "this request shows other values than the call it names, so it cannot be approved",
        ));
    }
    Ok(digest)
}

/// What one approval must say: the owner, the card digest, the request id, the
/// call digest and the agent that asked.
pub struct Wanted<'a> {
    pub owner: &'a str,
    pub card_digest: &'a str,
    pub request_id: &'a str,
    pub call_digest: &'a str,
    pub caller: &'a str,
    /// The one store that may spend the yes, for a request filed at a device
    /// that counts on its own. Such a yes may last until the card ends.
    pub store: Option<&'a str>,
    /// The card's `validUntil`, for a yes with a `store`.
    pub card_until: Option<&'a str>,
}

fn wanted_subject(wanted: &Wanted<'_>) -> Value {
    let mut subject = json!({
        "id": wanted.caller,
        "job": wanted.card_digest,
        "request": wanted.request_id,
        "approves": format!("call:{}", wanted.call_digest),
        "decision": APPROVE,
    });
    if let Some(store) = wanted.store {
        subject["store"] = json!(store);
    }
    subject
}

/// The card's `validUntil`, in seconds.
fn card_until(card: &Value) -> Result<i64> {
    iso_to_epoch_seconds(
        card.get("validUntil")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("the job card has no validUntil"))?,
    )
}

/// The store a request was filed at, when it was filed at a device that
/// counts on its own. It must be one the card lists as counting on its own
/// (`countedAt.alone`): a yes for any other store could never be spent.
fn request_store<'a>(request: &'a Value, card: &Value) -> Result<Option<&'a str>> {
    match request.get("store") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if crate::job::store_id_ok(s) => {
            let listed = crate::job::job_of(card)
                .map(crate::job::Card::read)
                .transpose()?
                .is_some_and(|c| c.alone.iter().any(|a| a == s));
            if !listed {
                return Err(bad(
                    "this request names a store the job card does not list as counting on its own",
                ));
            }
            Ok(Some(s))
        }
        Some(_) => Err(bad("the request's \"store\" is not a store id")),
    }
}

/// The approval of a filed request, unsigned: what the owner signs.
///
/// A request filed at a device that counts on its own (it names its `store`)
/// gets a yes that names that store and may last until the card ends, so it
/// can travel to the device as a file. Any other yes lasts at most 15 minutes.
pub fn unsigned(card: &Value, request: &Value, now_iso: &str, seconds: i64) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card, request);
    let store = request_store(request, card)?;
    let from = iso_to_epoch_seconds(now_iso)?;
    let longest = match store {
        Some(_) => card_until(card)? - from,
        None => MAX_APPROVAL_SECONDS,
    };
    if longest < 1 {
        return Err(bad("the job card has ended, so nothing can be approved"));
    }
    if !(1..=longest).contains(&seconds) {
        return Err(bad(match store {
            Some(_) => {
                format!("this approval lasts from 1 second to the card's end ({longest} seconds)")
            }
            None => format!("an approval lasts from 1 to {MAX_APPROVAL_SECONDS} seconds"),
        }));
    }
    let digest = crate::job::card_digest(card)?;
    if text(request, "cardDigest")? != digest {
        return Err(bad("this request is for another job card"));
    }
    let call = shown_call_digest(request)?;
    let owner = card_issuer(card)?;
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", APPROVAL_TYPE],
        "issuer": owner,
        "validFrom": epoch_seconds_to_iso(from),
        "validUntil": epoch_seconds_to_iso(from + seconds),
        "credentialSubject": wanted_subject(&Wanted {
            owner: &owner,
            card_digest: &digest,
            request_id: text(request, "requestId")?,
            call_digest: &call,
            caller: text(request, "caller")?,
            store,
            card_until: None,
        }),
    }))
}

/// Check an approval against the card and the request it answers, at `now`.
/// Every failure is an error that says what is wrong.
pub fn verify(approval: &Value, card: &Value, request: &Value, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); approval, card, request);
    let owner = card_issuer(card)?;
    let digest = crate::job::card_digest(card)?;
    if text(request, "cardDigest")? != digest {
        return Err(bad("this request is for another job card"));
    }
    let call = shown_call_digest(request)?;
    let until = card
        .get("validUntil")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card has no validUntil"))?;
    verify_parts(
        approval,
        &Wanted {
            owner: &owner,
            card_digest: &digest,
            request_id: text(request, "requestId")?,
            call_digest: &call,
            caller: text(request, "caller")?,
            store: request_store(request, card)?,
            card_until: Some(until),
        },
        now_iso,
    )
}

/// Check an approval against what it must say, at `now`: signed by the owner's
/// key, for exactly this card, request, call and agent, and valid now. The
/// counter runs this each time an approval is used, so a file that only looks
/// like an approval, one for another agent or one that ran out is never a yes.
pub fn verify_parts(approval: &Value, wanted: &Wanted<'_>, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); approval);
    let owner = wanted.owner.to_string();
    if owner.is_empty() {
        return Err(bad("the job card names no issuer"));
    }
    let issuer = crate::decision::issuer_did(approval).unwrap_or_default();
    if issuer != owner {
        return Err(bad(
            "this approval is not signed by the job card's owner, so it does not count",
        ));
    }
    if !owner.starts_with("did:key:") {
        return Err(bad(
            "the job card's owner is not a did:key, and its key cannot be read here",
        ));
    }
    let now = parse_protocol_time_ns(now_iso)?;
    let owners: crate::collections::HashSet<String> = [owner.clone()].into_iter().collect();
    // A yes for a device on its own may last as long as a card; it still
    // ends when the card does.
    let longest = match wanted.store {
        Some(_) => crate::job::MAX_SECONDS,
        None => MAX_APPROVAL_SECONDS,
    };
    let checked = approval::verify(approval, Keys::Pinned(&owner), Some(&owners), longest, now)
        .map_err(|why| bad(approval_words(&why, longest)))?;
    if wanted.store.is_some() {
        let until = wanted
            .card_until
            .map(parse_protocol_time_ns)
            .transpose()?
            .ok_or_else(|| {
                bad("a yes for a device on its own is checked against the card's end")
            })?;
        if checked.until_ns > until {
            return Err(bad("this approval lasts past the end of its job card"));
        }
    }
    let expected = wanted_subject(wanted)
        .as_object()
        .cloned()
        .unwrap_or_default();
    if !approval::says_exactly(&checked, &expected) {
        return Err(bad("this approval is for another call, card or request"));
    }
    Ok(())
}

/// The one approval check's reason, in the words an owner reads.
fn approval_words(why: &str, longest: i64) -> String {
    if why.starts_with("not a ") {
        return "this is not an approval".into();
    }
    if why.contains("window") {
        return "this approval is not valid now".into();
    }
    if why.contains("at most") || why.contains("end after") {
        return format!("an approval may last at most {longest} seconds");
    }
    if why.contains("proof does not verify") || why.contains("malformed proof") {
        return "the approval's signature does not verify".into();
    }
    if why.contains("no proof") {
        return "the approval is not signed".into();
    }
    if why.contains("proof") || why.contains("verificationMethod") {
        return "the approval's proof names another key than the owner's".into();
    }
    format!("this approval does not check out: {why}")
}

/// `{card, request, now, seconds?, seed?}`: the approval of a filed request.
/// With `seed` (the owner's Ed25519 seed, 64 hex digits) it comes back signed;
/// without, unsigned, for the host's own signer.
pub(crate) fn build_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &["fn", "card", "request", "now", "seconds", "seed"],
    )?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    let card = m.get("card").unwrap_or(&Value::Null);
    let filed = m.get("request").unwrap_or(&Value::Null);
    let seconds = match m.get("seconds") {
        // A yes that travels to a device on its own lasts until the card ends.
        None | Some(Value::Null) if request_store(filed, card)?.is_some() => {
            card_until(card)? - iso_to_epoch_seconds(now)?
        }
        None | Some(Value::Null) => crate::robotics::DEFAULT_APPROVAL_SECONDS,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| bad("\"seconds\" must be a whole number"))?,
    };
    let doc = unsigned(card, filed, now, seconds)?;
    let Some(seed) = m.get("seed").filter(|s| !s.is_null()) else {
        return Ok(json!({ "approval": doc }));
    };
    let signed = owner_signed(&doc, card, seed, now)?;
    // The seed must be the owner's: the approval checks before it leaves.
    verify(&signed, card, filed, now)?;
    Ok(json!({ "approval": signed }))
}

/// `doc` signed with the owner's seed (64 hex digits), by the card's owner.
fn owner_signed(doc: &Value, card: &Value, seed: &Value, now: &str) -> Result<Value> {
    let seed = seed
        .as_str()
        .filter(|s| s.len() == 64)
        .and_then(|s| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| bad("\"seed\" must be 64 hex digits"))?;
    let owner = card_issuer(card)?;
    let opts = BuildProofOptions::new(
        crate::verification_method::ed25519_method(&owner),
        doc["validFrom"].as_str().unwrap_or(now),
    );
    data_integrity::sign(doc, &seed, &opts)
}

// ---------------------------------------------------------------------------
// The stop file
// ---------------------------------------------------------------------------

/// What a stop says: the card's owner stops the job a card started, for the
/// agent it was for and every helper under it.
fn stop_subject(card: &Value, digest: &str) -> Result<Value> {
    let agent = card
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.get("delegatee"))
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card names no agent"))?;
    Ok(json!({
        "id": agent,
        "job": digest,
        "approves": format!("job:{digest}"),
        "decision": STOP,
    }))
}

/// The stop of a card, unsigned: a `VouchApproval` with decision `stop`, from
/// the card's owner, for the card's whole window. It starts when the card
/// starts, so a device whose clock runs behind still honours it, and it ends
/// when the card ends, after which the card stops everything anyway.
pub fn stop_unsigned(card: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card);
    let digest = crate::job::card_digest(card)?;
    let owner = card_issuer(card)?;
    let from = card
        .get("validFrom")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card has no validFrom"))?;
    let until = card
        .get("validUntil")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card has no validUntil"))?;
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", APPROVAL_TYPE],
        "issuer": owner,
        "validFrom": from,
        "validUntil": until,
        "credentialSubject": stop_subject(card, &digest)?,
    }))
}

/// Check a stop against its card at `now`: signed by the card's owner, for
/// exactly this card, and inside the card's window. One Ed25519 check, so a
/// microcontroller runs it too.
pub fn verify_stop(stop: &Value, card: &Value, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); stop, card);
    let owner = card_issuer(card)?;
    if crate::decision::issuer_did(stop).unwrap_or_default() != owner {
        return Err(bad(
            "this stop is not signed by the job card's owner, so it does not count",
        ));
    }
    if !owner.starts_with("did:key:") {
        return Err(bad(
            "the job card's owner is not a did:key, and its key cannot be read here",
        ));
    }
    let digest = crate::job::card_digest(card)?;
    let owners: crate::collections::HashSet<String> = [owner.clone()].into_iter().collect();
    let now = parse_protocol_time_ns(now_iso)?;
    let checked = approval::verify(
        stop,
        Keys::Pinned(&owner),
        Some(&owners),
        crate::job::MAX_SECONDS,
        now,
    )
    .map_err(|why| bad(approval_words(&why, crate::job::MAX_SECONDS)))?;
    let expected = stop_subject(card, &digest)?
        .as_object()
        .cloned()
        .unwrap_or_default();
    if !approval::says_exactly(&checked, &expected) {
        return Err(bad("this stop is for another job card"));
    }
    Ok(())
}

/// `{card, seed?}`: the card's stop. With `seed` (the owner's Ed25519 seed)
/// it comes back signed; without, unsigned, for the host's own signer.
pub(crate) fn stop_build_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "card", "seed"])?;
    let card = m.get("card").unwrap_or(&Value::Null);
    let doc = stop_unsigned(card)?;
    let Some(seed) = m.get("seed").filter(|s| !s.is_null()) else {
        return Ok(json!({ "stop": doc }));
    };
    let from = doc["validFrom"].as_str().unwrap_or_default().to_string();
    let signed = owner_signed(&doc, card, seed, &from)?;
    // The seed must be the owner's: the stop checks before it leaves.
    verify_stop(&signed, card, &from)?;
    Ok(json!({ "stop": signed }))
}

/// Check a stop at the store `store_id`: [`verify_stop`], and the card is one
/// counted there (its hub, or a device that counts on its own).
///
/// A stop that checks out ends that one card at the store, never the whole
/// store: anyone may sign a card that names a store and then a stop for it,
/// and such a stop must end nothing but their own card.
pub fn verify_stop_at(stop: &Value, card: &Value, store_id: &str, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); stop, card);
    verify_stop(stop, card, now_iso)?;
    let counted = crate::job::job_of(card)
        .map(crate::job::Card::read)
        .transpose()?
        .ok_or_else(|| bad("this is not a job card"))?;
    if counted.store != store_id && !counted.alone.iter().any(|a| a == store_id) {
        return Err(bad("this stop is for a job card that is not counted here"));
    }
    Ok(())
}

/// `{stop, card, now, storeId?}` to `{ok: true, cardDigest}`, or an error
/// that says what is wrong. With `storeId`, the card must also be counted at
/// that store. A store stops the card of `cardDigest`, and no other.
pub(crate) fn stop_verify_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "stop", "card", "now", "storeId"])?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    let stop = m.get("stop").unwrap_or(&Value::Null);
    let card = m.get("card").unwrap_or(&Value::Null);
    match m.get("storeId") {
        None | Some(Value::Null) => verify_stop(stop, card, now)?,
        Some(Value::String(store)) => verify_stop_at(stop, card, store, now)?,
        Some(_) => return Err(bad("\"storeId\" must be text")),
    }
    Ok(json!({"ok": true, "cardDigest": crate::job::card_digest(card)?}))
}

/// `{approval, card, request, now}` to `{ok: true}`, or an error that says
/// what is wrong.
pub(crate) fn verify_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "approval", "card", "request", "now"])?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    verify(
        m.get("approval").unwrap_or(&Value::Null),
        m.get("card").unwrap_or(&Value::Null),
        m.get("request").unwrap_or(&Value::Null),
        now,
    )?;
    Ok(json!({"ok": true}))
}
