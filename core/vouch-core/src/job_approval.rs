//! The owner's yes to one request: an approval of one exact call under one
//! job card, signed by the card's owner.
//!
//! ```json
//! {"type": ["VerifiableCredential", "VouchJobApproval"],
//!  "issuer": "<the card's issuer>", "validFrom": ..., "validUntil": ...,
//!  "credentialSubject": {"id": "<the agent that asked>", "job": "<card digest>",
//!                        "request": "<random request id>",
//!                        "approves": "call:<call digest>", "decision": "approve"},
//!  "proof": {eddsa-jcs-2022}}
//! ```
//!
//! It lasts at most 15 minutes ([`crate::robotics::MAX_APPROVAL_SECONDS`], the
//! robotics approval's own limit). It is used once: the counter keeps it, and
//! the first take of that call marks it used.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::robotics::{APPROVE, MAX_APPROVAL_SECONDS};
use crate::rule_request::object;
use crate::time::{epoch_seconds_to_iso, iso_to_epoch_seconds, parse_protocol_time_ns};

/// The type an approval carries.
pub const APPROVAL_TYPE: &str = "VouchJobApproval";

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

/// The approval of a filed request, unsigned: what the owner signs.
pub fn unsigned(card: &Value, request: &Value, now_iso: &str, seconds: i64) -> Result<Value> {
    if !(1..=MAX_APPROVAL_SECONDS).contains(&seconds) {
        return Err(bad(format!(
            "an approval lasts from 1 to {MAX_APPROVAL_SECONDS} seconds"
        )));
    }
    let digest = crate::job::card_digest(card)?;
    if text(request, "cardDigest")? != digest {
        return Err(bad("this request is for another job card"));
    }
    let from = iso_to_epoch_seconds(now_iso)?;
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", APPROVAL_TYPE],
        "issuer": card_issuer(card)?,
        "validFrom": epoch_seconds_to_iso(from),
        "validUntil": epoch_seconds_to_iso(from + seconds),
        "credentialSubject": {
            "id": text(request, "caller")?,
            "job": digest,
            "request": text(request, "requestId")?,
            "approves": format!("call:{}", text(request, "callDigest")?),
            "decision": APPROVE,
        },
    }))
}

/// Check an approval against the card and the request it answers, at `now`.
/// Every failure is an error that says what is wrong.
pub fn verify(approval: &Value, card: &Value, request: &Value, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); approval, card, request);
    let owner = card_issuer(card)?;
    let wanted = unsigned(card, request, now_iso, 1)?;
    let issuer = crate::decision::issuer_did(approval).unwrap_or_default();
    if issuer != owner {
        return Err(bad(
            "this approval is not signed by the job card's owner, so it does not count",
        ));
    }
    let is_type = approval
        .get("type")
        .and_then(Value::as_array)
        .is_some_and(|t| t.iter().any(|v| v == APPROVAL_TYPE));
    if !is_type {
        return Err(bad("this is not a job approval"));
    }
    let subject = approval
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("the approval has no subject"))?;
    let expected = wanted["credentialSubject"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let keys: Map<String, Value> = subject.clone();
    if keys.len() != expected.len() || expected.iter().any(|(k, v)| keys.get(k) != Some(v)) {
        return Err(bad("this approval is for another call, card or request"));
    }
    let time = |name: &str| {
        approval
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| bad(format!("the approval has no \"{name}\"")))
            .and_then(parse_protocol_time_ns)
    };
    let (from, until, now) = (
        time("validFrom")?,
        time("validUntil")?,
        parse_protocol_time_ns(now_iso)?,
    );
    if until <= from || until - from > i128::from(MAX_APPROVAL_SECONDS) * 1_000_000_000 {
        return Err(bad(format!(
            "an approval may last at most {MAX_APPROVAL_SECONDS} seconds"
        )));
    }
    if now < from || now > until {
        return Err(bad("this approval is not valid now"));
    }
    let proof = approval
        .get("proof")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("the approval is not signed"))?;
    let method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !crate::verification_method::ed25519_method_names(method, &owner) {
        return Err(bad(
            "the approval's proof names another key than the owner's",
        ));
    }
    let key = crate::authority_state::did_key_ed25519(&owner).ok_or_else(|| {
        bad("the job card's owner is not a did:key, and its key cannot be read here")
    })?;
    if !data_integrity::verify_proof(approval, &key)? {
        return Err(bad("the approval's signature does not verify"));
    }
    Ok(())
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
    let seconds = match m.get("seconds") {
        None | Some(Value::Null) => crate::robotics::DEFAULT_APPROVAL_SECONDS,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| bad("\"seconds\" must be a whole number"))?,
    };
    let card = m.get("card").unwrap_or(&Value::Null);
    let doc = unsigned(card, m.get("request").unwrap_or(&Value::Null), now, seconds)?;
    let Some(seed) = m.get("seed").filter(|s| !s.is_null()) else {
        return Ok(json!({ "approval": doc }));
    };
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
    let signed = data_integrity::sign(&doc, &seed, &opts)?;
    // The seed must be the owner's: the approval checks before it leaves.
    verify(&signed, card, m.get("request").unwrap_or(&Value::Null), now)?;
    Ok(json!({ "approval": signed }))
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
