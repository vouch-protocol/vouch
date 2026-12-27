//! A live authority co-sign: the authority's quorum signs its current state
//! at the moment of one action, for the `critical` tier.
//!
//! The port of Python's `build_live_authority_cosign` and
//! `verify_live_authority_cosign` (`vouch.status.authority`). Making one is
//! two steps, so the key can live anywhere (a FROST group, a key service):
//!
//! 1. [`prepare_live_cosign`] gives the co-sign without its signature, and the
//!    bytes to sign.
//! 2. The caller signs those bytes. [`attach_live_cosign`] puts the 64-byte
//!    Ed25519 signature in.
//!
//! [`build_live_cosign`] does both with a signing function. The verifier
//! checks it with [`verify_live_cosign`]: the nonce it challenged with, the
//! age, the signature under the group key, and an active status.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use super::{
    cosign_signing_input, epoch_of, verify_live_cosign_at, LIVE_COSIGN_TYPE, STATUS_ACTIVE,
    VALID_AUTHORITY_STATUSES,
};
use crate::error::{CoreError, Result};

/// What a status outside the vocabulary is told (the reference's words).
const BAD_STATUS: &str =
    "status must be one of ('active', 'suspended', 'incident', 'exposure_breached', 'revoked')";
/// What a bad epoch is told.
const BAD_EPOCH: &str = "authorityEpoch must be a whole number from 0 to 2^53-1";
/// What a signing function that gave no Ed25519 signature is told.
const NO_SIGNATURE: &str = "the signing function gave no Ed25519 signature";

/// The members of a co-sign before it is signed, in the reference's order.
const PREPARED_MEMBERS: [&str; 6] = [
    "type",
    "authority",
    "authorityEpoch",
    "status",
    "nonce",
    "created",
];

/// A fresh nonce, as the reference makes one: a version 4 UUID as 32
/// lower-case hex digits.
fn fresh_nonce() -> Result<String> {
    let mut raw = [0u8; 16];
    crate::random::fill(&mut raw).map_err(|e| CoreError::Crypto(alloc::format!("rng: {e}")))?;
    raw[6] = (raw[6] & 0x0f) | 0x40;
    raw[8] = (raw[8] & 0x3f) | 0x80;
    Ok(raw.iter().map(|b| alloc::format!("{b:02x}")).collect())
}

/// A co-sign without its signature, and the bytes the quorum signs.
///
/// `status` must be one of the five statuses. `nonce` binds the co-sign to one
/// action: the verifier gives the nonce it challenged with. None, or an empty
/// one, makes a fresh nonce (a `no_std` build has no random source, so there
/// it must be given). `created_ns` is the time now, in nanoseconds since the
/// Unix epoch; the co-sign writes it in whole seconds.
pub fn prepare_live_cosign(
    authority_did: &str,
    authority_epoch: i64,
    status: &str,
    nonce: Option<&str>,
    created_ns: i128,
) -> Result<(Value, Vec<u8>)> {
    if !VALID_AUTHORITY_STATUSES.contains(&status) {
        return Err(CoreError::Json(BAD_STATUS.into()));
    }
    let seconds = i64::try_from(created_ns.div_euclid(1_000_000_000))
        .ok()
        .filter(|s| (-62_135_596_800..=253_402_300_799).contains(s))
        .ok_or_else(|| CoreError::Json("created is out of range".into()))?;
    let created = crate::time::epoch_seconds_to_iso(seconds);
    let nonce = match nonce.filter(|n| !n.is_empty()) {
        Some(n) => n.to_string(),
        None => fresh_nonce()?,
    };
    if epoch_of(&json!(authority_epoch)).is_none() {
        return Err(CoreError::Json(BAD_EPOCH.into()));
    }
    let input = cosign_signing_input(
        &json!(authority_did),
        authority_epoch,
        status,
        &nonce,
        i128::from(seconds) * 1_000_000_000,
    );
    let cosign = json!({
        "type": LIVE_COSIGN_TYPE,
        "authority": authority_did,
        "authorityEpoch": authority_epoch,
        "status": status,
        "nonce": nonce,
        "created": created,
    });
    Ok((cosign, input))
}

/// The co-sign `prepared` with its 64-byte Ed25519 `signature` put in, as
/// `proofValue` (`z` and base58btc).
///
/// Errors: `prepared` is not what [`prepare_live_cosign`] gave (a member
/// missing, extra or of the wrong type), or the signature is not 64 bytes.
pub fn attach_live_cosign(prepared: &Value, signature: &[u8]) -> Result<Value> {
    let bad = || CoreError::Json("the co-sign is not one prepare_live_cosign gave".into());
    let m = prepared.as_object().ok_or_else(bad)?;
    if m.len() != PREPARED_MEMBERS.len() || PREPARED_MEMBERS.iter().any(|k| !m.contains_key(*k)) {
        return Err(bad());
    }
    let text = |k: &str| m.get(k).and_then(Value::as_str);
    if text("type") != Some(LIVE_COSIGN_TYPE)
        || text("authority").is_none()
        || !text("status").is_some_and(|s| VALID_AUTHORITY_STATUSES.contains(&s))
        || text("nonce").is_none_or(str::is_empty)
        || !text("created").is_some_and(|c| crate::time::parse_protocol_time_ns(c).is_ok())
        || m.get("authorityEpoch").and_then(epoch_of).is_none()
    {
        return Err(bad());
    }
    if signature.len() != crate::keys::ED25519_SIGNATURE_LEN {
        return Err(CoreError::Json(NO_SIGNATURE.into()));
    }
    let mut out = Map::new();
    for k in PREPARED_MEMBERS {
        out.insert(k.into(), m[k].clone());
    }
    out.insert(
        "proofValue".into(),
        Value::String(alloc::format!("z{}", bs58::encode(signature).into_string())),
    );
    Ok(Value::Object(out))
}

/// [`prepare_live_cosign`], then `sign` on the bytes, then
/// [`attach_live_cosign`]. `sign` gives a 64-byte Ed25519 signature: wire a
/// FROST group's signer here, so the quorum must be reachable and willing at
/// this moment. Its aggregate is a standard Ed25519 signature, so the
/// verifier needs no FROST code.
pub fn build_live_cosign(
    authority_did: &str,
    authority_epoch: i64,
    status: &str,
    nonce: Option<&str>,
    created_ns: i128,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<Value> {
    let (prepared, input) =
        prepare_live_cosign(authority_did, authority_epoch, status, nonce, created_ns)?;
    let signature = sign(&input)?;
    attach_live_cosign(&prepared, &signature)
}

/// What [`verify_live_cosign`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCosignResult {
    /// The co-sign is fresh, signed by the group key, and its status active.
    pub ok: bool,
    /// A stable reason: "live co-sign fresh and valid", or why not
    /// (`cosign_nonce_mismatch`, `cosign_stale:age=..`, `cosign_signature_invalid`, ...).
    pub reason: String,
    /// The epoch the co-sign states, once its signature verified.
    pub authority_epoch: Option<i64>,
    /// The status the co-sign states, once its signature verified.
    pub status: Option<String>,
}

/// The default age limit of a co-sign, in seconds.
pub const DEFAULT_COSIGN_MAX_AGE: i64 = super::DEFAULT_COSIGN_MAX_AGE_SECONDS;

/// Check a live co-sign for the `critical` tier, in the reference's order:
/// its shape, the nonce the verifier challenged with (so an old co-sign
/// cannot be replayed), its age (at most `max_age_seconds` old, and not from
/// the future), the signature under `group_public_key` (32 raw bytes), and an
/// active status. Anything malformed is a no, never an error.
pub fn verify_live_cosign(
    cosign: &Value,
    group_public_key: &[u8],
    expected_nonce: &str,
    max_age_seconds: i64,
    now_ns: i128,
) -> LiveCosignResult {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let answer = verify_live_cosign_at(
        &json!({
            "cosign": cosign,
            "groupPublicKey": STANDARD.encode(group_public_key),
            "expectedNonce": expected_nonce,
            "maxAgeSeconds": max_age_seconds,
        }),
        now_ns,
    );
    let no = |reason: &str| LiveCosignResult {
        ok: false,
        reason: reason.into(),
        authority_epoch: None,
        status: None,
    };
    match answer {
        Ok(a) => LiveCosignResult {
            ok: a["ok"] == Value::Bool(true),
            reason: a["reason"].as_str().unwrap_or("cosign_malformed").into(),
            authority_epoch: a["authorityEpoch"].as_i64(),
            status: a["status"].as_str().map(String::from),
        },
        Err(_) => no("cosign_malformed"),
    }
}

/// The JSON rules, by name (see [`super::rules_json`]):
///
/// - "liveCosignPrepare" {authority, authorityEpoch, status? ("active"),
///   nonce? (fresh when left out or empty), created} to {cosign, signingInput
///   (standard base64)};
/// - "liveCosignAttach" {cosign, signature (standard base64)} to {cosign}.
pub(super) fn rules_json(name: &str, req: &Value) -> Result<Value> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let text = |k: &str| req.get(k).and_then(Value::as_str);
    match name {
        "liveCosignPrepare" => {
            let status = match req.get("status") {
                None | Some(Value::Null) => STATUS_ACTIVE,
                Some(Value::String(s)) => s.as_str(),
                Some(_) => return Err(CoreError::Json(BAD_STATUS.into())),
            };
            if !VALID_AUTHORITY_STATUSES.contains(&status) {
                return Err(CoreError::Json(BAD_STATUS.into()));
            }
            let authority = text("authority")
                .ok_or_else(|| CoreError::Json("authority must be a DID".into()))?;
            let created = crate::time::parse_protocol_time_ns(
                text("created").ok_or_else(|| CoreError::Json("created is required".into()))?,
            )?;
            let nonce = match req.get("nonce") {
                None | Some(Value::Null) => None,
                Some(Value::String(n)) => Some(n.as_str()),
                Some(_) => return Err(CoreError::Json("nonce must be text".into())),
            };
            let epoch = req
                .get("authorityEpoch")
                .and_then(epoch_of)
                .ok_or_else(|| CoreError::Json(BAD_EPOCH.into()))?;
            let (cosign, input) = prepare_live_cosign(authority, epoch, status, nonce, created)?;
            Ok(json!({"cosign": cosign, "signingInput": STANDARD.encode(input)}))
        }
        "liveCosignAttach" => {
            let signature = text("signature")
                .and_then(|s| STANDARD.decode(s).ok())
                .ok_or_else(|| CoreError::Json(NO_SIGNATURE.into()))?;
            let cosign = attach_live_cosign(req.get("cosign").unwrap_or(&Value::Null), &signature)?;
            Ok(json!({ "cosign": cosign }))
        }
        _ => Err(CoreError::Json("unknown live co-sign rule".into())),
    }
}
