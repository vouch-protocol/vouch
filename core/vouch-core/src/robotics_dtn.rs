//! Disconnected-edge / DTN trust primitives (PAD-106 to PAD-124), one byte-exact
//! implementation in the core so the disconnected-edge surface verifies across every
//! language wrapper, mirroring the Python `vouch.robotics` disconnected-edge modules.
//!
//! This file is being ported module-by-module from the Python reference. Batch 1:
//! bounded-staleness revocation (PAD-106), presenter freshness + graded decay
//! (PAD-107, 119), channel-geometry proof of presence (PAD-108), and
//! ephemeris-scoped authority (PAD-109). Later batches add localization, the
//! revocation accumulator, quorum/swarm trust, edge trust, perception consensus,
//! and DTN bundle custody.
//!
//! As elsewhere in the core, timestamps and nonces are caller-supplied so the output
//! is deterministic and reproducible across SDKs.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::collections::HashSet;
use serde_json::{json, Map, Value};

use sha2::{Digest, Sha256};

use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::robotics::{attenuates, check_physical_action, mb64, unmb64, PhysicalAction};
use crate::robotics_verify::{self as rv, Keys, Source, VerifiedPair, VerifyOptions, Window};
use crate::time::iso_to_epoch_seconds;

pub const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
pub const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";

pub const FRESHNESS_TOKEN_TYPE: &str = "FreshnessToken";
pub const PRESENCE_ATTESTATION_TYPE: &str = "ChannelGeometryPresenceAttestation";
pub const GEOSCOPED_GRANT_TYPE: &str = "EphemerisScopedGrantCredential";

// Consequence tiers (PAD-106).
pub const CONSEQUENCE_ROUTINE: &str = "routine";
pub const CONSEQUENCE_SENSITIVE: &str = "sensitive";
pub const CONSEQUENCE_CRITICAL: &str = "critical";

/// Speed of light in vacuum (m/s), for the Doppler helper.
pub const SPEED_OF_LIGHT_MPS: f64 = 299_792_458.0;

fn vm(did: &str) -> String {
    crate::verification_method::ed25519_method(did)
}

fn tier_or_critical(tier: &str) -> &str {
    match tier {
        CONSEQUENCE_ROUTINE | CONSEQUENCE_SENSITIVE | CONSEQUENCE_CRITICAL => tier,
        _ => CONSEQUENCE_CRITICAL,
    }
}

// ===========================================================================
// PAD-106: bounded-staleness revocation freshness gate
// ===========================================================================

/// Default maximum acceptable snapshot age (seconds) per consequence tier:
/// routine 30 days, sensitive 24 hours, critical 1 hour.
pub fn default_staleness_budget_seconds(tier: &str) -> i64 {
    match tier_or_critical(tier) {
        CONSEQUENCE_ROUTINE => 30 * 24 * 60 * 60,
        CONSEQUENCE_SENSITIVE => 24 * 60 * 60,
        _ => 60 * 60,
    }
}

/// Outcome of a bounded-staleness evaluation (PAD-106).
#[derive(Debug, Clone)]
pub struct FreshnessVerdict {
    pub allow: bool,
    pub tier: String,
    pub reason: String,
    pub staleness_seconds: Option<i64>,
    pub budget_seconds: i64,
}

/// The snapshot's freshness anchor (`validFrom` epoch seconds), or `None` if the
/// snapshot is unusable: not an object, a missing or malformed `validFrom`, a
/// malformed `validUntil`, dated after `now`, or expired past its own
/// `validUntil` (no skew). Matches the Python reference.
fn snapshot_as_of(snapshot: &Value, now_epoch: i64) -> Option<i64> {
    let obj = snapshot.as_object()?;
    let vf = rv::time_ns(Some(obj.get("validFrom")?))?;
    let vu = match obj.get("validUntil") {
        None | Some(Value::Null) => None,
        Some(v) => Some(rv::time_ns(Some(v))?),
    };
    let now_ns = i128::from(now_epoch) * 1_000_000_000;
    if crate::time::window_state_ns(now_ns, Some(vf), vu, 0) != crate::time::WindowState::Ok {
        return None;
    }
    Some((vf.div_euclid(1_000_000_000)) as i64)
}

/// Decide whether a locally-held revocation `snapshot` is fresh enough to authorize
/// an action of consequence `tier`, at `now_iso`. Fails closed on every ambiguity.
/// Does NOT verify the snapshot proof or the revocation bit — the caller does both
/// first. `budget_override` optionally supplies a per-tier budget (seconds).
pub fn evaluate_freshness(
    tier: &str,
    snapshot: Option<&Value>,
    now_iso: &str,
    budget_override: Option<i64>,
) -> Result<FreshnessVerdict> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); snapshot);
    let tier = tier_or_critical(tier).to_string();
    let budget = budget_override.unwrap_or_else(|| default_staleness_budget_seconds(&tier));
    let now_epoch = iso_to_epoch_seconds(now_iso)
        .map_err(|e| CoreError::Json(format!("bad now timestamp: {e}")))?;

    let as_of = snapshot.and_then(|s| snapshot_as_of(s, now_epoch));
    match as_of {
        None => {
            if tier == CONSEQUENCE_ROUTINE {
                Ok(FreshnessVerdict {
                    allow: true,
                    tier,
                    reason: "no usable revocation snapshot; routine tier tolerates it".into(),
                    staleness_seconds: None,
                    budget_seconds: budget,
                })
            } else {
                Ok(FreshnessVerdict {
                    allow: false,
                    reason: format!("no usable revocation snapshot; {tier} tier fails closed"),
                    tier,
                    staleness_seconds: None,
                    budget_seconds: budget,
                })
            }
        }
        Some(af) => {
            let staleness = now_epoch - af;
            let allow = staleness <= budget;
            let reason = if allow {
                format!("snapshot age {staleness}s within {tier} budget {budget}s")
            } else {
                format!("snapshot age {staleness}s exceeds {tier} budget {budget}s; fails closed")
            };
            Ok(FreshnessVerdict {
                allow,
                tier,
                reason,
                staleness_seconds: Some(staleness),
                budget_seconds: budget,
            })
        }
    }
}

/// True when `status_list` is a `BitstringStatusListCredential` signed by the
/// issuer it names: the issuer is a DID, no validity bound is null, there is
/// exactly one proof, its purpose is assertionMethod and its verification
/// method belongs to the issuer, its `created` / `expires` (when present) are
/// strict times with `now_iso` inside them (with `clock_skew_seconds`), and the
/// Ed25519 signature verifies under the issuer's key from `keys`. The list's
/// own validity window is not judged here.
pub fn verify_status_list_signature(
    status_list: &Value,
    keys: Keys<'_>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); status_list);
    let now = rv::require_now(now_iso)?;
    if !(0..=120).contains(&clock_skew_seconds) {
        return Err(CoreError::Json(
            "clock skew must be between 0 and 120 seconds".into(),
        ));
    }
    let obj = match status_list.as_object() {
        Some(o) => o,
        None => return Ok(false),
    };
    if rv::input_too_large(status_list, rv::MAX_CREDENTIAL_BYTES).is_some() {
        return Ok(false);
    }
    match obj.get("type").and_then(|t| t.as_array()) {
        Some(a)
            if a.iter()
                .any(|t| t.as_str() == Some("BitstringStatusListCredential")) => {}
        _ => return Ok(false),
    }
    let issuer = match rv::issuer_id(obj.get("issuer")) {
        Some(i) if i.starts_with("did:") => i.to_string(),
        _ => return Ok(false),
    };
    if ["validFrom", "validUntil"]
        .iter()
        .any(|b| obj.get(*b) == Some(&Value::Null))
    {
        return Ok(false);
    }
    // One Ed25519 proof (alone or as a one-item list), or the proof set of
    // the Ed25519 proof and one ML-DSA proof. The time bounds are read from
    // the Ed25519 proof.
    let alone_in_list;
    let list = match obj.get("proof") {
        Some(Value::Array(a)) if a.len() == 1 => {
            let mut one = status_list.clone();
            if let Some(o) = one.as_object_mut() {
                o.insert("proof".into(), a[0].clone());
            }
            alone_in_list = one;
            &alone_in_list
        }
        _ => status_list,
    };
    let proof = match rv::proof_shape(list, &issuer) {
        Ok(Some(eddsa)) => eddsa,
        Ok(None) => list.get("proof").unwrap_or(&Value::Null),
        Err(_) => return Ok(false),
    };
    let mut bounds: [Option<i128>; 2] = [None, None];
    for (i, name) in ["created", "expires"].iter().enumerate() {
        if let Some(v) = proof.get(*name) {
            match rv::time_ns(Some(v)) {
                Some(t) => bounds[i] = Some(t),
                None => return Ok(false),
            }
        }
    }
    let skew = i128::from(clock_skew_seconds) * 1_000_000_000;
    if crate::time::window_state_ns(now, bounds[0], bounds[1], skew) != crate::time::WindowState::Ok
    {
        return Ok(false);
    }
    let key = match rv::resolve_issuer_key(&issuer, keys) {
        Ok(k) => k,
        Err(_) => return Ok(false),
    };
    Ok(rv::signed_by(list, &issuer, &key, keys).is_ok())
}

/// The verified bounded-staleness gate: signature, issuer, bit, then age.
///
/// 1. The snapshot must be from `credential_issuer` and its signature must
///    verify ([`verify_status_list_signature`] with `keys`); otherwise it is
///    treated as no snapshot at all (so only `routine` can still be allowed).
/// 2. When `credential_status` is given, its bit is read from the verified
///    snapshot: a set bit denies, an entry that does not fit denies.
/// 3. The snapshot's age is judged by [`evaluate_freshness`].
#[allow(clippy::too_many_arguments)]
pub fn evaluate_snapshot_freshness(
    tier: &str,
    credential_status: Option<&Value>,
    snapshot: Option<&Value>,
    credential_issuer: &str,
    keys: Keys<'_>,
    now_iso: &str,
    budget_override: Option<i64>,
    clock_skew_seconds: i64,
) -> Result<FreshnessVerdict> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential_status, snapshot);
    let mut note = "";
    let mut usable = snapshot;
    if let Some(snap) = snapshot {
        if rv::issuer_id(snap.get("issuer")) != Some(credential_issuer) {
            usable = None;
            note = "the snapshot is not from the credential's issuer";
        } else if !verify_status_list_signature(snap, keys, now_iso, clock_skew_seconds)? {
            usable = None;
            note = "the snapshot's signature does not verify";
        }
    }
    if let (Some(snap), Some(status)) = (usable, credential_status) {
        let t = tier_or_critical(tier).to_string();
        let deny = |reason: &str| FreshnessVerdict {
            allow: false,
            tier: t.clone(),
            reason: reason.into(),
            staleness_seconds: None,
            budget_seconds: budget_override.unwrap_or_else(|| default_staleness_budget_seconds(&t)),
        };
        match crate::status_list::verify_status(status, snap) {
            Err(_) => return Ok(deny("status entry does not fit the snapshot")),
            Ok(true) => return Ok(deny("status bit is set in the verified snapshot")),
            Ok(false) => {}
        }
    }
    let mut verdict = evaluate_freshness(tier, usable, now_iso, budget_override)?;
    if !note.is_empty() {
        verdict.reason = format!("{} ({note})", verdict.reason);
    }
    Ok(verdict)
}

// ===========================================================================
// PAD-107: presenter freshness token  /  PAD-119: graded trust decay
// ===========================================================================

/// Default acceptable epoch gap per consequence tier (PAD-107).
pub fn default_max_epoch_gap(tier: &str) -> i64 {
    match tier_or_critical(tier) {
        CONSEQUENCE_ROUTINE => 100,
        CONSEQUENCE_SENSITIVE => 10,
        _ => 1,
    }
}

/// Replay protection for a signed edge artifact (freshness token, presence,
/// beam, time quality, integrity risk, bundle): the epoch rule and the nonce
/// rule the verifier applies, plus where it remembers accepted nonces.
pub struct Replay<'a> {
    /// The verifier's current epoch (a non-negative integer).
    pub verifier_epoch: i64,
    /// The consequence tier for the default epoch gap (unknown = critical).
    pub tier: &'a str,
    /// An explicit epoch gap that replaces the tier default.
    pub max_epoch_gap: Option<i64>,
    /// The newest epoch already accepted from this source (no rollback).
    pub seen_epoch: Option<i64>,
    /// The nonce the verifier issued for this exchange.
    pub expected_nonce: Option<&'a str>,
    /// Nonces already accepted; the nonce is added on success.
    pub seen_nonces: Option<&'a mut HashSet<String>>,
}

impl<'a> Replay<'a> {
    /// Replay rules with an expected nonce at `verifier_epoch`, critical tier.
    pub fn expecting(verifier_epoch: i64, nonce: &'a str) -> Self {
        Replay {
            verifier_epoch,
            tier: CONSEQUENCE_CRITICAL,
            max_epoch_gap: None,
            seen_epoch: None,
            expected_nonce: Some(nonce),
            seen_nonces: None,
        }
    }

    /// Replay rules with a seen-nonce set at `verifier_epoch`, critical tier.
    pub fn remembering(verifier_epoch: i64, seen: &'a mut HashSet<String>) -> Self {
        Replay {
            verifier_epoch,
            tier: CONSEQUENCE_CRITICAL,
            max_epoch_gap: None,
            seen_epoch: None,
            expected_nonce: None,
            seen_nonces: Some(seen),
        }
    }

    fn nonce_ok(&self, nonce: Option<&Value>) -> Result<bool> {
        nonce_acceptable(nonce, self.expected_nonce, self.seen_nonces.as_deref())
    }

    fn epoch_ok(&self, epoch: Option<&Value>) -> Result<bool> {
        epoch_acceptable(
            epoch,
            self.verifier_epoch,
            self.tier,
            self.max_epoch_gap,
            self.seen_epoch,
        )
    }

    fn remember(&mut self, subject: &Value) {
        if let (Some(seen), Some(n)) = (
            self.seen_nonces.as_deref_mut(),
            subject.get("nonce").and_then(|v| v.as_str()),
        ) {
            seen.insert(n.to_string());
        }
    }
}

/// The allowed epoch gap: an explicit non-negative gap, else the tier default.
pub fn epoch_gap_budget(tier: &str, max_epoch_gap: Option<i64>) -> Result<i64> {
    match max_epoch_gap {
        Some(g) if g < 0 => Err(CoreError::Json("max_epoch_gap must be non-negative".into())),
        Some(g) => Ok(g),
        None => Ok(default_max_epoch_gap(tier)),
    }
}

/// The shared epoch rule: the artifact's epoch is a non-negative integer (never
/// a boolean), not ahead of `verifier_epoch`, at most the gap behind it, and not
/// older than `seen_epoch`. Errors on a negative `verifier_epoch`.
pub fn epoch_acceptable(
    epoch: Option<&Value>,
    verifier_epoch: i64,
    tier: &str,
    max_epoch_gap: Option<i64>,
    seen_epoch: Option<i64>,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); epoch);
    if verifier_epoch < 0 {
        return Err(CoreError::Json(
            "verifier_epoch must be a non-negative integer".into(),
        ));
    }
    let e = match rv::strict_int(epoch) {
        Some(e) if e >= 0 => e,
        _ => return Ok(false),
    };
    if seen_epoch.is_some_and(|s| e < s) {
        return Ok(false);
    }
    let gap = verifier_epoch - e;
    Ok(gap >= 0 && gap <= epoch_gap_budget(tier, max_epoch_gap)?)
}

/// The shared nonce rule: a non-empty string nonce that equals
/// `expected_nonce` (when given) and is not in `seen_nonces` (when given). At
/// least one of the two is required (an error otherwise).
pub fn nonce_acceptable(
    nonce: Option<&Value>,
    expected_nonce: Option<&str>,
    seen_nonces: Option<&HashSet<String>>,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); nonce);
    if expected_nonce.is_none() && seen_nonces.is_none() {
        return Err(CoreError::Json(
            "pass expected_nonce or a seen_nonces set (replay protection)".into(),
        ));
    }
    let n = match nonce.and_then(|v| v.as_str()) {
        Some(n) if !n.is_empty() => n,
        _ => return Ok(false),
    };
    if expected_nonce.is_some_and(|e| e != n) {
        return Ok(false);
    }
    Ok(!seen_nonces.is_some_and(|s| s.contains(n)))
}

/// A relay issues `subject_did` a token proving recent contact at `epoch` (PAD-107).
pub fn build_freshness_token(
    relay_seed: &[u8],
    relay_did: &str,
    subject_did: &str,
    epoch: i64,
    nonce: &str,
    created: &str,
) -> Result<Value> {
    if epoch < 0 {
        return Err(CoreError::Json("epoch must be non-negative".into()));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(subject_did));
    subject.insert("epoch".into(), json!(epoch));
    subject.insert("nonce".into(), json!(nonce));

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", FRESHNESS_TOKEN_TYPE]),
    );
    cred.insert("issuer".into(), json!(relay_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(relay_did), created);
    data_integrity::sign(&Value::Object(cred), relay_seed, &opts)
}

/// Verify a FreshnessToken: the relay's proof bound to the relay as issuer,
/// the token is for `expected_subject` (a token is not a bearer pass), and the
/// [`Replay`] nonce and epoch rules. On success the nonce is remembered.
pub fn verify_freshness_token(
    token: &Value,
    relay_keys: Keys<'_>,
    expected_subject: &str,
    replay: &mut Replay<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); token);
    if expected_subject.is_empty() {
        return Err(CoreError::Json("expected_subject is required".into()));
    }
    let subject = match bound_subject(token, relay_keys, FRESHNESS_TOKEN_TYPE, now_iso)? {
        Some(s) => s,
        None => return Ok(None),
    };
    if subject.get("id").and_then(|v| v.as_str()) != Some(expected_subject) {
        return Ok(None);
    }
    if !replay.nonce_ok(subject.get("nonce"))? || !replay.epoch_ok(subject.get("epoch"))? {
        return Ok(None);
    }
    replay.remember(&subject);
    Ok(Some(subject))
}

/// The refusal a `no_std` build gives for a check that needs transcendental
/// math (`acos`, `sin`, `cosh`): `core` has none, and an approximation
/// could decide a boundary case differently from the `std` build.
#[cfg(not(feature = "std"))]
fn needs_std_math(what: &str) -> CoreError {
    CoreError::Json(format!(
        "{what} needs the std feature of vouch-core (transcendental math)"
    ))
}

/// Continuously-decaying trust weight in [0, 1] (PAD-119). `form`: "exponential"
/// (half-life) or "linear" (zero at 2*half_life).
pub fn decay_weight(elapsed_epochs: i64, half_life_epochs: f64, form: &str) -> Result<f64> {
    if elapsed_epochs < 0 {
        return Err(CoreError::Json(
            "elapsed_epochs must be non-negative".into(),
        ));
    }
    if half_life_epochs <= 0.0 {
        return Err(CoreError::Json("half_life_epochs must be positive".into()));
    }
    let e = elapsed_epochs as f64;
    match form {
        // Worked out exactly, not with the system's `pow`: a weight a few
        // steps of the last digit apart could meet a threshold on one
        // machine and miss it on another. Python works out the same value.
        "exponential" => Ok(crate::steady_math::pow(0.5, e / half_life_epochs)),
        "linear" => Ok((1.0 - e / (2.0 * half_life_epochs)).max(0.0)),
        _ => Err(CoreError::Json(format!("unknown decay form: {form}"))),
    }
}

/// Default minimum remaining trust weight required per consequence tier (PAD-119).
pub fn default_weight_threshold(tier: &str) -> f64 {
    match tier_or_critical(tier) {
        CONSEQUENCE_ROUTINE => 0.1,
        CONSEQUENCE_SENSITIVE => 0.5,
        _ => 0.9,
    }
}

/// Admit an action only if the decayed weight meets the consequence-scaled threshold.
pub fn decay_permits(
    elapsed_epochs: i64,
    half_life_epochs: f64,
    tier: &str,
    form: &str,
    threshold_override: Option<f64>,
) -> Result<bool> {
    let w = decay_weight(elapsed_epochs, half_life_epochs, form)?;
    let need = threshold_override.unwrap_or_else(|| default_weight_threshold(tier));
    Ok(w >= need)
}

// ===========================================================================
// PAD-108: channel-geometry proof of presence
// ===========================================================================

fn vec3(v: &Value) -> Option<[f64; 3]> {
    let arr = v.as_array()?;
    if arr.len() != 3 {
        return None;
    }
    Some([arr[0].as_f64()?, arr[1].as_f64()?, arr[2].as_f64()?])
}

pub fn expected_range_m(a: [f64; 3], b: [f64; 3]) -> f64 {
    use crate::float::{powi, sqrt};
    sqrt(powi(a[0] - b[0], 2) + powi(a[1] - b[1], 2) + powi(a[2] - b[2], 2))
}

/// Radial velocity of the peer along the line of sight from the verifier (positive
/// when receding). Zero range returns 0.
pub fn radial_velocity_mps(verifier: [f64; 3], peer: [f64; 3], peer_vel: [f64; 3]) -> f64 {
    let los = [
        peer[0] - verifier[0],
        peer[1] - verifier[1],
        peer[2] - verifier[2],
    ];
    use crate::float::{powi, sqrt};
    let dist = sqrt(powi(los[0], 2) + powi(los[1], 2) + powi(los[2], 2));
    if dist == 0.0 {
        return 0.0;
    }
    (los[0] * peer_vel[0] + los[1] * peer_vel[1] + los[2] * peer_vel[2]) / dist
}

/// Predicted Doppler shift (Hz); negative when receding.
pub fn expected_doppler_hz(
    verifier: [f64; 3],
    peer: [f64; 3],
    peer_vel: [f64; 3],
    carrier_hz: f64,
    propagation_mps: f64,
) -> f64 {
    let vr = radial_velocity_mps(verifier, peer, peer_vel);
    -(vr / propagation_mps) * carrier_hz
}

/// Whether a measured range agrees with the claimed position within tolerance.
/// The widest presence tolerance a verifier accepts by default (metres).
pub const DEFAULT_MAX_TOLERANCE_M: f64 = 10.0;
/// The widest beam a verifier accepts by default (10 degrees, in radians).
pub const DEFAULT_MAX_BEAMWIDTH_RAD: f64 = 10.0 * core::f64::consts::PI / 180.0;

pub fn check_presence(
    verifier_position: [f64; 3],
    claimed_peer_position: [f64; 3],
    measured_range_m: f64,
    tolerance_m: f64,
) -> bool {
    let predicted = expected_range_m(verifier_position, claimed_peer_position);
    let gap = (measured_range_m - predicted).abs();
    gap.is_finite() && tolerance_m.is_finite() && gap <= tolerance_m
}

fn finite_vec3(v: Option<&Value>) -> Option<[f64; 3]> {
    let a = v?.as_array()?;
    if a.len() != 3 {
        return None;
    }
    let mut out = [0.0; 3];
    for (i, x) in a.iter().enumerate() {
        out[i] = rv::finite_number(Some(x))?;
    }
    Some(out)
}

/// Build a signed presence attestation binding a nonce, the peer's claimed position
/// (and optional velocity), and the verifier's measured range and tolerance (PAD-108).
#[allow(clippy::too_many_arguments)]
pub fn build_presence_attestation(
    signer_seed: &[u8],
    issuer_did: &str,
    peer_did: &str,
    nonce: &str,
    claimed_position: [f64; 3],
    measured_range_m: f64,
    tolerance_m: f64,
    claimed_velocity: Option<[f64; 3]>,
    created: &str,
) -> Result<Value> {
    let mut geometry = Map::new();
    geometry.insert("claimedPosition".into(), json!(claimed_position.to_vec()));
    geometry.insert("measuredRangeM".into(), json!(measured_range_m));
    geometry.insert("toleranceM".into(), json!(tolerance_m));
    if let Some(v) = claimed_velocity {
        geometry.insert("claimedVelocity".into(), json!(v.to_vec()));
    }

    let mut subject = Map::new();
    subject.insert("id".into(), json!(peer_did));
    subject.insert("nonce".into(), json!(nonce));
    subject.insert("geometry".into(), Value::Object(geometry));

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", PRESENCE_ATTESTATION_TYPE]),
    );
    cred.insert("issuer".into(), json!(issuer_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(issuer_did), created);
    data_integrity::sign(&Value::Object(cred), signer_seed, &opts)
}

/// Verify a presence attestation: proof, optional nonce echo, and that the measured
/// range agrees with the claimed position relative to `verifier_position` (PAD-108).
pub fn verify_presence_attestation(
    attestation: &Value,
    keys: Keys<'_>,
    verifier_position: [f64; 3],
    max_tolerance_m: f64,
    replay: &mut Replay<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestation);
    if !max_tolerance_m.is_finite() {
        return Err(CoreError::Json(
            "max_tolerance_m must be a finite number".into(),
        ));
    }
    let subject = match bound_subject(attestation, keys, PRESENCE_ATTESTATION_TYPE, now_iso)? {
        Some(s) => s,
        None => return Ok(None),
    };
    if !replay.nonce_ok(subject.get("nonce"))? {
        return Ok(None);
    }
    let geometry = match subject.get("geometry") {
        Some(g @ Value::Object(_)) => g,
        _ => return Ok(None),
    };
    let claimed = match finite_vec3(geometry.get("claimedPosition")) {
        Some(c) => c,
        None => return Ok(None),
    };
    if !verifier_position.iter().all(|x| x.is_finite()) {
        return Ok(None);
    }
    let measured = match rv::finite_number(geometry.get("measuredRangeM")) {
        Some(m) => m,
        None => return Ok(None),
    };
    let tolerance = match rv::finite_number(geometry.get("toleranceM")) {
        Some(t) if t >= 0.0 => t,
        _ => return Ok(None),
    };
    // The signed tolerance never widens past the verifier's own limit.
    if !check_presence(
        verifier_position,
        claimed,
        measured,
        tolerance.min(max_tolerance_m),
    ) {
        return Ok(None);
    }
    replay.remember(&subject);
    Ok(Some(subject))
}
// ===========================================================================
// PAD-109: ephemeris-scoped delegation authority
// ===========================================================================

/// The members a region of each type may carry.
fn region_members(kind: &str) -> Option<&'static [&'static str]> {
    match kind {
        "sphere" => Some(&["type", "centerM", "radiusM"]),
        "box" | "altitudeBand" => Some(&["type", "minM", "maxM"]),
        _ => None,
    }
}

/// Refuse a region with a member its type does not define: a misspelt or
/// extra bound would limit nothing if it were skipped.
fn region_member_check(region: &Value) -> Result<()> {
    let allowed = match region
        .get("type")
        .and_then(|v| v.as_str())
        .and_then(region_members)
    {
        Some(a) => a,
        None => return Ok(()),
    };
    let unknown = region
        .as_object()
        .and_then(|o| o.keys().filter(|k| !allowed.contains(&k.as_str())).min());
    match unknown {
        Some(k) => Err(CoreError::Json(format!("unknown region member {k:?}"))),
        None => Ok(()),
    }
}

/// True if `position` lies inside the region predicate (sphere / box /
/// altitudeBand). A region with a member its type does not define is refused.
pub fn region_contains(region: &Value, position: [f64; 3]) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); region);
    region_member_check(region)?;
    let kind = region.get("type").and_then(|v| v.as_str());
    match kind {
        Some("sphere") => {
            let center = region
                .get("centerM")
                .and_then(vec3)
                .ok_or_else(|| CoreError::Json("region.centerM must be a 3-vector".into()))?;
            let radius = region
                .get("radiusM")
                .and_then(|v| v.as_f64())
                .ok_or_else(|| CoreError::Json("region.radiusM required".into()))?;
            if radius < 0.0 {
                return Err(CoreError::Json(
                    "region.radiusM must be non-negative".into(),
                ));
            }
            Ok(expected_range_m(position, center) <= radius)
        }
        Some("box") => {
            let lo = region
                .get("minM")
                .and_then(vec3)
                .ok_or_else(|| CoreError::Json("region.minM must be a 3-vector".into()))?;
            let hi = region
                .get("maxM")
                .and_then(vec3)
                .ok_or_else(|| CoreError::Json("region.maxM must be a 3-vector".into()))?;
            Ok((0..3).all(|i| lo[i] <= position[i] && position[i] <= hi[i]))
        }
        Some("altitudeBand") => {
            let lo = region
                .get("minM")
                .and_then(|v| v.as_f64())
                .ok_or_else(|| CoreError::Json("region.minM required".into()))?;
            let hi = region
                .get("maxM")
                .and_then(|v| v.as_f64())
                .ok_or_else(|| CoreError::Json("region.maxM required".into()))?;
            Ok(lo <= position[2] && position[2] <= hi)
        }
        other => Err(CoreError::Json(format!("unknown region type: {other:?}"))),
    }
}

/// True if `child` is fully contained in `parent` (a valid shrink-only sub-region).
/// A type mismatch is not a valid attenuation and returns false. A region with
/// a member its type does not define is refused.
pub fn region_attenuates(parent: &Value, child: &Value) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); parent, child);
    region_member_check(parent)?;
    region_member_check(child)?;
    let pk = parent.get("type").and_then(|v| v.as_str());
    let ck = child.get("type").and_then(|v| v.as_str());
    if pk != ck {
        return Ok(false);
    }
    match pk {
        Some("sphere") => {
            let pc = parent.get("centerM").and_then(vec3);
            let cc = child.get("centerM").and_then(vec3);
            let pr = parent.get("radiusM").and_then(|v| v.as_f64());
            let cr = child.get("radiusM").and_then(|v| v.as_f64());
            match (pc, cc, pr, cr) {
                (Some(pc), Some(cc), Some(pr), Some(cr)) => {
                    if pr < 0.0 || cr < 0.0 {
                        return Err(CoreError::Json("radii must be non-negative".into()));
                    }
                    Ok(expected_range_m(cc, pc) + cr <= pr)
                }
                _ => Ok(false),
            }
        }
        Some("box") => {
            let (plo, phi, clo, chi) = (
                parent.get("minM").and_then(vec3),
                parent.get("maxM").and_then(vec3),
                child.get("minM").and_then(vec3),
                child.get("maxM").and_then(vec3),
            );
            match (plo, phi, clo, chi) {
                (Some(plo), Some(phi), Some(clo), Some(chi)) => {
                    Ok((0..3).all(|i| plo[i] <= clo[i] && chi[i] <= phi[i]))
                }
                _ => Ok(false),
            }
        }
        Some("altitudeBand") => {
            let (plo, phi, clo, chi) = (
                parent.get("minM").and_then(|v| v.as_f64()),
                parent.get("maxM").and_then(|v| v.as_f64()),
                child.get("minM").and_then(|v| v.as_f64()),
                child.get("maxM").and_then(|v| v.as_f64()),
            );
            match (plo, phi, clo, chi) {
                (Some(plo), Some(phi), Some(clo), Some(chi)) => Ok(plo <= clo && chi <= phi),
                _ => Ok(false),
            }
        }
        other => Err(CoreError::Json(format!("unknown region type: {other:?}"))),
    }
}

/// Build a signed EphemerisScopedGrantCredential valid only while the holder's
/// navigation state satisfies `region` (PAD-109).
#[allow(clippy::too_many_arguments)]
pub fn build_geoscoped_grant(
    signer_seed: &[u8],
    issuer_did: &str,
    holder_did: &str,
    grant_id: &str,
    region: &Value,
    physical_scope: Option<&Value>,
    parent_grant_id: Option<&str>,
    created: &str,
    valid_until: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); region, physical_scope);
    if grant_id.is_empty() {
        return Err(CoreError::Json("grant_id is required".into()));
    }
    match (
        rv::time_ns(Some(&json!(created))),
        rv::time_ns(Some(&json!(valid_until))),
    ) {
        (Some(from), Some(until)) if until > from => {}
        _ => {
            return Err(CoreError::Json(
                "a geoscoped grant needs a validUntil after its start".into(),
            ))
        }
    }
    // Validate the region shape.
    region_contains(region, [0.0, 0.0, 0.0])?;
    if let Some(ps) = physical_scope {
        let problems = crate::robotics::scope_problems(ps);
        if !problems.is_empty() {
            return Err(CoreError::Json(problems.join("; ")));
        }
    }

    let mut subject = Map::new();
    subject.insert("id".into(), json!(holder_did));
    subject.insert("grantId".into(), json!(grant_id));
    subject.insert("region".into(), region.clone());
    if let Some(ps) = physical_scope {
        subject.insert("physicalScope".into(), ps.clone());
    }
    if let Some(p) = parent_grant_id {
        subject.insert("parentGrantId".into(), json!(p));
    }

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", GEOSCOPED_GRANT_TYPE]),
    );
    cred.insert("issuer".into(), json!(issuer_did));
    cred.insert("validFrom".into(), json!(created));
    cred.insert("validUntil".into(), json!(valid_until));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(issuer_did), created);
    data_integrity::sign(&Value::Object(cred), signer_seed, &opts)
}

/// The members a geoscoped grant's credentialSubject may have. Any other
/// member (a misspelt "physicalScopee") would be skipped, and the grant would
/// allow more than its issuer wrote.
const GEOSCOPED_GRANT_MEMBERS: [&str; 5] =
    ["id", "grantId", "region", "physicalScope", "parentGrantId"];

/// Verify a geoscoped grant: proof, a credentialSubject with no member besides
/// id, grantId, region, physicalScope and parentGrantId, a region that can be
/// read in full, any physicalScope readable in full, and (when
/// `parent_region` is given) that this grant's region lies inside the
/// parent's region. Does not evaluate holder position.
pub fn verify_geoscoped_grant(
    credential: &Value,
    public_key: Keys<'_>,
    parent_region: Option<&Value>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential, parent_region);
    Ok(
        verify_geoscoped_grant_bound(credential, public_key, parent_region, now_iso)?
            .map(|(_, subject)| subject),
    )
}

/// [`verify_geoscoped_grant`], returning the verified issuer with the subject.
fn verify_geoscoped_grant_bound(
    credential: &Value,
    public_key: Keys<'_>,
    parent_region: Option<&Value>,
    now_iso: &str,
) -> Result<Option<(String, Value)>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential, parent_region);
    // Authority tied to a place must also end in time: a grant without a
    // validUntil is refused.
    let bound = match bound_typed_window(
        credential,
        public_key,
        GEOSCOPED_GRANT_TYPE,
        now_iso,
        Window::Required,
    )? {
        Some(v) => v,
        None => return Ok(None),
    };
    let subject = match credential.get("credentialSubject") {
        Some(Value::Object(o))
            if o.keys()
                .all(|k| GEOSCOPED_GRANT_MEMBERS.contains(&k.as_str())) =>
        {
            credential.get("credentialSubject").cloned().unwrap()
        }
        _ => return Ok(None),
    };
    let region = match subject.get("region") {
        Some(r) if region_contains(r, [0.0, 0.0, 0.0]).is_ok() => r,
        _ => return Ok(None),
    };
    if !geoscope_scope_ok(&subject) {
        return Ok(None);
    }
    if let Some(parent) = parent_region {
        if !region_attenuates(parent, region).unwrap_or(false) {
            return Ok(None);
        }
    }
    Ok(Some((bound.issuer, subject)))
}

/// Verify a geoscoped sub-grant against its parent grant credential `parent`.
///
/// Two key sets, for two different roles:
///
/// - `root_keys` names the parties trusted to issue a root grant. The parent
///   must verify under it at `now_iso` (see [`verify_geoscoped_grant`]) and
///   must be a root grant itself (no parentGrantId of its own).
/// - The sub-grant must be signed by the parent's own issuer (checked under
///   `root_keys`) or by the parent's holder (its credentialSubject.id). The
///   holder's key comes from `holder_keys`, or, for a did:key holder, from
///   the key inside its DID. It never comes from `root_keys`, so a holder
///   key never lets its owner issue a root grant.
///
/// The sub-grant must then name the parent's grantId as its parentGrantId
/// (and have a grantId of its own that differs from it), end no later than
/// the parent ends, have a region inside the parent's region, and, when the
/// parent carries a physicalScope, carry one of its own that is no broader
/// (see [`crate::robotics::attenuates`]). Does not evaluate holder position.
pub fn verify_geoscoped_sub_grant(
    credential: &Value,
    parent: &Value,
    root_keys: Keys<'_>,
    holder_keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential, parent);
    let (parent_issuer, parent_subject) =
        match verify_geoscoped_grant_bound(parent, root_keys, None, now_iso)? {
            Some(v) => v,
            None => return Ok(None),
        };
    // The parent must be a root grant: a parent that is itself a sub-grant
    // would need its own parent checked first, which this call does not do.
    if parent_subject.get("parentGrantId").is_some() {
        return Ok(None);
    }
    let parent_region = match parent_subject.get("region") {
        Some(r) => r,
        None => return Ok(None),
    };
    // Only the parent's own issuer (under the root keys) or the party the
    // parent grants to (under the holder's key) may hand part of it on.
    let claimed = rv::issuer_id(credential.get("issuer")).unwrap_or("");
    let holder = parent_subject
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let signer_keys = if !claimed.is_empty() && claimed == parent_issuer {
        root_keys
    } else if !claimed.is_empty() && claimed == holder {
        let has_holder = match holder_keys.source {
            Source::Embedded => false,
            Source::Map(m) => m.contains_key(holder),
            _ => true,
        };
        if has_holder {
            holder_keys
        } else if holder.starts_with("did:key:") {
            root_keys.same_rule(Keys::Pinned(holder))
        } else {
            return Ok(None);
        }
    } else {
        return Ok(None);
    };
    let (issuer, subject) = match verify_geoscoped_grant_bound(
        credential,
        signer_keys,
        Some(parent_region),
        now_iso,
    )? {
        Some(v) => v,
        None => return Ok(None),
    };
    if issuer != claimed {
        return Ok(None);
    }
    // The sub-grant names this parent, not some other grant, and is not the
    // parent itself.
    match (
        parent_subject.get("grantId").and_then(|v| v.as_str()),
        subject.get("parentGrantId").and_then(|v| v.as_str()),
        subject.get("grantId").and_then(|v| v.as_str()),
    ) {
        (Some(p), Some(c), Some(own)) if !p.is_empty() && p == c && own != p => {}
        _ => return Ok(None),
    }
    // A sub-grant never outlives its parent. Both verified, so both have a
    // validUntil in protocol time.
    match (
        rv::time_ns(parent.get("validUntil")),
        rv::time_ns(credential.get("validUntil")),
    ) {
        (Some(p), Some(c)) if c <= p => {}
        _ => return Ok(None),
    }
    if let Some(parent_scope) = parent_subject.get("physicalScope") {
        match subject.get("physicalScope") {
            Some(child_scope) if crate::robotics::attenuates(parent_scope, child_scope) => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(subject))
}

/// A grant's optional physicalScope, when present, must be a scope the plain
/// check can read in full (see [`crate::robotics::scope_problems`]).
fn geoscope_scope_ok(subject: &Value) -> bool {
    subject
        .get("physicalScope")
        .is_none_or(|ps| crate::robotics::scope_problems(ps).is_empty())
}

/// Whether a verified geoscoped grant permits action at `position`: a subject
/// with no member besides id, grantId, region, physicalScope and
/// parentGrantId, inside its region, and any physicalScope it carries can be
/// read in full.
pub fn geoscope_permits(subject: &Value, position: [f64; 3]) -> bool {
    crate::nesting::deep_guard!(false; subject);
    match subject.as_object() {
        Some(o)
            if o.keys()
                .all(|k| GEOSCOPED_GRANT_MEMBERS.contains(&k.as_str())) => {}
        _ => return false,
    }
    if !geoscope_scope_ok(subject) {
        return false;
    }
    match subject.get("region") {
        Some(region) => region_contains(region, position).unwrap_or(false),
        None => false,
    }
}

// ===========================================================================
// PAD-114: two-body orbital propagation + kinematic plausibility
// ===========================================================================

pub const MU_EARTH: f64 = 3.986_004_418e14;
pub const RANGE_OBSERVATION_TYPE: &str = "RangeObservationCredential";
pub const PROOF_OF_LOCATION_TYPE: &str = "ProofOfLocationCredential";
pub const BEAM_PRESENCE_TYPE: &str = "BeamPresenceAttestation";
pub const CONDITIONAL_REVOCATION_TYPE: &str = "ConditionalRevocationCredential";

#[cfg(feature = "std")]
fn stumpff_c(z: f64) -> f64 {
    if z > 1e-12 {
        let sz = z.sqrt();
        (1.0 - sz.cos()) / z
    } else if z < -1e-12 {
        let sz = (-z).sqrt();
        (sz.cosh() - 1.0) / (-z)
    } else {
        0.5
    }
}

#[cfg(feature = "std")]
fn stumpff_s(z: f64) -> f64 {
    if z > 1e-12 {
        let sz = z.sqrt();
        (sz - sz.sin()) / sz.powi(3)
    } else if z < -1e-12 {
        let sz = (-z).sqrt();
        (sz.sinh() - sz) / sz.powi(3)
    } else {
        1.0 / 6.0
    }
}

fn dot(a: [f64; 3], b: [f64; 3]) -> f64 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}
fn norm(a: [f64; 3]) -> f64 {
    crate::float::sqrt(dot(a, a))
}

/// Propagate a state vector forward by `dt` seconds under two-body gravity `mu`,
/// using the universal-variable formulation. Returns (position, velocity).
pub fn propagate_two_body(
    r0: [f64; 3],
    v0: [f64; 3],
    dt: f64,
    mu: f64,
) -> Result<([f64; 3], [f64; 3])> {
    #[cfg(not(feature = "std"))]
    {
        let _ = (r0, v0, dt, mu);
        Err(needs_std_math("two-body propagation"))
    }
    #[cfg(feature = "std")]
    propagate_two_body_std(r0, v0, dt, mu)
}

#[cfg(feature = "std")]
fn propagate_two_body_std(
    r0: [f64; 3],
    v0: [f64; 3],
    dt: f64,
    mu: f64,
) -> Result<([f64; 3], [f64; 3])> {
    if mu <= 0.0 {
        return Err(CoreError::Json("mu must be positive".into()));
    }
    if dt == 0.0 {
        return Ok((r0, v0));
    }
    let r0mag = norm(r0);
    let v0mag = norm(v0);
    if r0mag == 0.0 {
        return Err(CoreError::Json("degenerate state: |r0| = 0".into()));
    }
    let sqrt_mu = mu.sqrt();
    let vr0 = dot(r0, v0) / r0mag;
    let alpha = 2.0 / r0mag - v0mag * v0mag / mu;
    let mut chi = sqrt_mu * alpha.abs() * dt;

    let mut converged = false;
    for _ in 0..100 {
        let z = alpha * chi * chi;
        let c = stumpff_c(z);
        let s = stumpff_s(z);
        let f = (r0mag * vr0 / sqrt_mu) * chi * chi * c
            + (1.0 - alpha * r0mag) * chi.powi(3) * s
            + r0mag * chi
            - sqrt_mu * dt;
        let df = (r0mag * vr0 / sqrt_mu) * chi * (1.0 - alpha * chi * chi * s)
            + (1.0 - alpha * r0mag) * chi * chi * c
            + r0mag;
        if df == 0.0 {
            return Err(CoreError::Json("two-body propagation stalled".into()));
        }
        let dchi = f / df;
        chi -= dchi;
        if dchi.abs() < 1e-8 {
            converged = true;
            break;
        }
    }
    if !converged {
        return Err(CoreError::Json(
            "two-body propagation did not converge".into(),
        ));
    }

    let z = alpha * chi * chi;
    let c = stumpff_c(z);
    let s = stumpff_s(z);
    let fl = 1.0 - (chi * chi / r0mag) * c;
    let gl = dt - (chi.powi(3) / sqrt_mu) * s;
    let r = [
        fl * r0[0] + gl * v0[0],
        fl * r0[1] + gl * v0[1],
        fl * r0[2] + gl * v0[2],
    ];
    let rmag = norm(r);
    if rmag == 0.0 {
        return Err(CoreError::Json("degenerate propagated state".into()));
    }
    let fdot = (sqrt_mu / (rmag * r0mag)) * (alpha * chi.powi(3) * s - chi);
    let gdot = 1.0 - (chi * chi / rmag) * c;
    let v = [
        fdot * r0[0] + gdot * v0[0],
        fdot * r0[1] + gdot * v0[1],
        fdot * r0[2] + gdot * v0[2],
    ];
    Ok((r, v))
}

/// True if `claimed` is reachable from the prior orbital state within `elapsed`:
/// propagate the coast, then allow a `max_delta_v * elapsed` ball plus tolerance.
pub fn reachable_two_body(
    prior_position: [f64; 3],
    prior_velocity: [f64; 3],
    claimed_position: [f64; 3],
    elapsed_seconds: f64,
    mu: f64,
    max_delta_v_mps: f64,
    tolerance_m: f64,
) -> Result<bool> {
    if elapsed_seconds < 0.0 {
        return Err(CoreError::Json(
            "elapsed_seconds must be non-negative".into(),
        ));
    }
    let (r_pred, _) = propagate_two_body(prior_position, prior_velocity, elapsed_seconds, mu)?;
    let d = expected_range_m(claimed_position, r_pred);
    Ok(d <= max_delta_v_mps * elapsed_seconds + tolerance_m)
}

/// Why a kinematic envelope cannot be read, or `None`. The envelope is one of
/// surface `{"maxSpeedMps": v}`, orbital ball `{"maxDeltaVMps": dv}`, or
/// two-body `{"model": "two-body", "maxDeltaVMps": dv?, "muM3S2": mu?}`. A
/// member the envelope's form does not define, another model, a ball or
/// surface envelope with no limit or with both limits, and a limit that is
/// not a finite non-negative number (mu: positive) are refused: a misspelt
/// limit would otherwise be skipped.
fn envelope_problem(envelope: &Value) -> Option<String> {
    let o = match envelope.as_object() {
        Some(o) => o,
        None => return Some("envelope must be an object".into()),
    };
    let two_body = match o.get("model") {
        None => false,
        Some(Value::String(m)) if m == "two-body" => true,
        Some(m) => return Some(format!("unknown envelope model {m}")),
    };
    let allowed: &[&str] = if two_body {
        &["model", "maxDeltaVMps", "muM3S2"]
    } else {
        &["maxSpeedMps", "maxDeltaVMps"]
    };
    if let Some(k) = o.keys().filter(|k| !allowed.contains(&k.as_str())).min() {
        return Some(format!("unknown envelope member {k:?}"));
    }
    for k in ["maxSpeedMps", "maxDeltaVMps"] {
        if o.get(k)
            .is_some_and(|v| !rv::finite_number(Some(v)).is_some_and(|n| n >= 0.0))
        {
            return Some(format!("{k} must be a finite non-negative number"));
        }
    }
    if o.get("muM3S2")
        .is_some_and(|v| !rv::finite_number(Some(v)).is_some_and(|n| n > 0.0))
    {
        return Some("muM3S2 must be a finite positive number".into());
    }
    if !two_body && o.contains_key("maxSpeedMps") == o.contains_key("maxDeltaVMps") {
        return Some("the envelope must set exactly one of maxSpeedMps and maxDeltaVMps".into());
    }
    None
}

/// Kinematic reachability dispatching on the `envelope` JSON:
/// surface `{"maxSpeedMps": v}`; orbital ball `{"maxDeltaVMps": dv}` with velocity;
/// two-body `{"model": "two-body", "maxDeltaVMps": dv, "muM3S2": mu?}` with velocity.
/// An envelope that cannot be read in full is refused (see the rules above).
pub fn kinematically_reachable(
    prior_position: [f64; 3],
    claimed_position: [f64; 3],
    elapsed_seconds: f64,
    envelope: &Value,
    prior_velocity: Option<[f64; 3]>,
    tolerance_m: f64,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); envelope);
    if elapsed_seconds < 0.0 {
        return Err(CoreError::Json(
            "elapsed_seconds must be non-negative".into(),
        ));
    }
    if let Some(problem) = envelope_problem(envelope) {
        return Err(CoreError::Json(problem));
    }
    if envelope.get("model").and_then(|v| v.as_str()) == Some("two-body") {
        let v0 = prior_velocity
            .ok_or_else(|| CoreError::Json("two-body model requires prior_velocity".into()))?;
        let mu = envelope
            .get("muM3S2")
            .and_then(|v| v.as_f64())
            .unwrap_or(MU_EARTH);
        let dv = envelope
            .get("maxDeltaVMps")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        return reachable_two_body(
            prior_position,
            v0,
            claimed_position,
            elapsed_seconds,
            mu,
            dv,
            tolerance_m,
        );
    }
    let d = expected_range_m(prior_position, claimed_position);
    let reach = if let Some(dv) = envelope.get("maxDeltaVMps").and_then(|v| v.as_f64()) {
        let v0 = prior_velocity.map(norm).unwrap_or(0.0);
        (v0 + dv) * elapsed_seconds
    } else {
        envelope
            .get("maxSpeedMps")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            * elapsed_seconds
    };
    Ok(d <= reach + tolerance_m)
}

// ===========================================================================
// PAD-113: distributed proof of location
// ===========================================================================

#[allow(clippy::too_many_arguments)]
pub fn build_range_observation(
    observer_seed: &[u8],
    observer_did: &str,
    target_did: &str,
    observer_position: [f64; 3],
    measured_range_m: f64,
    nonce: &str,
    epoch: i64,
    created: &str,
) -> Result<Value> {
    let mut subject = Map::new();
    subject.insert("id".into(), json!(target_did));
    subject.insert("observer".into(), json!(observer_did));
    subject.insert("observerPosition".into(), json!(observer_position.to_vec()));
    subject.insert("measuredRangeM".into(), json!(measured_range_m));
    subject.insert("nonce".into(), json!(nonce));
    subject.insert("epoch".into(), json!(epoch));

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", RANGE_OBSERVATION_TYPE]),
    );
    cred.insert("issuer".into(), json!(observer_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(observer_did), created);
    data_integrity::sign(&Value::Object(cred), observer_seed, &opts)
}

pub fn verify_range_observation(
    observation: &Value,
    observer_keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); observation);
    bound_role(
        observation,
        observer_keys,
        RANGE_OBSERVATION_TYPE,
        now_iso,
        "observer",
    )
}

fn consistent(s: &Value, p: [f64; 3], tolerance_m: f64) -> bool {
    let obs = match s.get("observerPosition").and_then(|v| v.as_array()) {
        Some(a) if a.len() == 3 => a,
        _ => return false,
    };
    let pos: Vec<f64> = obs
        .iter()
        .filter_map(|v| rv::finite_number(Some(v)))
        .collect();
    if pos.len() != 3 {
        return false;
    }
    let measured = match rv::finite_number(s.get("measuredRangeM")) {
        Some(m) => m,
        None => return false,
    };
    let gap = (measured - expected_range_m([pos[0], pos[1], pos[2]], p)).abs();
    gap.is_finite() && gap <= tolerance_m
}
/// Count the DISTINCT observers whose range observation is consistent with
/// `claimed_position` (|measured - dist(observer, claimed)| <= tolerance).
/// `verified` holds `(issuer, subject)` pairs; an observation counts for its
/// verified issuer only, when it names that issuer as `observer`, and each
/// observer counts once. When `target_did` is given, only observations of that
/// target count.
pub fn count_consistent(
    verified: &[VerifiedPair],
    claimed_position: [f64; 3],
    tolerance_m: f64,
    target_did: Option<&str>,
) -> Result<usize> {
    if !tolerance_m.is_finite() || tolerance_m < 0.0 {
        return Err(CoreError::Json(
            "tolerance_m must be a finite non-negative number".into(),
        ));
    }
    if !claimed_position.iter().all(|v| v.is_finite()) {
        return Err(CoreError::Json("claimed_position must be finite".into()));
    }
    let mut observers: HashSet<&str> = HashSet::new();
    for (issuer, s) in rv::iter_pairs(verified) {
        if s.get("observer").and_then(|v| v.as_str()) != Some(issuer) {
            continue;
        }
        if target_did.is_some_and(|t| s.get("id").and_then(|v| v.as_str()) != Some(t)) {
            continue;
        }
        if consistent(s, claimed_position, tolerance_m) {
            observers.insert(issuer);
        }
    }
    Ok(observers.len())
}
/// True if at least `threshold` distinct observers are consistent with the
/// claimed position.
pub fn location_confirmed(
    verified: &[VerifiedPair],
    claimed_position: [f64; 3],
    tolerance_m: f64,
    threshold: usize,
    target_did: Option<&str>,
) -> Result<bool> {
    if threshold == 0 {
        return Err(CoreError::Json(
            "threshold must be a positive integer".into(),
        ));
    }
    Ok(count_consistent(verified, claimed_position, tolerance_m, target_did)? >= threshold)
}
pub fn build_proof_of_location(
    combiner_seed: &[u8],
    combiner_did: &str,
    target_did: &str,
    position: [f64; 3],
    observer_dids: &[String],
    epoch: i64,
    created: &str,
) -> Result<Value> {
    let mut subject = Map::new();
    subject.insert("id".into(), json!(target_did));
    subject.insert("position".into(), json!(position.to_vec()));
    subject.insert("observers".into(), json!(observer_dids));
    subject.insert("epoch".into(), json!(epoch));

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", PROOF_OF_LOCATION_TYPE]),
    );
    cred.insert("issuer".into(), json!(combiner_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(combiner_did), created);
    data_integrity::sign(&Value::Object(cred), combiner_seed, &opts)
}

// ===========================================================================
// PAD-121: narrow-beam optical alignment presence
// ===========================================================================

/// True if `peer_direction` lies within half the beamwidth of the `pointing` axis.
/// Part of the `std` build only (it needs `acos`).
#[cfg(feature = "std")]
pub fn within_beam(pointing: [f64; 3], peer_direction: [f64; 3], beamwidth_rad: f64) -> bool {
    if beamwidth_rad < 0.0 {
        return false;
    }
    let na = norm(pointing);
    let nb = norm(peer_direction);
    if na == 0.0 || nb == 0.0 {
        return false;
    }
    let cos = (dot(pointing, peer_direction) / (na * nb)).clamp(-1.0, 1.0);
    cos.acos() <= beamwidth_rad / 2.0
}

/// [`within_beam`], or a refusal in a `no_std` build (no `acos` there).
fn beam_ok(pointing: [f64; 3], peer_direction: [f64; 3], beamwidth_rad: f64) -> Result<bool> {
    #[cfg(feature = "std")]
    {
        Ok(within_beam(pointing, peer_direction, beamwidth_rad))
    }
    #[cfg(not(feature = "std"))]
    {
        let _ = (pointing, peer_direction, beamwidth_rad);
        Err(needs_std_math("the beam alignment check"))
    }
}

pub fn build_beam_presence(
    signer_seed: &[u8],
    issuer_did: &str,
    peer_did: &str,
    nonce: &str,
    pointing: [f64; 3],
    beamwidth_rad: f64,
    created: &str,
) -> Result<Value> {
    let mut subject = Map::new();
    subject.insert("id".into(), json!(peer_did));
    subject.insert("nonce".into(), json!(nonce));
    subject.insert("pointing".into(), json!(pointing.to_vec()));
    subject.insert("beamwidthRad".into(), json!(beamwidth_rad));

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", BEAM_PRESENCE_TYPE]),
    );
    cred.insert("issuer".into(), json!(issuer_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(issuer_did), created);
    data_integrity::sign(&Value::Object(cred), signer_seed, &opts)
}

pub fn verify_beam_presence(
    attestation: &Value,
    keys: Keys<'_>,
    peer_direction: [f64; 3],
    max_beamwidth_rad: f64,
    replay: &mut Replay<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestation);
    let subject = match bound_subject(attestation, keys, BEAM_PRESENCE_TYPE, now_iso)? {
        Some(s) => s,
        None => return Ok(None),
    };
    if !replay.nonce_ok(subject.get("nonce"))? {
        return Ok(None);
    }
    let pointing = match finite_vec3(subject.get("pointing")) {
        Some(p) => p,
        None => return Ok(None),
    };
    let beamwidth = match rv::finite_number(subject.get("beamwidthRad")) {
        Some(b) if b >= 0.0 => b,
        _ => return Ok(None),
    };
    if !peer_direction.iter().all(|x| x.is_finite()) {
        return Ok(None);
    }
    // The signed beam never widens past the verifier's own limit.
    if !beam_ok(pointing, peer_direction, beamwidth.min(max_beamwidth_rad))? {
        return Ok(None);
    }
    replay.remember(&subject);
    Ok(Some(subject))
}
// ===========================================================================
// PAD-112: conditional dead-man revocation
// ===========================================================================

pub fn build_conditional_revocation(
    authority_seed: &[u8],
    authority_did: &str,
    target_credential_id: &str,
    subject_did: &str,
    deadline_epoch: i64,
    created: &str,
) -> Result<Value> {
    if target_credential_id.is_empty() {
        return Err(CoreError::Json("target_credential_id is required".into()));
    }
    if deadline_epoch < 0 {
        return Err(CoreError::Json(
            "deadline_epoch must be non-negative".into(),
        ));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(subject_did));
    subject.insert("targetCredentialId".into(), json!(target_credential_id));
    subject.insert("deadlineEpoch".into(), json!(deadline_epoch));
    subject.insert(
        "renewalPredicate".into(),
        json!("renewal_epoch_gte_deadline"),
    );

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", CONDITIONAL_REVOCATION_TYPE]),
    );
    cred.insert("issuer".into(), json!(authority_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(authority_did), created);
    data_integrity::sign(&Value::Object(cred), authority_seed, &opts)
}

pub fn verify_conditional_revocation(
    credential: &Value,
    authority_keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let subject = match bound_subject(
        credential,
        authority_keys,
        CONDITIONAL_REVOCATION_TYPE,
        now_iso,
    )? {
        Some(s) => s,
        None => return Ok(None),
    };
    if !subject
        .get("targetCredentialId")
        .is_some_and(|v| v.is_string())
        || rv::strict_int(subject.get("deadlineEpoch")).is_none()
    {
        return Ok(None);
    }
    Ok(Some(subject))
}

/// A signed renewal of a dead-man revocation's target.
pub const REVOCATION_RENEWAL_TYPE: &str = "ConditionalRevocationRenewal";

/// The authority signs a renewal of `target_credential_id` at `renewal_epoch`,
/// cancelling a dead-man revocation whose deadline is at or before it.
pub fn build_revocation_renewal(
    authority_seed: &[u8],
    authority_did: &str,
    target_credential_id: &str,
    subject_did: &str,
    renewal_epoch: i64,
    created: &str,
) -> Result<Value> {
    if target_credential_id.is_empty() || subject_did.is_empty() {
        return Err(CoreError::Json(
            "target_credential_id and subject_did are required".into(),
        ));
    }
    if renewal_epoch < 0 {
        return Err(CoreError::Json(
            "renewal_epoch must be a non-negative integer".into(),
        ));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(subject_did));
    subject.insert("targetCredentialId".into(), json!(target_credential_id));
    subject.insert("renewalEpoch".into(), json!(renewal_epoch));
    sign_subject(
        authority_seed,
        authority_did,
        REVOCATION_RENEWAL_TYPE,
        subject,
        created,
    )
}
/// True if the dead-man revocation has fired: deadline passed and no renewal at or
/// beyond the deadline was observed.
pub fn conditional_revocation_active(
    subject: &Value,
    current_epoch: i64,
    authority_did: Option<&str>,
    verified_renewals: &[VerifiedPair],
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); subject);
    let deadline = rv::strict_int(subject.get("deadlineEpoch"))
        .ok_or_else(|| CoreError::Json("subject missing integer deadlineEpoch".into()))?;
    if current_epoch <= deadline {
        return Ok(false);
    }
    if !verified_renewals.is_empty() && authority_did.is_none_or(|a| a.is_empty()) {
        return Err(CoreError::Json(
            "authority_did is required to weigh renewals".into(),
        ));
    }
    for (issuer, renewal) in rv::iter_pairs(verified_renewals) {
        if Some(issuer) != authority_did
            || renewal.get("targetCredentialId") != subject.get("targetCredentialId")
            || renewal.get("id") != subject.get("id")
        {
            continue;
        }
        if rv::strict_int(renewal.get("renewalEpoch")).is_some_and(|e| e >= deadline) {
            return Ok(false);
        }
    }
    Ok(true)
}
// ===========================================================================
// PAD-120: carried proof of validity (Merkle valid-set witness)
// ===========================================================================

/// The signed root of an authority's valid set.
pub const VALIDITY_ROOT_TYPE: &str = "ValiditySetRootCredential";
/// The longest witness a verifier walks.
pub const MAX_WITNESS_STEPS: usize = 64;

fn merkle_leaf(data: &[u8]) -> [u8; 32] {
    sha256(&[&[0u8], data])
}

fn merkle_node(left: &[u8], right: &[u8]) -> [u8; 32] {
    sha256(&[&[1u8], left, right])
}

fn merkle_levels(leaves: &[Vec<u8>]) -> Vec<Vec<[u8; 32]>> {
    let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| merkle_leaf(l)).collect();
    let mut levels = vec![level.clone()];
    while level.len() > 1 {
        let next: Vec<[u8; 32]> = level
            .chunks(2)
            .map(|p| {
                if p.len() == 2 {
                    merkle_node(&p[0], &p[1])
                } else {
                    p[0]
                }
            })
            .collect();
        levels.push(next.clone());
        level = next;
    }
    levels
}

fn sorted_valid_ids(valid_ids: &[String]) -> Result<Vec<String>> {
    let mut ordered: Vec<String> = valid_ids
        .iter()
        .cloned()
        .collect::<alloc::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    ordered.sort();
    if ordered.is_empty() {
        return Err(CoreError::Json("valid_ids must be non-empty".into()));
    }
    Ok(ordered)
}

/// Commit the authority's set of valid credential ids to a signed Merkle root at
/// `epoch` (RFC 6962 leaf/node hashing over the sorted ids).
pub fn build_validity_root(
    authority_seed: &[u8],
    authority_did: &str,
    valid_ids: &[String],
    epoch: i64,
    created: &str,
) -> Result<Value> {
    if epoch < 0 {
        return Err(CoreError::Json(
            "epoch must be a non-negative integer".into(),
        ));
    }
    let ordered = sorted_valid_ids(valid_ids)?;
    let leaves: Vec<Vec<u8>> = ordered.iter().map(|s| s.as_bytes().to_vec()).collect();
    let levels = merkle_levels(&leaves);
    let mut subject = Map::new();
    subject.insert("id".into(), json!(authority_did));
    subject.insert("epoch".into(), json!(epoch));
    subject.insert(
        "validSetRoot".into(),
        json!(mb64(&levels.last().unwrap()[0])),
    );
    subject.insert("validSetSize".into(), json!(ordered.len()));
    sign_subject(
        authority_seed,
        authority_did,
        VALIDITY_ROOT_TYPE,
        subject,
        created,
    )
}

/// Build the compact inclusion witness proving `credential_id` is in the valid
/// set.
pub fn build_validity_witness(valid_ids: &[String], credential_id: &str) -> Result<Value> {
    let ordered = sorted_valid_ids(valid_ids)?;
    let index = ordered
        .iter()
        .position(|c| c == credential_id)
        .ok_or_else(|| CoreError::Json("credential_id is not in the valid set".into()))?;
    let leaves: Vec<Vec<u8>> = ordered.iter().map(|s| s.as_bytes().to_vec()).collect();
    let levels = merkle_levels(&leaves);
    let mut steps = Vec::new();
    let mut i = index;
    for level in &levels[..levels.len() - 1] {
        if i % 2 == 0 {
            if i + 1 < level.len() {
                steps.push(json!({"sibling": mb64(&level[i + 1]), "isRight": true}));
            }
        } else {
            steps.push(json!({"sibling": mb64(&level[i - 1]), "isRight": false}));
        }
        i /= 2;
    }
    Ok(json!({"credentialId": credential_id, "leafIndex": index, "steps": steps}))
}

/// Verify, offline and holding no status list, that `credential_id` (the
/// credential actually presented) is in the authority's signed valid set: the
/// root bound to its issuer with subject id = the issuer, the witness for
/// `credential_id` with at most [`MAX_WITNESS_STEPS`] steps, and the root's
/// epoch within the tier's gap of `verifier_epoch` and not older than
/// `seen_epoch`. Returns `(ok, root_epoch)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_validity_witness(
    witness: &Value,
    signed_root: &Value,
    authority_keys: Keys<'_>,
    credential_id: &str,
    verifier_epoch: i64,
    tier: &str,
    max_epoch_gap: Option<i64>,
    seen_epoch: Option<i64>,
    now_iso: &str,
) -> Result<(bool, Option<i64>)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); witness, signed_root);
    if credential_id.is_empty() {
        return Err(CoreError::Json("credential_id is required".into()));
    }
    let v = match bound_typed(signed_root, authority_keys, VALIDITY_ROOT_TYPE, now_iso)? {
        Some(v) if v.subject.get("id").and_then(|x| x.as_str()) == Some(v.issuer.as_str()) => v,
        _ => return Ok((false, None)),
    };
    if !epoch_acceptable(
        v.subject.get("epoch"),
        verifier_epoch,
        tier,
        max_epoch_gap,
        seen_epoch,
    )? {
        return Ok((false, None));
    }
    let epoch = rv::strict_int(v.subject.get("epoch"));
    let root = match v
        .subject
        .get("validSetRoot")
        .and_then(|r| r.as_str())
        .and_then(|s| unmb64(s).ok())
    {
        Some(r) if r.len() == 32 => r,
        _ => return Ok((false, None)),
    };
    let w = match witness.as_object() {
        Some(w) => w,
        None => return Ok((false, None)),
    };
    if w.get("credentialId").and_then(|x| x.as_str()) != Some(credential_id) {
        return Ok((false, None));
    }
    let steps = match w.get("steps") {
        None => Vec::new(),
        Some(Value::Array(a)) if a.len() <= MAX_WITNESS_STEPS => a.clone(),
        _ => return Ok((false, None)),
    };
    match rv::strict_int(w.get("leafIndex")) {
        Some(i) if i >= 0 => {}
        _ => return Ok((false, None)),
    }
    let mut current = merkle_leaf(credential_id.as_bytes());
    for st in &steps {
        let is_right = match st.get("isRight") {
            Some(Value::Bool(b)) => *b,
            _ => return Ok((false, None)),
        };
        let sib = match st
            .get("sibling")
            .and_then(|x| x.as_str())
            .and_then(|s| unmb64(s).ok())
        {
            Some(b) if b.len() == 32 => b,
            _ => return Ok((false, None)),
        };
        current = if is_right {
            merkle_node(&current, &sib)
        } else {
            merkle_node(&sib, &current)
        };
    }
    Ok(if current.as_slice() == root.as_slice() {
        (true, epoch)
    } else {
        (false, None)
    })
}

// ===========================================================================
// PAD-120: dynamic revocation accumulator (sparse Merkle tree)
// ===========================================================================

pub const SMT_DEPTH: usize = 256;
pub const REVOCATION_ACCUMULATOR_TYPE: &str = "RevocationAccumulatorRoot";

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn empty_leaf() -> [u8; 32] {
    [0u8; 32]
}

fn revoked_leaf() -> [u8; 32] {
    sha256(&[b"vouch:smt:revoked-leaf:v1"])
}

/// Precomputed default (all-empty) subtree hash at each level, defaults[256]=empty.
/// The default (all-empty) subtree hash at each level, `[SMT_DEPTH]` the
/// empty leaf.
type DefaultTable = [[u8; 32]; SMT_DEPTH + 1];

fn fill_defaults(d: &mut DefaultTable) {
    d[SMT_DEPTH] = empty_leaf();
    for i in (0..SMT_DEPTH).rev() {
        d[i] = sha256(&[&d[i + 1], &d[i + 1]]);
    }
}

/// A filled table, built on the heap: 8 KiB is too much for a small stack.
fn table_on_heap() -> Box<DefaultTable> {
    let mut d: Box<DefaultTable> = vec![[0u8; 32]; SMT_DEPTH + 1]
        .into_boxed_slice()
        .try_into()
        .expect("the table has SMT_DEPTH + 1 entries");
    fill_defaults(&mut d);
    d
}

/// Computed once per process with `std`.
#[cfg(feature = "std")]
fn defaults() -> &'static DefaultTable {
    use std::sync::OnceLock;
    static DEFAULTS: OnceLock<Box<DefaultTable>> = OnceLock::new();
    DEFAULTS.get_or_init(table_on_heap)
}

/// Without `std` there is no once-cell that works on every board, so each
/// root, proof or proof check builds the table once (256 SHA-256 hashes, the
/// same values) and passes it down.
#[cfg(not(feature = "std"))]
fn defaults() -> Box<DefaultTable> {
    #[cfg(test)]
    tests::DEFAULT_TABLES_BUILT.with(|n| n.set(n.get() + 1));
    table_on_heap()
}

fn smt_key(credential_id: &str) -> [u8; 32] {
    sha256(&[credential_id.as_bytes()])
}

fn smt_bit(key: &[u8; 32], level: usize) -> u8 {
    (key[level >> 3] >> (7 - (level & 7))) & 1
}

/// The hash of the subtree at `level` that holds `keys`, which must be sorted
/// (byte order is bit-path order, most significant bit first) and share their
/// first `level` bits. No recursion: the tree is 256 levels deep and a
/// microcontroller's stack is small, so the pending subtrees and the finished
/// hashes live on two heap stacks instead.
fn smt_node(level: usize, keys: &[[u8; 32]], defaults: &DefaultTable) -> [u8; 32] {
    enum Step {
        /// Hash the subtree at this level over `keys[lo..hi]`.
        Visit(usize, usize, usize),
        /// Pop the right then the left child hash and push their parent.
        Join,
    }
    let mut steps = vec![Step::Visit(level, 0, keys.len())];
    let mut done: Vec<[u8; 32]> = Vec::new();
    while let Some(step) = steps.pop() {
        match step {
            Step::Visit(level, lo, hi) => {
                if lo == hi {
                    done.push(defaults[level]);
                } else if level == SMT_DEPTH {
                    done.push(revoked_leaf());
                } else {
                    // Sorted keys with a shared prefix: every 0 bit at this
                    // level comes before every 1 bit.
                    let mid = lo + keys[lo..hi].partition_point(|k| smt_bit(k, level) == 0);
                    steps.push(Step::Join);
                    steps.push(Step::Visit(level + 1, mid, hi));
                    steps.push(Step::Visit(level + 1, lo, mid));
                }
            }
            Step::Join => {
                let right = done.pop().expect("a right child hash");
                let left = done.pop().expect("a left child hash");
                done.push(sha256(&[&left, &right]));
            }
        }
    }
    done.pop().expect("the subtree hash")
}

/// The revoked keys, sorted for [`smt_node`].
fn sorted_keys(revoked: &HashSet<[u8; 32]>) -> Vec<[u8; 32]> {
    let mut keys: Vec<[u8; 32]> = revoked.iter().copied().collect();
    keys.sort_unstable();
    keys
}

/// A dynamic revocation accumulator over the revoked set (PAD-120).
#[derive(Debug, Default, Clone)]
pub struct SparseMerkleTree {
    revoked: HashSet<[u8; 32]>,
}

impl SparseMerkleTree {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn revoke(&mut self, credential_id: &str) {
        self.revoked.insert(smt_key(credential_id));
    }
    pub fn unrevoke(&mut self, credential_id: &str) {
        self.revoked.remove(&smt_key(credential_id));
    }
    pub fn is_revoked(&self, credential_id: &str) -> bool {
        self.revoked.contains(&smt_key(credential_id))
    }
    // Without std, defaults() gives a Box, and the borrow is needed there.
    #[allow(clippy::needless_borrow)]
    pub fn root(&self) -> [u8; 32] {
        // The borrow is needed without `std`, where defaults() gives a Box.
        #[allow(clippy::needless_borrow)]
        let defaults: &DefaultTable = &defaults();
        smt_node(0, &sorted_keys(&self.revoked), defaults)
    }
    pub fn root_multibase(&self) -> String {
        mb64(&self.root())
    }
    /// Compressed non-membership proof: only non-default siblings, indexed by a bitmap.
    // Without std, defaults() gives a Box, and the borrow is needed there.
    #[allow(clippy::needless_borrow)]
    pub fn non_revocation_proof(&self, credential_id: &str) -> Value {
        let key = smt_key(credential_id);
        let keys = sorted_keys(&self.revoked);
        // `keys[lo..hi]` are the keys under the path walked so far.
        let (mut lo, mut hi) = (0usize, keys.len());
        let mut bitmap = [0u8; SMT_DEPTH / 8];
        let mut siblings: Vec<String> = Vec::new();
        #[allow(clippy::needless_borrow)]
        let defaults: &DefaultTable = &defaults();
        for level in 0..SMT_DEPTH {
            let mid = lo + keys[lo..hi].partition_point(|k| smt_bit(k, level) == 0);
            let sib = if smt_bit(&key, level) == 0 {
                let sib = smt_node(level + 1, &keys[mid..hi], defaults);
                hi = mid;
                sib
            } else {
                let sib = smt_node(level + 1, &keys[lo..mid], defaults);
                lo = mid;
                sib
            };
            if sib != defaults[level + 1] {
                bitmap[level >> 3] |= 1 << (7 - (level & 7));
                siblings.push(mb64(&sib));
            }
        }
        json!({"bitmap": mb64(&bitmap), "siblings": siblings})
    }
}

/// Verify a non-membership proof against `root` (assuming an empty leaf: not revoked).
pub fn verify_non_revocation_proof(credential_id: &str, proof: &Value, root: &[u8; 32]) -> bool {
    crate::nesting::deep_guard!(false; proof);
    let key = smt_key(credential_id);
    let bitmap = match proof
        .get("bitmap")
        .and_then(|v| v.as_str())
        .and_then(|s| unmb64(s).ok())
    {
        Some(b) if b.len() == SMT_DEPTH / 8 => b,
        _ => return false,
    };
    let sib_list: Vec<[u8; 32]> = match proof.get("siblings").and_then(|v| v.as_array()) {
        Some(arr) => {
            let mut out = Vec::new();
            for s in arr {
                match s.as_str().and_then(|x| unmb64(x).ok()) {
                    Some(b) if b.len() == 32 => {
                        let mut a = [0u8; 32];
                        a.copy_from_slice(&b);
                        out.push(a);
                    }
                    _ => return false,
                }
            }
            out
        }
        None => return false,
    };
    // Map siblings to levels (ascending), defaults where bitmap bit unset.
    // On the heap: 8 KiB is a lot of stack on a microcontroller.
    let mut sib_by_level = vec![[0u8; 32]; SMT_DEPTH];
    let mut idx = 0usize;
    let defaults = defaults();
    for (level, slot) in sib_by_level.iter_mut().enumerate() {
        if (bitmap[level >> 3] >> (7 - (level & 7))) & 1 == 1 {
            if idx >= sib_list.len() {
                return false;
            }
            *slot = sib_list[idx];
            idx += 1;
        } else {
            *slot = defaults[level + 1];
        }
    }
    if idx != sib_list.len() {
        return false;
    }
    let mut current = empty_leaf();
    for level in (0..SMT_DEPTH).rev() {
        let sibling = sib_by_level[level];
        current = if smt_bit(&key, level) == 0 {
            sha256(&[&current, &sibling])
        } else {
            sha256(&[&sibling, &current])
        };
    }
    &current == root
}

/// Sign the current accumulator root at `epoch` for distribution (PAD-120).
pub fn build_revocation_accumulator_root(
    authority_seed: &[u8],
    authority_did: &str,
    tree: &SparseMerkleTree,
    epoch: i64,
    created: &str,
) -> Result<Value> {
    if epoch < 0 {
        return Err(CoreError::Json("epoch must be non-negative".into()));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(authority_did));
    subject.insert("epoch".into(), json!(epoch));
    subject.insert("revocationRoot".into(), json!(tree.root_multibase()));

    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", REVOCATION_ACCUMULATOR_TYPE]),
    );
    cred.insert("issuer".into(), json!(authority_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));

    let opts = BuildProofOptions::new(vm(authority_did), created);
    data_integrity::sign(&Value::Object(cred), authority_seed, &opts)
}

/// Verify offline that `credential_id` is not revoked as of the authority's signed root.
/// Verify, offline and holding no status list, that `credential_id` is not
/// revoked as of the authority's signed accumulator root: the root bound to its
/// issuer with subject id = issuer, and the root's epoch within the gap of
/// `verifier_epoch` and not older than `seen_epoch` (no rollback). Returns
/// `(ok, root_epoch)`; record the epoch as the new `seen_epoch` on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_non_revocation(
    credential_id: &str,
    proof: &Value,
    signed_root_credential: &Value,
    authority_keys: Keys<'_>,
    verifier_epoch: i64,
    tier: &str,
    max_epoch_gap: Option<i64>,
    seen_epoch: Option<i64>,
    now_iso: &str,
) -> Result<(bool, Option<i64>)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); proof, signed_root_credential);
    if credential_id.is_empty() {
        return Err(CoreError::Json("credential_id is required".into()));
    }
    let v = match bound_typed(
        signed_root_credential,
        authority_keys,
        REVOCATION_ACCUMULATOR_TYPE,
        now_iso,
    )? {
        Some(v) => v,
        None => return Ok((false, None)),
    };
    if v.subject.get("id").and_then(|x| x.as_str()) != Some(v.issuer.as_str()) {
        return Ok((false, None));
    }
    if !epoch_acceptable(
        v.subject.get("epoch"),
        verifier_epoch,
        tier,
        max_epoch_gap,
        seen_epoch,
    )? {
        return Ok((false, None));
    }
    let epoch = rv::strict_int(v.subject.get("epoch"));
    let root_vec = match v
        .subject
        .get("revocationRoot")
        .and_then(|r| r.as_str())
        .and_then(|s| unmb64(s).ok())
    {
        Some(b) if b.len() == 32 => b,
        _ => return Ok((false, None)),
    };
    if !proof.is_object() {
        return Ok((false, None));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_vec);
    Ok(
        if verify_non_revocation_proof(credential_id, proof, &root) {
            (true, epoch)
        } else {
            (false, None)
        },
    )
}
// ===========================================================================
// PAD-110/111/116: swarm quarantine, quorum-of-orbits, key continuity
// ===========================================================================

pub const DISTRESS_TYPE: &str = "DistressAttestation";
pub const TRUST_STATE_UPDATE_TYPE: &str = "TrustStateUpdate";
pub const KEY_CONTINUITY_PREDELEGATION_TYPE: &str = "KeyContinuityPredelegation";
pub const CONTINUITY_APPROVAL_TYPE: &str = "ContinuityApproval";

#[allow(clippy::too_many_arguments)]
pub fn build_distress_attestation(
    observer_seed: &[u8],
    observer_did: &str,
    target_did: &str,
    reason: &str,
    evidence_ref: &str,
    epoch: i64,
    created: &str,
) -> Result<Value> {
    if target_did.is_empty() || reason.is_empty() || evidence_ref.is_empty() {
        return Err(CoreError::Json(
            "target_did, reason, evidence_ref required".into(),
        ));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(target_did));
    subject.insert("observer".into(), json!(observer_did));
    subject.insert("reason".into(), json!(reason));
    subject.insert("evidenceRef".into(), json!(evidence_ref));
    subject.insert("epoch".into(), json!(epoch));
    sign_subject(observer_seed, observer_did, DISTRESS_TYPE, subject, created)
}

pub fn verify_distress_attestation(
    attestation: &Value,
    observer_keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestation);
    bound_role(
        attestation,
        observer_keys,
        DISTRESS_TYPE,
        now_iso,
        "observer",
    )
}

/// How many of `dids` have distinct keys (when `keys` maps DIDs to keys); a DID
/// with no key on file stands for itself.
fn distinct_by_key(
    dids: &HashSet<&str>,
    keys: Option<&alloc::collections::BTreeMap<String, Vec<u8>>>,
) -> usize {
    let keys = match keys {
        Some(k) => k,
        None => return dids.len(),
    };
    let mut sorted: Vec<&&str> = dids.iter().collect();
    sorted.sort();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut count = 0;
    for did in sorted {
        let raw = keys
            .get(*did)
            .filter(|k| k.len() == 32)
            .cloned()
            .unwrap_or_else(|| did.as_bytes().to_vec());
        if seen.insert(raw) {
            count += 1;
        }
    }
    count
}
/// True if at least `threshold` distinct attested members signed distress against
/// `target_did` within the inclusive epoch `window` (required, so a quarantine
/// lapses once its distress ages out of the window). `verified` holds
/// `(issuer, subject)` pairs (type `DistressAttestation`); the count is over
/// verified issuers in `member_dids` whose subject names them as `observer`.
/// When `keys` maps DIDs to keys, members that share one key count once.
pub fn is_quarantined(
    verified: &[VerifiedPair],
    target_did: &str,
    threshold: usize,
    member_dids: &HashSet<String>,
    window: (i64, i64),
    keys: Option<&alloc::collections::BTreeMap<String, Vec<u8>>>,
) -> Result<bool> {
    if threshold == 0 {
        return Err(CoreError::Json(
            "threshold must be a positive integer".into(),
        ));
    }
    if window.0 > window.1 {
        return Err(CoreError::Json(
            "window must be (first_epoch, last_epoch) integers".into(),
        ));
    }
    let mut signers: HashSet<&str> = HashSet::new();
    for (issuer, s) in rv::iter_pairs(verified) {
        if s.get("id").and_then(|v| v.as_str()) != Some(target_did)
            || s.get("observer").and_then(|v| v.as_str()) != Some(issuer)
            || !member_dids.contains(issuer)
        {
            continue;
        }
        match rv::strict_int(s.get("epoch")) {
            Some(e) if window.0 <= e && e <= window.1 => {}
            _ => continue,
        }
        signers.insert(issuer);
    }
    Ok(distinct_by_key(&signers, keys) >= threshold)
}
pub fn build_trust_state_update(
    anchor_seed: &[u8],
    anchor_did: &str,
    scope: &str,
    change: &Value,
    epoch: i64,
    failure_domain: &str,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); change);
    if scope.is_empty() || failure_domain.is_empty() {
        return Err(CoreError::Json("scope and failure_domain required".into()));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(anchor_did));
    subject.insert("scope".into(), json!(scope));
    subject.insert("change".into(), change.clone());
    subject.insert("epoch".into(), json!(epoch));
    subject.insert("failureDomain".into(), json!(failure_domain));
    sign_subject(
        anchor_seed,
        anchor_did,
        TRUST_STATE_UPDATE_TYPE,
        subject,
        created,
    )
}

pub fn verify_trust_state_update(
    update: &Value,
    anchor_keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); update);
    bound_role(update, anchor_keys, TRUST_STATE_UPDATE_TYPE, now_iso, "id")
}

/// One provisioned trust anchor for [`accept_trust_state_update`]: its key and
/// the failure domain the verifier assigns it.
#[derive(Debug, Clone)]
pub struct TrustAnchor {
    pub did: String,
    pub public_key: Vec<u8>,
    pub failure_domain: String,
}
/// Accept a trust-state change only on corroboration by independent anchors.
///
/// Each update is verified with its anchor's own key from `anchors` (only
/// provisioned anchors count) and its failure domain comes from `anchors` (the
/// domain written in the update is ignored). Every verified update must agree
/// on the same (scope, change, epoch), else nothing is accepted. The epoch must
/// be strictly greater than `current_epoch`; a `(scope, epoch)` already in
/// `accepted` is refused, and on acceptance it is recorded there. At least
/// `threshold` distinct failure domains must sign.
pub fn accept_trust_state_update(
    updates: &[Value],
    anchors: &[TrustAnchor],
    current_epoch: i64,
    threshold: usize,
    accepted: Option<&mut HashSet<(String, i64)>>,
    now_iso: &str,
    rule: Option<&crate::root_of_trust::TrustPostQuantum>,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); updates);
    if threshold == 0 {
        return Err(CoreError::Json(
            "threshold must be a positive integer".into(),
        ));
    }
    rv::require_now(now_iso)?;
    let mut keys = alloc::collections::BTreeMap::new();
    let mut domains_of = alloc::collections::BTreeMap::new();
    for a in anchors {
        if a.did.starts_with("did:") && !a.failure_domain.is_empty() {
            keys.insert(a.did.clone(), a.public_key.clone());
            domains_of.insert(a.did.clone(), a.failure_domain.clone());
        }
    }
    if keys.is_empty() {
        return Ok(false);
    }
    let mut agreed: Option<(Option<Value>, Option<Value>, Option<Value>)> = None;
    let mut signers: HashSet<String> = HashSet::new();
    for update in updates {
        let subject =
            match verify_trust_state_update(update, Keys::Map(&keys).under(rule), now_iso)? {
                Some(s) => s,
                None => continue,
            };
        let triple = (
            subject.get("scope").cloned(),
            subject.get("change").cloned(),
            subject.get("epoch").cloned(),
        );
        match &agreed {
            None => agreed = Some(triple),
            Some(a) if *a == triple => {}
            _ => return Ok(false),
        }
        if let Some(id) = subject.get("id").and_then(|v| v.as_str()) {
            signers.insert(id.to_string());
        }
    }
    let (scope, _change, epoch) = match agreed {
        Some(t) => t,
        None => return Ok(false),
    };
    let scope = match scope.as_ref().and_then(|v| v.as_str()) {
        Some(sc) => sc.to_string(),
        None => return Ok(false),
    };
    let epoch = match rv::strict_int(epoch.as_ref()) {
        Some(e) if e > current_epoch => e,
        _ => return Ok(false),
    };
    if accepted
        .as_ref()
        .is_some_and(|a| a.contains(&(scope.clone(), epoch)))
    {
        return Ok(false);
    }
    let domains: HashSet<&String> = signers.iter().filter_map(|d| domains_of.get(d)).collect();
    if domains.len() < threshold {
        return Ok(false);
    }
    if let Some(a) = accepted {
        a.insert((scope, epoch));
    }
    Ok(true)
}
pub fn build_key_continuity_predelegation(
    authority_seed: &[u8],
    authority_did: &str,
    mission_credential_id: &str,
    member_dids: &[String],
    threshold: usize,
    epoch_window: (i64, i64),
    created: &str,
) -> Result<Value> {
    if epoch_window.0 > epoch_window.1 {
        return Err(CoreError::Json(
            "epoch_window must be (first_epoch, last_epoch) integers".into(),
        ));
    }
    let mut members: Vec<String> = member_dids
        .iter()
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    members.sort();
    if threshold == 0 || threshold > members.len() {
        return Err(CoreError::Json(
            "threshold must be in 1..=len(members)".into(),
        ));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(mission_credential_id));
    subject.insert("members".into(), json!(members));
    subject.insert("threshold".into(), json!(threshold));
    subject.insert(
        "epochWindow".into(),
        json!([epoch_window.0, epoch_window.1]),
    );
    subject.insert("bound".into(), json!("preserve_or_narrow"));
    sign_subject(
        authority_seed,
        authority_did,
        KEY_CONTINUITY_PREDELEGATION_TYPE,
        subject,
        created,
    )
}

pub fn build_continuity_approval(
    member_seed: &[u8],
    member_did: &str,
    reissuance_id: &str,
    supersedes: &str,
    epoch: i64,
    created: &str,
) -> Result<Value> {
    let mut subject = Map::new();
    subject.insert("id".into(), json!(reissuance_id));
    subject.insert("member".into(), json!(member_did));
    subject.insert("supersedes".into(), json!(supersedes));
    subject.insert("epoch".into(), json!(epoch));
    sign_subject(
        member_seed,
        member_did,
        CONTINUITY_APPROVAL_TYPE,
        subject,
        created,
    )
}

/// Confirm an offline re-issuance.
///
/// 1. The pre-delegation verifies, bound to the authority as issuer, and
///    pre-delegated exactly the credential being superseded (its subject `id`
///    equals `supersedes`); it carries a member list, a threshold and an
///    `epochWindow` `[lo, hi]`.
/// 2. Each approval verifies with the member's own key (`member_keys`), names
///    its signer as `member`, is in the member list, is for THIS re-issuance
///    and THIS superseded credential, and has an epoch inside the window.
/// 3. At least `threshold` distinct members approved (members sharing one key
///    count once).
/// 4. The pre-delegation's bound, `preserve_or_narrow`, holds between
///    `superseded_credential` (whose `id` is `supersedes`) and
///    `reissued_credential` (whose `id` is `reissuance_id`): see
///    [`preserves_or_narrows`]. The caller verifies those two credentials'
///    own signatures by their type.
#[allow(clippy::too_many_arguments)]
pub fn verify_key_continuity(
    predelegation: &Value,
    authority_keys: Keys<'_>,
    reissuance_id: &str,
    supersedes: &str,
    approvals: &[Value],
    member_keys: &alloc::collections::BTreeMap<String, Vec<u8>>,
    superseded_credential: &Value,
    reissued_credential: &Value,
    now_iso: &str,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); predelegation, approvals, superseded_credential, reissued_credential);
    let now = rv::require_now(now_iso)?;
    let pre = match rv::verify_robotics_credential(
        predelegation,
        authority_keys,
        Some(KEY_CONTINUITY_PREDELEGATION_TYPE),
        now,
        VerifyOptions::window(Window::IfPresent),
    ) {
        Ok(v) => v,
        Err(_) => return Ok(false),
    };
    let authority = pre.issuer.clone();
    let pre = pre.subject;
    if supersedes.is_empty() || pre.get("id").and_then(|v| v.as_str()) != Some(supersedes) {
        return Ok(false);
    }
    let members: HashSet<&str> = match pre.get("members") {
        Some(Value::Array(a)) if a.iter().all(|m| m.is_string()) => {
            a.iter().filter_map(|m| m.as_str()).collect()
        }
        _ => return Ok(false),
    };
    let threshold = match rv::strict_int(pre.get("threshold")) {
        Some(t) if t > 0 => t as usize,
        _ => return Ok(false),
    };
    let (lo, hi) = match pre.get("epochWindow").and_then(|v| v.as_array()) {
        Some(w) if w.len() == 2 => match (rv::strict_int(w.first()), rv::strict_int(w.get(1))) {
            (Some(a), Some(b)) if a <= b => (a, b),
            _ => return Ok(false),
        },
        _ => return Ok(false),
    };
    // The members come from the authority's verified pre-delegation, so they
    // are a named set: did:key members verify under their own keys.
    let member_set: HashSet<String> = members.iter().map(|m| m.to_string()).collect();
    let mut approvers: HashSet<String> = HashSet::new();
    for approval in approvals {
        let v = match rv::verify_robotics_credential(
            approval,
            authority_keys.same_rule(Keys::Map(member_keys)),
            Some(CONTINUITY_APPROVAL_TYPE),
            now,
            VerifyOptions {
                trusted_issuers: Some(&member_set),
                ..VerifyOptions::window(Window::IfPresent)
            },
        ) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let s = &v.subject;
        if s.get("member").and_then(|x| x.as_str()) != Some(v.issuer.as_str())
            || !members.contains(v.issuer.as_str())
        {
            continue;
        }
        if s.get("id").and_then(|x| x.as_str()) != Some(reissuance_id)
            || s.get("supersedes").and_then(|x| x.as_str()) != Some(supersedes)
        {
            continue;
        }
        match rv::strict_int(s.get("epoch")) {
            Some(e) if lo <= e && e <= hi => {}
            _ => continue,
        }
        approvers.insert(v.issuer);
    }
    let refs: HashSet<&str> = approvers.iter().map(String::as_str).collect();
    if distinct_by_key(&refs, Some(member_keys)) < threshold {
        return Ok(false);
    }
    if pre.get("bound").and_then(|v| v.as_str()) != Some("preserve_or_narrow") {
        return Ok(false);
    }
    if !superseded_credential.is_object() || !reissued_credential.is_object() {
        return Ok(false);
    }
    if superseded_credential.get("id").and_then(|v| v.as_str()) != Some(supersedes)
        || reissued_credential.get("id").and_then(|v| v.as_str()) != Some(reissuance_id)
    {
        return Ok(false);
    }
    Ok(preserves_or_narrows(
        superseded_credential,
        reissued_credential,
        Some(&authority),
    ))
}

/// Two JSON values with the same meaning. Two whole numbers compare exactly.
/// A whole number and a number with a fraction part (100 and 100.0) are the
/// same when the whole number is at most 2^53 - 1 from zero, where every
/// reader holds it exactly, and the values are equal; a larger whole number
/// never equals a float. Two floats compare by value. Every other kind
/// compares exactly, so true never equals 1 and "1" never equals 1. Lists
/// compare member by member and objects member by member.
fn json_same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            if x == y {
                return true;
            }
            const SAFE: u64 = (1u64 << 53) - 1;
            // A whole number as an exact f64, when it is within the safe range.
            let safe_whole = |n: &serde_json::Number| -> Option<Option<f64>> {
                if let Some(i) = n.as_i64() {
                    return Some((i.unsigned_abs() <= SAFE).then_some(i as f64));
                }
                n.as_u64().map(|u| (u <= SAFE).then_some(u as f64))
            };
            match (safe_whole(x), safe_whole(y)) {
                (Some(_), Some(_)) => false,
                (Some(w), None) => matches!((w, y.as_f64()), (Some(p), Some(q)) if p == q),
                (None, Some(w)) => matches!((x.as_f64(), w), (Some(p), Some(q)) if p == q),
                (None, None) => matches!((x.as_f64(), y.as_f64()), (Some(p), Some(q)) if p == q),
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_same(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| json_same(v, w)))
        }
        _ => a == b,
    }
}

/// [`json_same`] for two members that may be absent (absent equals absent).
fn same_opt(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => json_same(x, y),
        _ => false,
    }
}

/// True when `reissued` grants nothing `original` did not: the same subject
/// party and the same types; the reissued subject has exactly the original's
/// fields (a dropped field could be a dropped limit), each no broader (a
/// `physicalScope` must attenuate the original's, a list must be a subset,
/// anything else must be equal); and when
/// the original has a `validUntil`, the reissued one has one too, no later.
pub fn preserves_or_narrows(
    original: &Value,
    reissued: &Value,
    authority_did: Option<&str>,
) -> bool {
    crate::nesting::deep_guard!(false; original, reissued);
    let (o_top, r_top) = match (original.as_object(), reissued.as_object()) {
        (Some(o), Some(r)) => (o, r),
        _ => return false,
    };
    let (o_sub, r_sub) = match (
        original
            .get("credentialSubject")
            .and_then(|v| v.as_object()),
        reissued
            .get("credentialSubject")
            .and_then(|v| v.as_object()),
    ) {
        (Some(o), Some(r)) => (o, r),
        _ => return false,
    };
    if !same_opt(o_sub.get("id"), r_sub.get("id"))
        || !same_opt(original.get("type"), reissued.get("type"))
    {
        return false;
    }
    // Same issuer (an absent issuer equals an absent one), or the authority
    // that pre-delegated the re-issuance.
    let o_issuer = rv::issuer_id(original.get("issuer"));
    let r_issuer = rv::issuer_id(reissued.get("issuer"));
    if r_issuer != o_issuer && (authority_did.is_none() || r_issuer != authority_did) {
        return false;
    }
    // credentialStatus kept unchanged, so the re-issued credential stays revocable.
    if !same_opt(o_top.get("credentialStatus"), r_top.get("credentialStatus")) {
        return false;
    }
    // No other top-level field added or changed.
    const REISSUE_FIELDS: [&str; 8] = [
        "id",
        "proof",
        "issuer",
        "type",
        "validFrom",
        "validUntil",
        "credentialSubject",
        "credentialStatus",
    ];
    for key in o_top.keys().chain(r_top.keys()) {
        if REISSUE_FIELDS.contains(&key.as_str()) {
            continue;
        }
        match (o_top.get(key), r_top.get(key)) {
            (Some(a), Some(b)) if json_same(a, b) => {}
            _ => return false,
        }
    }
    // A field the original has and the reissue drops could be a limit (a
    // physicalScope, a list of allowed things), so the reissue keeps them all.
    if o_sub.keys().any(|k| !r_sub.contains_key(k)) {
        return false;
    }
    for (key, value) in r_sub {
        let base = match o_sub.get(key) {
            Some(b) => b,
            None => return false,
        };
        if key == "physicalScope" {
            if !value.is_object() || !base.is_object() || !attenuates(base, value) {
                return false;
            }
        } else if let (Some(v), Some(b)) = (value.as_array(), base.as_array()) {
            if !v.iter().all(|x| b.iter().any(|y| json_same(x, y))) {
                return false;
            }
        } else if !json_same(value, base) {
            return false;
        }
    }
    if original.get("validFrom").is_some() {
        match (
            rv::time_ns(original.get("validFrom")),
            rv::time_ns(reissued.get("validFrom")),
        ) {
            (Some(o), Some(r)) if r >= o => {}
            _ => return false,
        }
    }
    if original.get("validUntil").is_some() {
        match (
            rv::time_ns(original.get("validUntil")),
            rv::time_ns(reissued.get("validUntil")),
        ) {
            (Some(o), Some(r)) if r <= o => {}
            _ => return false,
        }
    }
    true
}

// ===========================================================================
// PAD-115/117/118: time-quality, autonomy envelope, integrity risk
// ===========================================================================

pub const TIME_QUALITY_TYPE: &str = "TimeQualityAttestation";
pub const AUTONOMY_SCHEDULE_TYPE: &str = "AutonomyDecaySchedule";
pub const INTEGRITY_RISK_TYPE: &str = "IntegrityRiskAttestation";
pub const INTEGRITY_FULL: &str = "full";
pub const INTEGRITY_NARROWED: &str = "narrowed";
pub const INTEGRITY_SUSPECT: &str = "suspect";

pub fn default_time_uncertainty_budget(tier: &str) -> f64 {
    match tier_or_critical(tier) {
        CONSEQUENCE_ROUTINE => 3600.0,
        CONSEQUENCE_SENSITIVE => 60.0,
        _ => 1.0,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_time_quality_attestation(
    signer_seed: &[u8],
    signer_did: &str,
    source_class: &str,
    since_discipline_s: f64,
    uncertainty_s: f64,
    epoch: i64,
    nonce: &str,
    created: &str,
) -> Result<Value> {
    let usable = |v: f64| v.is_finite() && v >= 0.0;
    if !usable(uncertainty_s) || !usable(since_discipline_s) {
        return Err(CoreError::Json(
            "uncertainty_s and since_discipline_s must be finite and non-negative".into(),
        ));
    }
    check_epoch_nonce(epoch, nonce)?;
    let mut subject = Map::new();
    subject.insert("id".into(), json!(signer_did));
    subject.insert("sourceClass".into(), json!(source_class));
    subject.insert("sinceDisciplineS".into(), json!(since_discipline_s));
    subject.insert("uncertaintyS".into(), json!(uncertainty_s));
    subject.insert("epoch".into(), json!(epoch));
    subject.insert("nonce".into(), json!(nonce));
    sign_subject(signer_seed, signer_did, TIME_QUALITY_TYPE, subject, created)
}

fn check_epoch_nonce(epoch: i64, nonce: &str) -> Result<()> {
    if epoch < 0 {
        return Err(CoreError::Json(
            "epoch must be a non-negative integer".into(),
        ));
    }
    if nonce.is_empty() {
        return Err(CoreError::Json("nonce is required".into()));
    }
    Ok(())
}

/// Shared checks for a node's self-attestation (time quality, integrity
/// risk): bound proof, subject id = issuer (= `expected_subject` when given),
/// and the [`Replay`] nonce and epoch rules.
fn verify_node_attestation(
    attestation: &Value,
    keys: Keys<'_>,
    expected_type: &str,
    replay: &Replay<'_>,
    expected_subject: Option<&str>,
    now_iso: &str,
) -> Result<Option<Value>> {
    // With no key, the node verifies under its own did:key only when the
    // caller names it as the expected subject.
    let keys = rv::pin_if_keyless(keys, expected_subject);
    let v = match bound_typed(attestation, keys, expected_type, now_iso)? {
        Some(v) if v.subject.get("id").and_then(|x| x.as_str()) == Some(v.issuer.as_str()) => v,
        _ => return Ok(None),
    };
    if expected_subject.is_some_and(|e| e != v.issuer) {
        return Ok(None);
    }
    if !replay.epoch_ok(v.subject.get("epoch"))? || !replay.nonce_ok(v.subject.get("nonce"))? {
        return Ok(None);
    }
    Ok(Some(v.subject))
}
/// Verify a time-quality attestation: bound to the node it describes, the
/// [`Replay`] epoch and nonce rules (the nonce is remembered on success), and
/// finite non-negative numbers.
pub fn verify_time_quality_attestation(
    attestation: &Value,
    keys: Keys<'_>,
    replay: &mut Replay<'_>,
    expected_subject: Option<&str>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestation);
    let subject = match verify_node_attestation(
        attestation,
        keys,
        TIME_QUALITY_TYPE,
        replay,
        expected_subject,
        now_iso,
    )? {
        Some(s) => s,
        None => return Ok(None),
    };
    if !rv::finite_number(subject.get("uncertaintyS")).is_some_and(|n| n >= 0.0)
        || !rv::finite_number(subject.get("sinceDisciplineS")).is_some_and(|n| n >= 0.0)
    {
        return Ok(None);
    }
    replay.remember(&subject);
    Ok(Some(subject))
}
pub fn time_quality_permits(subject: &Value, tier: &str, budget_override: Option<f64>) -> bool {
    crate::nesting::deep_guard!(false; subject);
    let unc = match rv::finite_number(subject.get("uncertaintyS")) {
        Some(u) if u >= 0.0 => u,
        _ => return false,
    };
    let budget = budget_override.unwrap_or_else(|| default_time_uncertainty_budget(tier));
    budget.is_finite() && budget >= 0.0 && unc <= budget
}
/// Build a signed decay schedule; `steps` is a JSON array of
/// {"maxStalenessEpochs": int, "physicalScope": {...}}, strictly ascending and
/// each scope attenuating the previous. Validated on build.
/// Why a decay schedule's steps are invalid, or `None`: steps must be a
/// non-empty list of `{maxStalenessEpochs: int >= 0, physicalScope}`,
/// thresholds strictly ascending, each scope well-formed and an attenuation of
/// the one before (narrow only).
pub fn schedule_problem(steps: Option<&Value>) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP); steps);
    let arr = match steps.and_then(|v| v.as_array()) {
        Some(a) if !a.is_empty() => a,
        _ => return Some("steps must be a non-empty list"),
    };
    let mut prev_thresh: i64 = -1;
    let mut prev_scope: Option<&Value> = None;
    for st in arr {
        let o = match st.as_object() {
            Some(o) => o,
            None => return Some("each step must be an object"),
        };
        // A limit put on the step instead of inside its physicalScope would
        // limit nothing, so a step with any other member is refused.
        if o.keys()
            .any(|k| k != "maxStalenessEpochs" && k != "physicalScope")
        {
            return Some("a step may only have maxStalenessEpochs and physicalScope");
        }
        match rv::strict_int(st.get("maxStalenessEpochs")) {
            Some(t) if t > prev_thresh => prev_thresh = t,
            _ => {
                return Some("maxStalenessEpochs must be strictly ascending non-negative integers")
            }
        }
        let scope = match st.get("physicalScope") {
            Some(sc) if crate::robotics::scope_problems(sc).is_empty() => sc,
            _ => return Some("each step needs a well-formed physicalScope object"),
        };
        if prev_scope.is_some_and(|p| !attenuates(p, scope)) {
            return Some("each step's scope must attenuate the previous (narrow only)");
        }
        prev_scope = Some(scope);
    }
    None
}

pub fn build_autonomy_schedule(
    authority_seed: &[u8],
    authority_did: &str,
    subject_did: &str,
    steps: &Value,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); steps);
    if let Some(problem) = schedule_problem(Some(steps)) {
        return Err(CoreError::Json(problem.into()));
    }
    if subject_did.is_empty() {
        return Err(CoreError::Json("subject_did is required".into()));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(subject_did));
    subject.insert("steps".into(), steps.clone());
    sign_subject(
        authority_seed,
        authority_did,
        AUTONOMY_SCHEDULE_TYPE,
        subject,
        created,
    )
}
/// Verify a decay schedule: the authority's bound proof, that it governs
/// `expected_subject` (required), and that its steps still validate.
pub fn verify_autonomy_schedule(
    schedule: &Value,
    authority_keys: Keys<'_>,
    expected_subject: &str,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); schedule);
    if expected_subject.is_empty() {
        return Err(CoreError::Json("expected_subject is required".into()));
    }
    Ok(
        bound_subject(schedule, authority_keys, AUTONOMY_SCHEDULE_TYPE, now_iso)?.filter(|s| {
            s.get("id").and_then(|v| v.as_str()) == Some(expected_subject)
                && schedule_problem(s.get("steps")).is_none()
        }),
    )
}
/// Select the physical scope for the current staleness: the first step whose
/// threshold >= staleness; beyond the last, the tightest step's scope.
/// The scope for the current staleness: the first step whose
/// maxStalenessEpochs >= staleness. Steps are re-validated here; a malformed
/// schedule, a negative staleness, or a staleness past the last step gives
/// `None` (no authority) unless `hold_last` keeps the tightest step's scope.
pub fn select_envelope(
    schedule_subject: &Value,
    staleness_epochs: i64,
    hold_last: bool,
) -> Option<Value> {
    crate::nesting::deep_guard!(None; schedule_subject);
    if schedule_problem(schedule_subject.get("steps")).is_some() || staleness_epochs < 0 {
        return None;
    }
    let steps = schedule_subject.get("steps")?.as_array()?;
    for st in steps {
        if rv::strict_int(st.get("maxStalenessEpochs")).is_some_and(|t| staleness_epochs <= t) {
            return st.get("physicalScope").cloned();
        }
    }
    if hold_last {
        steps.last().and_then(|st| st.get("physicalScope").cloned())
    } else {
        None
    }
}
pub fn autonomy_permits(
    schedule_subject: &Value,
    staleness_epochs: i64,
    action: &PhysicalAction,
    hold_last: bool,
) -> bool {
    crate::nesting::deep_guard!(false; schedule_subject);
    match select_envelope(schedule_subject, staleness_epochs, hold_last) {
        Some(scope) => check_physical_action(&scope, action).ok,
        None => false,
    }
}
#[allow(clippy::too_many_arguments)]
pub fn build_integrity_risk_attestation(
    signer_seed: &[u8],
    signer_did: &str,
    cumulative_risk: f64,
    epoch: i64,
    nonce: &str,
    metrics: Option<&Value>,
    prev_hash: Option<&str>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); metrics);
    if !(cumulative_risk.is_finite() && cumulative_risk >= 0.0) {
        return Err(CoreError::Json(
            "cumulative_risk must be finite and non-negative".into(),
        ));
    }
    check_epoch_nonce(epoch, nonce)?;
    let mut subject = Map::new();
    subject.insert("id".into(), json!(signer_did));
    subject.insert("cumulativeRisk".into(), json!(cumulative_risk));
    subject.insert("epoch".into(), json!(epoch));
    subject.insert("nonce".into(), json!(nonce));
    if let Some(m) = metrics {
        subject.insert("metrics".into(), m.clone());
    }
    if let Some(p) = prev_hash {
        subject.insert("prevHash".into(), json!(p));
    }
    sign_subject(
        signer_seed,
        signer_did,
        INTEGRITY_RISK_TYPE,
        subject,
        created,
    )
}

/// Multibase SHA-256 of the JCS form of a signed integrity attestation (the
/// `prevHash` link).
pub fn integrity_attestation_hash(attestation: &Value) -> String {
    mb64(&Sha256::digest(crate::jcs::canonicalize(attestation)))
}
/// Verify an integrity-risk attestation with the same binding, epoch and
/// nonce rules as [`verify_time_quality_attestation`]; the risk must be finite
/// and non-negative.
pub fn verify_integrity_risk_attestation(
    attestation: &Value,
    keys: Keys<'_>,
    replay: &mut Replay<'_>,
    expected_subject: Option<&str>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestation);
    let subject = match verify_node_attestation(
        attestation,
        keys,
        INTEGRITY_RISK_TYPE,
        replay,
        expected_subject,
        now_iso,
    )? {
        Some(s) if rv::finite_number(s.get("cumulativeRisk")).is_some_and(|n| n >= 0.0) => s,
        _ => return Ok(None),
    };
    replay.remember(&subject);
    Ok(Some(subject))
}

/// Verify an ordered history of integrity attestations from one node: every
/// link verifies, is about `expected_subject` (its issuer), carries a strictly
/// increasing epoch and a non-decreasing cumulative risk, and each link after
/// the first names the previous one by [`integrity_attestation_hash`] as its
/// `prevHash`. The newest link meets the epoch-gap rule. Returns the latest
/// subject on success.
pub fn verify_integrity_chain(
    attestations: &[Value],
    keys: Keys<'_>,
    verifier_epoch: i64,
    expected_subject: &str,
    tier: &str,
    max_epoch_gap: Option<i64>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestations);
    verify_integrity_chain_since(
        attestations,
        keys,
        verifier_epoch,
        expected_subject,
        tier,
        max_epoch_gap,
        None,
        None,
        now_iso,
    )
}

/// [`verify_integrity_chain`] against what the verifier remembers of this
/// node. A chain alone cannot show it is the whole history (a fresh one-link
/// chain with zero risk would pass), so `prior_head` (the
/// [`integrity_attestation_hash`] of the last link the verifier accepted)
/// makes the chain start at that link, and `seen_epoch` (its epoch) refuses
/// any link older than it.
#[allow(clippy::too_many_arguments)]
pub fn verify_integrity_chain_since(
    attestations: &[Value],
    keys: Keys<'_>,
    verifier_epoch: i64,
    expected_subject: &str,
    tier: &str,
    max_epoch_gap: Option<i64>,
    prior_head: Option<&str>,
    seen_epoch: Option<i64>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestations);
    if attestations.is_empty() {
        return Ok(None);
    }
    if let Some(head) = prior_head {
        if head.is_empty() || integrity_attestation_hash(&attestations[0]) != head {
            return Ok(None);
        }
    }
    if seen_epoch.is_some_and(|e| e < 0) {
        return Ok(None);
    }
    let keys = rv::pin_if_keyless(keys, Some(expected_subject));
    let mut prev: Option<(&Value, Value)> = None;
    for (i, att) in attestations.iter().enumerate() {
        let v = match bound_typed(att, keys, INTEGRITY_RISK_TYPE, now_iso)? {
            Some(v) => v,
            None => return Ok(None),
        };
        let s = v.subject;
        if s.get("id").and_then(|x| x.as_str()) != Some(expected_subject)
            || v.issuer != expected_subject
        {
            return Ok(None);
        }
        let risk = match rv::finite_number(s.get("cumulativeRisk")) {
            Some(r) if r >= 0.0 => r,
            _ => return Ok(None),
        };
        let epoch = match rv::strict_int(s.get("epoch")) {
            Some(e) if e >= 0 => e,
            _ => return Ok(None),
        };
        if seen_epoch.is_some_and(|seen| epoch < seen) {
            return Ok(None);
        }
        if let Some((p_att, p_sub)) = &prev {
            let p_epoch = rv::strict_int(p_sub.get("epoch")).unwrap_or(i64::MAX);
            let p_risk = rv::finite_number(p_sub.get("cumulativeRisk")).unwrap_or(f64::INFINITY);
            if epoch <= p_epoch || risk < p_risk {
                return Ok(None);
            }
            if s.get("prevHash").and_then(|x| x.as_str())
                != Some(integrity_attestation_hash(p_att).as_str())
            {
                return Ok(None);
            }
        }
        if i + 1 == attestations.len()
            && !epoch_acceptable(s.get("epoch"), verifier_epoch, tier, max_epoch_gap, None)?
        {
            return Ok(None);
        }
        prev = Some((att, s));
    }
    Ok(prev.map(|(_, s)| s))
}
/// Deterministic risk-to-authority mapping (defaults: narrow 0.3, suspect 0.7).
pub fn integrity_authority_level(
    cumulative_risk: f64,
    narrow_threshold: f64,
    suspect_threshold: f64,
) -> &'static str {
    if !(cumulative_risk.is_finite() && cumulative_risk >= 0.0)
        || cumulative_risk >= suspect_threshold
    {
        INTEGRITY_SUSPECT
    } else if cumulative_risk >= narrow_threshold {
        INTEGRITY_NARROWED
    } else {
        INTEGRITY_FULL
    }
}
// ===========================================================================
// PAD-122/123: perception consensus + mutual-attestation mesh
// ===========================================================================

pub const PERCEPTION_CLAIM_TYPE: &str = "SharedPerceptionClaim";
pub const INTERACTION_ATTESTATION_TYPE: &str = "InteractionAttestation";

pub fn build_perception_claim(
    signer_seed: &[u8],
    signer_did: &str,
    scene_nonce: &str,
    feature: &str,
    value: &Value,
    epoch: i64,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
    if scene_nonce.is_empty() || feature.is_empty() {
        return Err(CoreError::Json("scene_nonce and feature required".into()));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(signer_did));
    subject.insert("sceneNonce".into(), json!(scene_nonce));
    subject.insert("feature".into(), json!(feature));
    subject.insert("value".into(), value.clone());
    subject.insert("epoch".into(), json!(epoch));
    sign_subject(
        signer_seed,
        signer_did,
        PERCEPTION_CLAIM_TYPE,
        subject,
        created,
    )
}

pub fn verify_perception_claim(
    claim: &Value,
    keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); claim);
    bound_role(claim, keys, PERCEPTION_CLAIM_TYPE, now_iso, "id")
}
fn value_distance(a: &Value, b: &Value) -> Option<f64> {
    if let (Some(x), Some(y)) = (rv::finite_number(Some(a)), rv::finite_number(Some(b))) {
        return Some((x - y).abs());
    }
    if let (Some(x), Some(y)) = (a.as_array(), b.as_array()) {
        if x.len() == y.len() {
            if x.is_empty() {
                return None;
            }
            let mut sum = 0.0;
            for i in 0..x.len() {
                let xi = rv::finite_number(Some(&x[i]))?;
                let yi = rv::finite_number(Some(&y[i]))?;
                sum += crate::float::powi(xi - yi, 2);
            }
            let d = crate::float::sqrt(sum);
            return if d.is_finite() { Some(d) } else { None };
        }
    }
    None
}
/// Cross-check signed perception claims of one shared feature.
///
/// `verified` holds `(issuer, subject)` pairs (type `SharedPerceptionClaim`). A
/// claim counts for its verified issuer only, and only when its subject `id`
/// is that issuer. All claims must be for the same scene and feature
/// (`scene_nonce` / `feature` when given, else the first claim's). A node that
/// signed two different values is flagged (equivocation). A node is
/// corroborated when at least `threshold` OTHER non-equivocating signers agree
/// within `tolerance`. Returns `(corroborated, flagged)`, each sorted.
pub fn cross_check_perception(
    verified: &[VerifiedPair],
    tolerance: f64,
    threshold: usize,
    scene_nonce: Option<&str>,
    feature: Option<&str>,
) -> Result<(Vec<String>, Vec<String>)> {
    if threshold == 0 {
        return Err(CoreError::Json(
            "threshold must be a positive integer".into(),
        ));
    }
    if !tolerance.is_finite() || tolerance < 0.0 {
        return Err(CoreError::Json(
            "tolerance must be a finite non-negative number".into(),
        ));
    }
    if scene_nonce.is_some_and(|x| x.is_empty()) || feature.is_some_and(|x| x.is_empty()) {
        return Err(CoreError::Json(
            "scene_nonce and feature must be non-empty strings".into(),
        ));
    }
    let mut scene: Option<Option<Value>> = scene_nonce.map(|n| Some(json!(n)));
    let mut feat: Option<Option<Value>> = feature.map(|f| Some(json!(f)));
    let mut by_node: alloc::collections::BTreeMap<&str, &Value> =
        alloc::collections::BTreeMap::new();
    let mut equivocating: HashSet<&str> = HashSet::new();
    for (issuer, s) in rv::iter_pairs(verified) {
        if s.get("id").and_then(|v| v.as_str()) != Some(issuer) {
            continue;
        }
        // A claim with no scene or feature (null, missing, not a non-empty
        // string) never takes part.
        let nonempty = |k: &str| {
            s.get(k)
                .and_then(|v| v.as_str())
                .is_some_and(|x| !x.is_empty())
        };
        if !nonempty("sceneNonce") || !nonempty("feature") {
            continue;
        }
        let sn = s.get("sceneNonce").cloned();
        let ft = s.get("feature").cloned();
        if scene.is_none() {
            scene = Some(sn.clone());
        }
        if feat.is_none() {
            feat = Some(ft.clone());
        }
        if scene.as_ref() != Some(&sn) || feat.as_ref() != Some(&ft) {
            continue;
        }
        match by_node.get(issuer) {
            Some(prior) if prior.get("value") != s.get("value") => {
                equivocating.insert(issuer);
            }
            Some(_) => {}
            None => {
                by_node.insert(issuer, s);
            }
        }
    }
    let null = Value::Null;
    let mut corroborated = Vec::new();
    let mut flagged = Vec::new();
    for (did, s) in &by_node {
        if equivocating.contains(did) {
            flagged.push(did.to_string());
            continue;
        }
        let mut agree = 0usize;
        for (other, o) in &by_node {
            if other == did || equivocating.contains(other) {
                continue;
            }
            let a = s.get("value").unwrap_or(&null);
            let b = o.get("value").unwrap_or(&null);
            if value_distance(a, b).is_some_and(|d| d <= tolerance) {
                agree += 1;
            }
        }
        if agree >= threshold {
            corroborated.push(did.to_string());
        } else {
            flagged.push(did.to_string());
        }
    }
    corroborated.sort();
    flagged.sort();
    Ok((corroborated, flagged))
}

pub fn build_interaction_attestation(
    signer_seed: &[u8],
    signer_did: &str,
    peer_did: &str,
    outcome: &str,
    epoch: i64,
    created: &str,
) -> Result<Value> {
    if peer_did.is_empty() {
        return Err(CoreError::Json("peer_did required".into()));
    }
    let mut subject = Map::new();
    subject.insert("id".into(), json!(peer_did));
    subject.insert("attestor".into(), json!(signer_did));
    subject.insert("outcome".into(), json!(outcome));
    subject.insert("epoch".into(), json!(epoch));
    sign_subject(
        signer_seed,
        signer_did,
        INTERACTION_ATTESTATION_TYPE,
        subject,
        created,
    )
}

pub fn verify_interaction_attestation(
    attestation: &Value,
    attestor_keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); attestation);
    bound_role(
        attestation,
        attestor_keys,
        INTERACTION_ATTESTATION_TYPE,
        now_iso,
        "attestor",
    )
}
/// A node's cluster standing: the decay-weighted sum of the freshest positive
/// interaction attestation from each DISTINCT neighbor. `verified` holds
/// `(issuer, subject)` pairs (type `InteractionAttestation`); an attestation
/// counts only when its signer is in `member_dids`, names itself as
/// `attestor`, and is not the node itself (no self-attestation). The weights
/// are added in issuer order, so the sum has the same bits on every run and
/// every machine.
pub fn node_standing(
    verified: &[VerifiedPair],
    node_did: &str,
    current_epoch: i64,
    half_life_epochs: f64,
    member_dids: &HashSet<String>,
    positive_outcomes: &[&str],
) -> f64 {
    let mut freshest: crate::collections::HashMap<&str, i64> = crate::collections::HashMap::new();
    for (issuer, s) in rv::iter_pairs(verified) {
        if s.get("id").and_then(|v| v.as_str()) != Some(node_did) || issuer == node_did {
            continue;
        }
        if s.get("attestor").and_then(|v| v.as_str()) != Some(issuer)
            || !member_dids.contains(issuer)
        {
            continue;
        }
        let outcome = s.get("outcome").and_then(|v| v.as_str()).unwrap_or("");
        if !positive_outcomes.contains(&outcome) {
            continue;
        }
        let e = match rv::strict_int(s.get("epoch")) {
            Some(e) if e <= current_epoch => e,
            _ => continue,
        };
        freshest
            .entry(issuer)
            .and_modify(|cur| {
                if e > *cur {
                    *cur = e;
                }
            })
            .or_insert(e);
    }
    // A hash map hands its entries out in a different order on each run,
    // and floating-point sums depend on the order.
    let mut ages: Vec<(&str, i64)> = freshest.into_iter().collect();
    ages.sort_unstable();
    let mut total = 0.0;
    for (_, e) in ages {
        if let Ok(w) = decay_weight(current_epoch - e, half_life_epochs, "exponential") {
            total += w;
        }
    }
    total
}

// ===========================================================================
// PAD-124: DTN Bundle Protocol custody binding
// ===========================================================================

pub const BUNDLE_CREDENTIAL_TYPE: &str = "BundleTrustCredential";
pub const CUSTODY_TRANSFER_TYPE: &str = "BundleCustodyTransfer";

#[allow(clippy::too_many_arguments)]
pub fn bind_credential_to_bundle(
    originator_seed: &[u8],
    originator_did: &str,
    bundle_id: &str,
    payload_hash: &str,
    intent: &Value,
    epoch: i64,
    nonce: &str,
    valid_window: Option<(&str, &str)>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent);
    if bundle_id.is_empty() || payload_hash.is_empty() {
        return Err(CoreError::Json(
            "bundle_id and payload_hash required".into(),
        ));
    }
    check_epoch_nonce(epoch, nonce)?;
    let mut subject = Map::new();
    subject.insert("id".into(), json!(bundle_id));
    subject.insert("originator".into(), json!(originator_did));
    subject.insert("payloadHash".into(), json!(payload_hash));
    subject.insert("intent".into(), intent.clone());
    subject.insert("epoch".into(), json!(epoch));
    subject.insert("nonce".into(), json!(nonce));
    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert(
        "type".into(),
        json!(["VerifiableCredential", BUNDLE_CREDENTIAL_TYPE]),
    );
    cred.insert("issuer".into(), json!(originator_did));
    if let Some((from, until)) = valid_window {
        cred.insert("validFrom".into(), json!(from));
        cred.insert("validUntil".into(), json!(until));
    }
    cred.insert("credentialSubject".into(), Value::Object(subject));
    let opts = BuildProofOptions::new(vm(originator_did), created);
    data_integrity::sign(&Value::Object(cred), originator_seed, &opts)
}
/// Verify a bundle's trust binding on arrival: the originator's proof bound
/// to the issuer named as `originator`, any window at `now_iso`, the bound
/// payload hash, and the [`Replay`] epoch rule (pass the routine tier for slow
/// bundles) and nonce rule (the nonce is remembered on success).
pub fn verify_bundle_trust(
    bundle_credential: &Value,
    originator_keys: Keys<'_>,
    payload_hash: &str,
    replay: &mut Replay<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); bundle_credential);
    let subject = match bound_role(
        bundle_credential,
        originator_keys,
        BUNDLE_CREDENTIAL_TYPE,
        now_iso,
        "originator",
    )? {
        Some(s) => s,
        None => return Ok(None),
    };
    if subject.get("payloadHash").and_then(|v| v.as_str()) != Some(payload_hash) {
        return Ok(None);
    }
    if !replay.nonce_ok(subject.get("nonce"))? || !replay.epoch_ok(subject.get("epoch"))? {
        return Ok(None);
    }
    replay.remember(&subject);
    Ok(Some(subject))
}
pub fn build_custody_transfer(
    relay_seed: &[u8],
    relay_did: &str,
    bundle_id: &str,
    previous_custodian: Option<&str>,
    epoch: i64,
    created: &str,
) -> Result<Value> {
    let mut subject = Map::new();
    subject.insert("id".into(), json!(bundle_id));
    subject.insert("custodian".into(), json!(relay_did));
    subject.insert(
        "previousCustodian".into(),
        match previous_custodian {
            Some(p) => json!(p),
            None => Value::Null,
        },
    );
    subject.insert("epoch".into(), json!(epoch));
    sign_subject(
        relay_seed,
        relay_did,
        CUSTODY_TRANSFER_TYPE,
        subject,
        created,
    )
}

pub fn verify_custody_transfer(
    transfer: &Value,
    custodian_keys: Keys<'_>,
    now_iso: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); transfer);
    bound_role(
        transfer,
        custodian_keys,
        CUSTODY_TRANSFER_TYPE,
        now_iso,
        "custodian",
    )
}
/// Confirm verified custody transfers form an unbroken chain for `bundle_id`.
/// `verified` holds `(issuer, subject)` pairs in chain order. Every link must be
/// signed by the custodian it names; the first `previousCustodian` is the
/// originator, each later one the prior custodian, and epochs strictly
/// increase.
pub fn custody_chain_ok(verified: &[VerifiedPair], bundle_id: &str, originator: &str) -> bool {
    let chain: Vec<(&str, &Value)> = rv::iter_pairs(verified)
        .filter(|(_, s)| s.get("id").and_then(|v| v.as_str()) == Some(bundle_id))
        .collect();
    if chain.is_empty() {
        return false;
    }
    let mut expected_prev = originator.to_string();
    let mut last_epoch: Option<i64> = None;
    for (issuer, s) in chain {
        if s.get("custodian").and_then(|v| v.as_str()) != Some(issuer) {
            return false;
        }
        match rv::strict_int(s.get("epoch")) {
            Some(e) if last_epoch.is_none_or(|l| e > l) => last_epoch = Some(e),
            _ => return false,
        }
        if s.get("previousCustodian").and_then(|v| v.as_str()) != Some(expected_prev.as_str()) {
            return false;
        }
        expected_prev = issuer.to_string();
    }
    true
}

// ---------------------------------------------------------------------------
// Shared helpers for the build/verify pattern above.
// ---------------------------------------------------------------------------

fn sign_subject(
    seed: &[u8],
    issuer_did: &str,
    cred_type: &str,
    subject: Map<String, Value>,
    created: &str,
) -> Result<Value> {
    let mut cred = Map::new();
    cred.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    cred.insert("type".into(), json!(["VerifiableCredential", cred_type]));
    cred.insert("issuer".into(), json!(issuer_did));
    cred.insert("credentialSubject".into(), Value::Object(subject));
    let opts = BuildProofOptions::new(vm(issuer_did), created);
    data_integrity::sign(&Value::Object(cred), seed, &opts)
}

/// Verify a DTN credential through the shared issuer-binding helper with an
/// optional window (each present bound enforced) at `now_iso`.
fn bound_typed_window(
    credential: &Value,
    keys: Keys<'_>,
    cred_type: &str,
    now_iso: &str,
    window: Window,
) -> Result<Option<rv::Verified>> {
    let now = rv::require_now(now_iso)?;
    Ok(rv::verify_robotics_credential(
        credential,
        keys,
        Some(cred_type),
        now,
        VerifyOptions::window(window),
    )
    .ok())
}

fn bound_typed(
    credential: &Value,
    keys: Keys<'_>,
    cred_type: &str,
    now_iso: &str,
) -> Result<Option<rv::Verified>> {
    let now = rv::require_now(now_iso)?;
    Ok(rv::verify_robotics_credential(
        credential,
        keys,
        Some(cred_type),
        now,
        VerifyOptions::window(Window::IfPresent),
    )
    .ok())
}

/// [`bound_typed`], and the subject's `role` field must name the issuer.
fn bound_role(
    credential: &Value,
    keys: Keys<'_>,
    cred_type: &str,
    now_iso: &str,
    role: &str,
) -> Result<Option<Value>> {
    Ok(match bound_typed(credential, keys, cred_type, now_iso)? {
        Some(v) if v.subject.get(role).and_then(|x| x.as_str()) == Some(v.issuer.as_str()) => {
            Some(v.subject)
        }
        _ => None,
    })
}

/// [`bound_typed`], returning the subject.
fn bound_subject(
    credential: &Value,
    keys: Keys<'_>,
    cred_type: &str,
    now_iso: &str,
) -> Result<Option<Value>> {
    Ok(bound_typed(credential, keys, cred_type, now_iso)?.map(|v| v.subject))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Ed25519KeyPair;

    std::thread_local! {
        /// How many default tables the no_std build has made on this thread.
        #[allow(dead_code)]
        pub(super) static DEFAULT_TABLES_BUILT: core::cell::Cell<usize> =
            const { core::cell::Cell::new(0) };
    }

    /// Each root, proof and proof check builds the default table once, not
    /// once per tree node (that made a 500-id root take seconds).
    #[test]
    #[cfg_attr(feature = "std", ignore = "the std build keeps one table per process")]
    fn no_std_builds_the_default_table_once_per_call() {
        let built = || DEFAULT_TABLES_BUILT.with(|n| n.get());
        let mut smt = SparseMerkleTree::new();
        for i in 0..64 {
            smt.revoke(&format!("urn:x:{i}"));
        }
        let before = built();
        let root = smt.root();
        assert_eq!(built() - before, 1);
        let proof = smt.non_revocation_proof("urn:y");
        assert_eq!(built() - before, 2);
        assert!(verify_non_revocation_proof("urn:y", &proof, &root));
        assert_eq!(built() - before, 3);
    }

    /// Checking a non-revocation proof keeps its 8 KiB tables off the stack,
    /// so it runs on a small thread stack in both builds.
    #[test]
    fn non_revocation_check_runs_on_a_small_stack() {
        let mut smt = SparseMerkleTree::new();
        for i in 0..16 {
            smt.revoke(&format!("urn:x:{i}"));
        }
        let proof = smt.non_revocation_proof("urn:y");
        let root = smt.root();
        let ok = std::thread::Builder::new()
            .stack_size(SMALL_STACK)
            .spawn(move || verify_non_revocation_proof("urn:y", &proof, &root))
            .unwrap()
            .join()
            .unwrap();
        assert!(ok);
    }

    /// The recursive build the tree used before, kept here as the reference.
    fn smt_node_recursive(level: usize, keys: &[[u8; 32]], defaults: &DefaultTable) -> [u8; 32] {
        if keys.is_empty() {
            return defaults[level];
        }
        if level == SMT_DEPTH {
            return revoked_leaf();
        }
        let (left, right): (Vec<_>, Vec<_>) = keys.iter().partition(|k| smt_bit(k, level) == 0);
        sha256(&[
            &smt_node_recursive(level + 1, &left, defaults),
            &smt_node_recursive(level + 1, &right, defaults),
        ])
    }

    /// The non-revocation proof as the recursive build made it.
    fn proof_recursive(smt: &SparseMerkleTree, credential_id: &str) -> Value {
        let key = smt_key(credential_id);
        let mut keys: Vec<[u8; 32]> = smt.revoked.iter().copied().collect();
        let mut bitmap = [0u8; SMT_DEPTH / 8];
        let mut siblings: Vec<String> = Vec::new();
        #[allow(clippy::needless_borrow)]
        let defaults: &DefaultTable = &defaults();
        for level in 0..SMT_DEPTH {
            let (left, right): (Vec<_>, Vec<_>) = keys.iter().partition(|k| smt_bit(k, level) == 0);
            let (sib, next) = if smt_bit(&key, level) == 0 {
                (smt_node_recursive(level + 1, &right, defaults), left)
            } else {
                (smt_node_recursive(level + 1, &left, defaults), right)
            };
            keys = next;
            if sib != defaults[level + 1] {
                bitmap[level >> 3] |= 1 << (7 - (level & 7));
                siblings.push(mb64(&sib));
            }
        }
        json!({"bitmap": mb64(&bitmap), "siblings": siblings})
    }

    /// The tree is built without recursion and gives the same roots and
    /// proofs, byte for byte, as the recursive build, for empty, one-key and
    /// larger revocation sets, including proofs for revoked ids.
    #[test]
    fn iterative_tree_matches_the_recursive_build() {
        for n in [0usize, 1, 2, 3, 7, 33, 200] {
            let mut smt = SparseMerkleTree::new();
            for i in 0..n {
                smt.revoke(&format!("urn:x:{i}"));
            }
            let keys: Vec<[u8; 32]> = smt.revoked.iter().copied().collect();
            #[allow(clippy::needless_borrow)]
            let table: &DefaultTable = &defaults();
            let want = smt_node_recursive(0, &keys, table);
            assert_eq!(smt.root(), want, "{n} keys");
            for id in ["urn:y", "urn:x:0", "urn:x:5", "urn:z:123"] {
                assert_eq!(
                    smt.non_revocation_proof(id),
                    proof_recursive(&smt, id),
                    "{n} keys, {id}"
                );
            }
            if n > 0 {
                let proof = smt.non_revocation_proof("urn:y");
                assert!(verify_non_revocation_proof("urn:y", &proof, &want));
            }
        }
    }

    /// The thread stack for [`non_revocation_check_runs_on_a_small_stack`].
    const SMALL_STACK: usize = 16 * 1024;
    #[allow(unused_imports)]
    use crate::robotics_verify::test_keys::{any_did, kd, TNOW};
    #[allow(unused_imports)]
    use crate::robotics_verify::Keys;

    #[test]
    fn validity_root_matches_python_and_witness_round_trips() {
        let ids: Vec<String> = (0..9).map(|i| format!("urn:cred:{i}")).collect();
        let seed = [9u8; 32];
        let kp = Ed25519KeyPair::from_seed_slice(&seed).unwrap();
        let did = "did:web:authority.example.com";
        let root = build_validity_root(&seed, did, &ids, 40, "2026-01-01T00:00:00Z").unwrap();
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/robotics/parity_vector.json");
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let py = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["kind"] == "validity_witness")
            .unwrap();
        assert_eq!(
            root["credentialSubject"]["validSetRoot"],
            py["signedRoot"]["credentialSubject"]["validSetRoot"]
        );
        let w = build_validity_witness(&ids, "urn:cred:3").unwrap();
        assert_eq!(w, py["witness"]);
        let pk = kp.public_key().to_vec();
        let keys = Keys::One(did, &pk);
        let got = verify_validity_witness(
            &w,
            &root,
            keys,
            "urn:cred:3",
            40,
            "critical",
            None,
            None,
            TNOW,
        )
        .unwrap();
        assert_eq!(got, (true, Some(40)));
        let got = verify_validity_witness(
            &w,
            &root,
            keys,
            "urn:cred:4",
            40,
            "critical",
            None,
            None,
            TNOW,
        )
        .unwrap();
        assert_eq!(got, (false, None));
        for n in [1usize, 5, 8] {
            let wn = build_validity_witness(&ids, &format!("urn:cred:{n}")).unwrap();
            assert!(
                verify_validity_witness(
                    &wn,
                    &root,
                    keys,
                    &format!("urn:cred:{n}"),
                    40,
                    "critical",
                    None,
                    None,
                    TNOW
                )
                .unwrap()
                .0
            );
        }
    }

    fn identity(seed: &[u8]) -> (Vec<u8>, String) {
        let kp = Ed25519KeyPair::from_seed_slice(seed).unwrap();
        let pk = kp.public_key().to_vec();
        let did = crate::keys::ed25519_to_did_key(&pk).unwrap();
        (pk, did)
    }

    #[test]
    fn freshness_gate_tiers_and_fail_closed() {
        let now = "2026-07-19T12:00:00Z";
        let snap =
            json!({"type": ["BitstringStatusListCredential"], "validFrom": "2026-07-19T11:40:00Z"});
        assert!(
            evaluate_freshness(CONSEQUENCE_CRITICAL, Some(&snap), now, None)
                .unwrap()
                .allow
        );
        // 5 days old
        let stale =
            json!({"type": ["BitstringStatusListCredential"], "validFrom": "2026-07-14T12:00:00Z"});
        assert!(
            evaluate_freshness(CONSEQUENCE_ROUTINE, Some(&stale), now, None)
                .unwrap()
                .allow
        );
        assert!(
            !evaluate_freshness(CONSEQUENCE_CRITICAL, Some(&stale), now, None)
                .unwrap()
                .allow
        );
        // absent snapshot
        assert!(
            evaluate_freshness(CONSEQUENCE_ROUTINE, None, now, None)
                .unwrap()
                .allow
        );
        assert!(
            !evaluate_freshness(CONSEQUENCE_SENSITIVE, None, now, None)
                .unwrap()
                .allow
        );
        // unknown tier -> critical
        assert!(
            !evaluate_freshness("wild", Some(&stale), now, None)
                .unwrap()
                .allow
        );
    }

    #[test]
    fn freshness_token_roundtrip_and_gap() {
        let (pk, did) = identity(&[7u8; 32]);
        let tok = build_freshness_token(
            &[7u8; 32],
            &did,
            "did:web:node",
            100,
            "n",
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let ok = |ve: i64, tier: &str, seen: Option<i64>, nonce: &str| {
            let mut r = Replay::expecting(ve, nonce);
            r.tier = tier;
            r.seen_epoch = seen;
            verify_freshness_token(&tok, kd(&tok, &pk), "did:web:node", &mut r, TNOW)
                .unwrap()
                .is_some()
        };
        assert!(ok(100, CONSEQUENCE_CRITICAL, None, "n"));
        // 4 behind: fails critical (gap 1), passes routine (gap 100)
        assert!(!ok(104, CONSEQUENCE_CRITICAL, None, "n"));
        assert!(ok(104, CONSEQUENCE_ROUTINE, None, "n"));
        // rollback and a wrong nonce
        assert!(!ok(100, CONSEQUENCE_CRITICAL, Some(200), "n"));
        assert!(!ok(100, CONSEQUENCE_CRITICAL, None, "other"));
        // a token for another subject is not a bearer pass
        let mut r = Replay::expecting(100, "n");
        assert!(
            verify_freshness_token(&tok, kd(&tok, &pk), "did:web:else", &mut r, TNOW)
                .unwrap()
                .is_none()
        );
        // a seen nonce is refused the second time
        let mut seen = HashSet::new();
        let mut r = Replay::remembering(100, &mut seen);
        assert!(
            verify_freshness_token(&tok, kd(&tok, &pk), "did:web:node", &mut r, TNOW)
                .unwrap()
                .is_some()
        );
        let mut r = Replay::remembering(100, &mut seen);
        assert!(
            verify_freshness_token(&tok, kd(&tok, &pk), "did:web:node", &mut r, TNOW)
                .unwrap()
                .is_none()
        );
        // neither an expected nonce nor a seen set is an error
        let mut r = Replay::expecting(100, "n");
        r.expected_nonce = None;
        assert!(verify_freshness_token(&tok, kd(&tok, &pk), "did:web:node", &mut r, TNOW).is_err());
    }

    #[test]
    fn decay_curve() {
        assert!((decay_weight(0, 10.0, "exponential").unwrap() - 1.0).abs() < 1e-9);
        assert!((decay_weight(10, 10.0, "exponential").unwrap() - 0.5).abs() < 1e-9);
        assert!(!decay_permits(10, 10.0, CONSEQUENCE_CRITICAL, "exponential", None).unwrap());
        assert!(decay_permits(10, 10.0, CONSEQUENCE_ROUTINE, "exponential", None).unwrap());
    }

    #[test]
    fn presence_roundtrip_and_replay_rejection() {
        let (pk, did) = identity(&[9u8; 32]);
        let att = build_presence_attestation(
            &[9u8; 32],
            &did,
            "did:web:peer",
            "n1",
            [100.0, 0.0, 0.0],
            100.4,
            1.0,
            None,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_presence_attestation(
            &att,
            kd(&att, &pk),
            [0.0, 0.0, 0.0],
            DEFAULT_MAX_TOLERANCE_M,
            &mut Replay::expecting(0, "n1"),
            TNOW
        )
        .unwrap()
        .is_some());
        // imposter: measured range inconsistent with the claimed position
        let spoof = build_presence_attestation(
            &[9u8; 32],
            &did,
            "did:web:peer",
            "n",
            [100.0, 0.0, 0.0],
            480.0,
            1.0,
            None,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_presence_attestation(
            &spoof,
            kd(&spoof, &pk),
            [0.0, 0.0, 0.0],
            DEFAULT_MAX_TOLERANCE_M,
            &mut Replay::expecting(0, "n"),
            TNOW
        )
        .unwrap()
        .is_none());
        // A signed tolerance wider than the verifier's limit is clamped.
        let wide = build_presence_attestation(
            &[9u8; 32],
            &did,
            "did:web:peer",
            "n2",
            [100.0, 0.0, 0.0],
            120.0,
            50.0,
            None,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_presence_attestation(
            &wide,
            kd(&wide, &pk),
            [0.0, 0.0, 0.0],
            DEFAULT_MAX_TOLERANCE_M,
            &mut Replay::expecting(0, "n2"),
            TNOW
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn geoscope_regions_and_grant() {
        let (pk, did) = identity(&[11u8; 32]);
        let region = json!({"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 50.0});
        let grant = build_geoscoped_grant(
            &[11u8; 32],
            &did,
            "did:web:rover",
            "g1",
            &region,
            None,
            None,
            "2025-12-31T12:00:00Z",
            "2026-01-02T00:00:00Z",
        )
        .unwrap();
        let sub = verify_geoscoped_grant(&grant, kd(&grant, &pk), None, TNOW)
            .unwrap()
            .unwrap();
        assert!(geoscope_permits(&sub, [10.0, 10.0, 0.0]));
        assert!(!geoscope_permits(&sub, [40.0, 40.0, 0.0]));
        // attenuation
        let parent = json!({"type": "sphere", "centerM": [0.0, 0.0, 0.0], "radiusM": 100.0});
        let inside = json!({"type": "sphere", "centerM": [10.0, 0.0, 0.0], "radiusM": 20.0});
        let outside = json!({"type": "sphere", "centerM": [90.0, 0.0, 0.0], "radiusM": 20.0});
        assert!(region_attenuates(&parent, &inside).unwrap());
        assert!(!region_attenuates(&parent, &outside).unwrap());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs transcendental math (std)")]
    fn two_body_circular_orbit() {
        let radius = 7.0e6;
        let v = (MU_EARTH / radius).sqrt();
        let period = 2.0 * core::f64::consts::PI * (radius.powi(3) / MU_EARTH).sqrt();
        let (r, _) =
            propagate_two_body([radius, 0.0, 0.0], [0.0, v, 0.0], period / 4.0, MU_EARTH).unwrap();
        // quarter period: +x rotates to +y, radius conserved
        assert!((norm(r) - radius).abs() / radius < 1e-6);
        assert!(r[0].abs() < 1.0);
        assert!((r[1] - radius).abs() / radius < 1e-6);
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs transcendental math (std)")]
    fn kinematic_two_body_dispatch() {
        let radius = 7.0e6;
        let v = (MU_EARTH / radius).sqrt();
        let (r_pred, _) =
            propagate_two_body([radius, 0.0, 0.0], [0.0, v, 0.0], 120.0, MU_EARTH).unwrap();
        let env = json!({"model": "two-body", "maxDeltaVMps": 0.5});
        assert!(kinematically_reachable(
            [radius, 0.0, 0.0],
            r_pred,
            120.0,
            &env,
            Some([0.0, v, 0.0]),
            1.0
        )
        .unwrap());
        let off = [r_pred[0], r_pred[1] + 10_000.0, r_pred[2]];
        assert!(!kinematically_reachable(
            [radius, 0.0, 0.0],
            off,
            120.0,
            &env,
            Some([0.0, v, 0.0]),
            0.0
        )
        .unwrap());
    }

    #[test]
    fn location_by_triangulation() {
        let obs: Vec<VerifiedPair> = vec![
            VerifiedPair::for_test(
                "did:web:o1",
                json!({"observer": "did:web:o1", "observerPosition": [0.0, 0.0, 0.0], "measuredRangeM": 100.0}),
            ),
            VerifiedPair::for_test(
                "did:web:o2",
                json!({"observer": "did:web:o2", "observerPosition": [200.0, 0.0, 0.0], "measuredRangeM": 100.0}),
            ),
            VerifiedPair::for_test(
                "did:web:o3",
                json!({"observer": "did:web:o3", "observerPosition": [0.0, 200.0, 0.0], "measuredRangeM": 100.0}),
            ),
        ];
        assert_eq!(
            count_consistent(&obs, [100.0, 0.0, 0.0], 2.0, None).unwrap(),
            2
        );
        assert!(location_confirmed(&obs, [100.0, 0.0, 0.0], 2.0, 2, None).unwrap());
        assert!(!location_confirmed(&obs, [100.0, 0.0, 0.0], 2.0, 3, None).unwrap());
        // One observer counts once, however many observations it signs, and an
        // observation naming another observer counts for nobody.
        let sybil: Vec<VerifiedPair> = vec![
            VerifiedPair::for_test(
                "did:web:o1",
                json!({"observer": "did:web:o1", "observerPosition": [0.0, 0.0, 0.0], "measuredRangeM": 100.0}),
            ),
            VerifiedPair::for_test(
                "did:web:o1",
                json!({"observer": "did:web:o1", "observerPosition": [200.0, 0.0, 0.0], "measuredRangeM": 100.0}),
            ),
            VerifiedPair::for_test(
                "did:web:o1",
                json!({"observer": "did:web:o2", "observerPosition": [200.0, 0.0, 0.0], "measuredRangeM": 100.0}),
            ),
        ];
        assert_eq!(
            count_consistent(&sybil, [100.0, 0.0, 0.0], 2.0, None).unwrap(),
            1
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs transcendental math (std)")]
    fn beam_presence_roundtrip() {
        let (pk, did) = identity(&[13u8; 32]);
        let bw = 10.0_f64.to_radians();
        let att = build_beam_presence(
            &[13u8; 32],
            &did,
            "did:web:peer",
            "n",
            [1.0, 0.0, 0.0],
            bw,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_beam_presence(
            &att,
            kd(&att, &pk),
            [1.0, 0.02, 0.0],
            DEFAULT_MAX_BEAMWIDTH_RAD,
            &mut Replay::expecting(0, "n"),
            TNOW
        )
        .unwrap()
        .is_some());
        assert!(verify_beam_presence(
            &att,
            kd(&att, &pk),
            [0.0, 1.0, 0.0],
            DEFAULT_MAX_BEAMWIDTH_RAD,
            &mut Replay::expecting(0, "n"),
            TNOW
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn dead_man_revocation_fires() {
        let (pk, did) = identity(&[15u8; 32]);
        let cr = build_conditional_revocation(
            &[15u8; 32],
            &did,
            "cred-1",
            "did:web:node",
            100,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let sub = verify_conditional_revocation(&cr, kd(&cr, &pk), TNOW)
            .unwrap()
            .unwrap();
        assert!(!conditional_revocation_active(&sub, 100, None, &[]).unwrap());
        assert!(conditional_revocation_active(&sub, 101, None, &[]).unwrap());
        // Only a renewal the authority signed for the same target cancels it.
        let renewal = build_revocation_renewal(
            &[15u8; 32],
            &did,
            "cred-1",
            "did:web:node",
            100,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let pairs = crate::robotics_verify::collect_verified(
            core::slice::from_ref(&renewal),
            Keys::Bare(&pk),
            REVOCATION_RENEWAL_TYPE,
            crate::robotics_verify::require_now(TNOW).unwrap(),
            Window::IfPresent,
            None,
            None,
        );
        assert!(!conditional_revocation_active(&sub, 101, Some(&did), &pairs).unwrap());
        let forged: Vec<VerifiedPair> = vec![VerifiedPair::for_test(
            "did:web:someone",
            json!({"id": "did:web:node", "targetCredentialId": "cred-1", "renewalEpoch": 100}),
        )];
        assert!(conditional_revocation_active(&sub, 101, Some(&did), &forged).unwrap());
        assert!(conditional_revocation_active(&sub, 101, None, &pairs).is_err());
    }

    #[test]
    fn range_observation_roundtrip() {
        let (pk, did) = identity(&[17u8; 32]);
        let o = build_range_observation(
            &[17u8; 32],
            &did,
            "did:web:t",
            [1.0, 2.0, 3.0],
            10.0,
            "n",
            1,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_range_observation(&o, kd(&o, &pk), TNOW)
            .unwrap()
            .is_some());
    }

    #[test]
    fn accumulator_non_revocation() {
        let mut smt = SparseMerkleTree::new();
        smt.revoke("cred-x");
        smt.revoke("cred-y");
        let root = smt.root();
        assert!(verify_non_revocation_proof(
            "cred-z",
            &smt.non_revocation_proof("cred-z"),
            &root
        ));
        // a revoked credential's proof must NOT verify
        assert!(!verify_non_revocation_proof(
            "cred-x",
            &smt.non_revocation_proof("cred-x"),
            &root
        ));
        // incremental update changes the root
        let mut smt2 = SparseMerkleTree::new();
        smt2.revoke("a");
        let r1 = smt2.root();
        smt2.revoke("z");
        assert_ne!(smt2.root(), r1);
        smt2.unrevoke("z");
        assert!(verify_non_revocation_proof(
            "z",
            &smt2.non_revocation_proof("z"),
            &smt2.root()
        ));
    }

    #[test]
    fn signed_accumulator_root_end_to_end() {
        let (pk, did) = identity(&[19u8; 32]);
        let mut smt = SparseMerkleTree::new();
        smt.revoke("compromised");
        let signed =
            build_revocation_accumulator_root(&[19u8; 32], &did, &smt, 42, "2026-07-19T12:00:00Z")
                .unwrap();
        let proof = smt.non_revocation_proof("good");
        assert_eq!(
            verify_non_revocation(
                "good",
                &proof,
                &signed,
                kd(&signed, &pk),
                42,
                CONSEQUENCE_CRITICAL,
                None,
                None,
                TNOW
            )
            .unwrap(),
            (true, Some(42))
        );
        // too old for the critical gap, and a rollback below a seen epoch
        assert!(
            !verify_non_revocation(
                "good",
                &proof,
                &signed,
                kd(&signed, &pk),
                50,
                CONSEQUENCE_CRITICAL,
                None,
                None,
                TNOW
            )
            .unwrap()
            .0
        );
        assert!(
            !verify_non_revocation(
                "good",
                &proof,
                &signed,
                kd(&signed, &pk),
                42,
                CONSEQUENCE_CRITICAL,
                None,
                Some(43),
                TNOW
            )
            .unwrap()
            .0
        );
        let bad = smt.non_revocation_proof("compromised");
        assert!(
            !verify_non_revocation(
                "compromised",
                &bad,
                &signed,
                kd(&signed, &pk),
                42,
                CONSEQUENCE_CRITICAL,
                None,
                None,
                TNOW
            )
            .unwrap()
            .0
        );
    }

    #[test]
    fn quarantine_and_quorum() {
        let (pk, did) = identity(&[21u8; 32]);
        let d = build_distress_attestation(
            &[21u8; 32],
            &did,
            "did:web:bad",
            "out_of_envelope",
            "frame:abc",
            5,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_distress_attestation(&d, kd(&d, &pk), TNOW)
            .unwrap()
            .is_some());
        let members: HashSet<String> = ["did:web:m0", "did:web:m1", "did:web:m2", "did:web:m3"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let pair = |i: &str, o: &str, e: i64| -> VerifiedPair {
            VerifiedPair::for_test(i, json!({"id": "did:web:bad", "observer": o, "epoch": e}))
        };
        let mut subs = vec![
            pair("did:web:m0", "did:web:m0", 5),
            pair("did:web:m1", "did:web:m1", 5),
            pair("did:web:m1", "did:web:m1", 6),
            pair("did:web:outsider", "did:web:outsider", 5),
            // A signer naming another member as observer counts for nobody.
            pair("did:web:m0", "did:web:m2", 5),
        ];
        let w = (0, 100);
        assert!(!is_quarantined(&subs, "did:web:bad", 3, &members, w, None).unwrap());
        subs.push(pair("did:web:m2", "did:web:m2", 5));
        assert!(is_quarantined(&subs, "did:web:bad", 3, &members, w, None).unwrap());
        // Two members sharing one key count once.
        let shared = Keys::map_of([
            ("did:web:m0", pk.clone()),
            ("did:web:m1", pk.clone()),
            ("did:web:m2", vec![7u8; 32]),
        ]);
        assert!(!is_quarantined(&subs, "did:web:bad", 3, &members, w, Some(&shared)).unwrap());
        assert!(is_quarantined(&subs, "did:web:bad", 0, &members, w, None).is_err());

        // Quorum of orbits: provisioned anchors, domains from the anchor map,
        // strictly newer epoch, no conflicting change, no replay.
        let anchor = |seed: u8| {
            let (k, d) = identity(&[seed; 32]);
            (seed, k, d)
        };
        let (sa, ka, da) = anchor(31);
        let (sb, kb, db) = anchor(32);
        let (sc, kc, dc) = anchor(33);
        let change = json!({"op": "revoke", "did": "did:web:x"});
        let upd = |seed: u8, did: &str, ch: &Value| {
            build_trust_state_update(
                &[seed; 32],
                did,
                "rev",
                ch,
                10,
                "self-declared",
                "2026-07-19T12:00:00Z",
            )
            .unwrap()
        };
        let anchors = vec![
            TrustAnchor {
                did: da.clone(),
                public_key: ka.clone(),
                failure_domain: "orbit-A".into(),
            },
            TrustAnchor {
                did: db.clone(),
                public_key: kb.clone(),
                failure_domain: "orbit-A".into(),
            },
            TrustAnchor {
                did: dc.clone(),
                public_key: kc.clone(),
                failure_domain: "orbit-B".into(),
            },
        ];
        let same_domain = vec![upd(sa, &da, &change), upd(sb, &db, &change)];
        assert!(
            !accept_trust_state_update(&same_domain, &anchors, 9, 2, None, TNOW, None).unwrap()
        );
        let two_domains = vec![upd(sa, &da, &change), upd(sc, &dc, &change)];
        assert!(accept_trust_state_update(&two_domains, &anchors, 9, 2, None, TNOW, None).unwrap());
        assert!(
            !accept_trust_state_update(&two_domains, &anchors, 10, 2, None, TNOW, None).unwrap()
        );
        let conflict = vec![upd(sa, &da, &change), upd(sc, &dc, &json!({"op": "add"}))];
        assert!(!accept_trust_state_update(&conflict, &anchors, 9, 2, None, TNOW, None).unwrap());
        let mut accepted = HashSet::new();
        assert!(accept_trust_state_update(
            &two_domains,
            &anchors,
            9,
            2,
            Some(&mut accepted),
            TNOW,
            None
        )
        .unwrap());
        assert!(!accept_trust_state_update(
            &two_domains,
            &anchors,
            9,
            2,
            Some(&mut accepted),
            TNOW,
            None
        )
        .unwrap());
    }

    #[test]
    fn key_continuity_threshold() {
        let (pk, did) = identity(&[23u8; 32]);
        let m: Vec<(Vec<u8>, String)> = (40u8..43).map(|i| identity(&[i; 32])).collect();
        let members: Vec<String> = m.iter().map(|(_, d)| d.clone()).collect();
        let pre = build_key_continuity_predelegation(
            &[23u8; 32],
            &did,
            "mission-1",
            &members,
            2,
            (10, 30),
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let approve = |i: usize, epoch: i64, supersedes: &str| {
            build_continuity_approval(
                &[40 + i as u8; 32],
                &members[i],
                "reissue-1",
                supersedes,
                epoch,
                "2026-07-19T12:00:00Z",
            )
            .unwrap()
        };
        let keys = Keys::map_of(m.iter().map(|(k, d)| (d.clone(), k.clone())));
        let approvals = vec![approve(0, 20, "mission-1"), approve(1, 20, "mission-1")];
        let original = json!({"id": "mission-1", "type": ["VerifiableCredential", "Mission"],
            "credentialSubject": {"id": "did:web:robot", "tasks": ["a", "b"]}});
        let narrowed = json!({"id": "reissue-1", "type": ["VerifiableCredential", "Mission"],
            "credentialSubject": {"id": "did:web:robot", "tasks": ["a"]}});
        let check = |a: &[Value], sup: &str, ks: &alloc::collections::BTreeMap<String, Vec<u8>>| {
            let mut orig = original.clone();
            orig["id"] = json!(sup);
            verify_key_continuity(
                &pre,
                Keys::Bare(&pk),
                "reissue-1",
                sup,
                a,
                ks,
                &orig,
                &narrowed,
                TNOW,
            )
            .unwrap()
        };
        assert!(check(&approvals, "mission-1", &keys));
        assert!(!check(&approvals[..1], "mission-1", &keys));
        // An approval outside the signed epoch window does not count.
        assert!(!check(
            &[approve(0, 20, "mission-1"), approve(1, 31, "mission-1")],
            "mission-1",
            &keys
        ));
        // The pre-delegation must be for the superseded credential.
        assert!(!check(
            &[approve(0, 20, "mission-2"), approve(1, 20, "mission-2")],
            "mission-2",
            &keys
        ));
        // Members that share one key count once.
        let mut shared = keys.clone();
        shared.insert(members[1].clone(), m[0].0.clone());
        let same_key = vec![approve(0, 20, "mission-1"), approve(0, 20, "mission-1")];
        assert!(!check(&same_key, "mission-1", &shared));
        // A re-issuance that broadens the mission is refused.
        let mut broad = narrowed.clone();
        broad["credentialSubject"]["tasks"] = json!(["a", "z"]);
        assert!(!verify_key_continuity(
            &pre,
            Keys::Bare(&pk),
            "reissue-1",
            "mission-1",
            &approvals,
            &keys,
            &original,
            &broad,
            TNOW
        )
        .unwrap());
    }

    #[test]
    fn edge_trust_gates() {
        let (pk, did) = identity(&[25u8; 32]);
        let good = build_time_quality_attestation(
            &[25u8; 32],
            &did,
            "gnss",
            5.0,
            0.5,
            7,
            "tq-1",
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let sub = verify_time_quality_attestation(
            &good,
            kd(&good, &pk),
            &mut Replay::expecting(7, "tq-1"),
            None,
            TNOW,
        )
        .unwrap()
        .unwrap();
        assert!(time_quality_permits(&sub, CONSEQUENCE_CRITICAL, None));
        let poor = build_time_quality_attestation(
            &[25u8; 32],
            &did,
            "rc",
            1e6,
            120.0,
            7,
            "tq-2",
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let psub = verify_time_quality_attestation(
            &poor,
            kd(&poor, &pk),
            &mut Replay::expecting(7, "tq-2"),
            None,
            TNOW,
        )
        .unwrap()
        .unwrap();
        assert!(!time_quality_permits(&psub, CONSEQUENCE_CRITICAL, None));
        assert!(time_quality_permits(&psub, CONSEQUENCE_ROUTINE, None));
        // integrity levels
        assert_eq!(integrity_authority_level(0.1, 0.3, 0.7), INTEGRITY_FULL);
        assert_eq!(integrity_authority_level(0.4, 0.3, 0.7), INTEGRITY_NARROWED);
        assert_eq!(integrity_authority_level(0.8, 0.3, 0.7), INTEGRITY_SUSPECT);
        // a stale or replayed attestation is refused
        assert!(verify_time_quality_attestation(
            &good,
            kd(&good, &pk),
            &mut Replay::expecting(9, "tq-1"),
            None,
            TNOW
        )
        .unwrap()
        .is_none());
        assert!(verify_time_quality_attestation(
            &good,
            kd(&good, &pk),
            &mut Replay::expecting(7, "other"),
            None,
            TNOW
        )
        .unwrap()
        .is_none());
        assert_eq!(
            integrity_authority_level(f64::NAN, 0.3, 0.7),
            INTEGRITY_SUSPECT
        );
        // a hash-linked integrity history: strictly increasing epochs, rising risk
        let a1 = build_integrity_risk_attestation(
            &[25u8; 32],
            &did,
            0.1,
            5,
            "ir-1",
            None,
            None,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let h1 = integrity_attestation_hash(&a1);
        let a2 = build_integrity_risk_attestation(
            &[25u8; 32],
            &did,
            0.2,
            6,
            "ir-2",
            None,
            Some(&h1),
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_integrity_chain(
            &[a1.clone(), a2.clone()],
            Keys::Bare(&pk),
            6,
            &did,
            CONSEQUENCE_CRITICAL,
            None,
            TNOW
        )
        .unwrap()
        .is_some());
        let falling = build_integrity_risk_attestation(
            &[25u8; 32],
            &did,
            0.05,
            6,
            "ir-3",
            None,
            Some(&h1),
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_integrity_chain(
            &[a1.clone(), falling],
            Keys::Bare(&pk),
            6,
            &did,
            CONSEQUENCE_CRITICAL,
            None,
            TNOW
        )
        .unwrap()
        .is_none());
        let unlinked = build_integrity_risk_attestation(
            &[25u8; 32],
            &did,
            0.3,
            6,
            "ir-4",
            None,
            Some("uWRONG"),
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_integrity_chain(
            &[a1, unlinked],
            Keys::Bare(&pk),
            6,
            &did,
            CONSEQUENCE_CRITICAL,
            None,
            TNOW
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn autonomy_envelope_narrows() {
        let (pk, did) = identity(&[27u8; 32]);
        let steps = json!([
            {"maxStalenessEpochs": 10, "physicalScope": {"maxSpeedMps": 2.0, "allowedZones": ["a", "b"]}},
            {"maxStalenessEpochs": 100, "physicalScope": {"maxSpeedMps": 0.5, "allowedZones": ["a"]}}
        ]);
        let sched = build_autonomy_schedule(
            &[27u8; 32],
            &did,
            "did:web:node",
            &steps,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        let sub = verify_autonomy_schedule(&sched, kd(&sched, &pk), "did:web:node", TNOW)
            .unwrap()
            .unwrap();
        assert_eq!(
            select_envelope(&sub, 5, false)
                .unwrap()
                .get("maxSpeedMps")
                .unwrap()
                .as_f64(),
            Some(2.0)
        );
        assert_eq!(
            select_envelope(&sub, 50, false)
                .unwrap()
                .get("maxSpeedMps")
                .unwrap()
                .as_f64(),
            Some(0.5)
        );
        let action = PhysicalAction {
            force_n: None,
            speed_mps: Some(1.5),
            near_humans: Some(false),
            zone: Some("b".into()),
            time_hm: None,
        };
        assert!(autonomy_permits(&sub, 5, &action, false));
        // past the last step there is no authority unless the caller holds the last
        assert!(select_envelope(&sub, 500, false).is_none());
        assert!(select_envelope(&sub, 500, true).is_some());
        assert!(
            verify_autonomy_schedule(&sched, kd(&sched, &pk), "did:web:other", TNOW)
                .unwrap()
                .is_none()
        );
        assert!(!autonomy_permits(&sub, 50, &action, false));
        // widening schedule rejected
        let bad = json!([
            {"maxStalenessEpochs": 10, "physicalScope": {"maxSpeedMps": 0.5}},
            {"maxStalenessEpochs": 100, "physicalScope": {"maxSpeedMps": 2.0}}
        ]);
        assert!(build_autonomy_schedule(
            &[27u8; 32],
            &did,
            "did:web:node",
            &bad,
            "2026-07-19T12:00:00Z"
        )
        .is_err());
    }

    #[test]
    #[cfg(feature = "std")]
    fn perception_and_mesh() {
        let claim = |i: &str, v: f64| -> VerifiedPair {
            VerifiedPair::for_test(
                i,
                json!({"id": i, "sceneNonce": "s", "feature": "f", "value": v}),
            )
        };
        let subs = vec![
            claim("did:web:a", 10.0),
            claim("did:web:b", 10.2),
            claim("did:web:c", 9.9),
            claim("did:web:liar", 50.0),
        ];
        let (corr, flagged) = cross_check_perception(&subs, 1.0, 2, None, None).unwrap();
        assert!(flagged.contains(&"did:web:liar".to_string()));
        assert_eq!(corr, vec!["did:web:a", "did:web:b", "did:web:c"]);
        // An equivocating signer is flagged and agrees with nobody.
        let mut eq = subs.clone();
        eq.push(claim("did:web:a", 70.0));
        let (corr, flagged) = cross_check_perception(&eq, 1.0, 1, None, None).unwrap();
        assert!(flagged.contains(&"did:web:a".to_string()));
        assert_eq!(corr, vec!["did:web:b", "did:web:c"]);
        // A claim signed for someone else counts for nobody.
        let forged = vec![
            claim("did:web:a", 10.0),
            VerifiedPair::for_test(
                "did:web:a",
                json!({"id": "did:web:b", "sceneNonce": "s", "feature": "f", "value": 10.0}),
            ),
        ];
        let (corr, _) = cross_check_perception(&forged, 1.0, 1, None, None).unwrap();
        assert!(corr.is_empty());
        // node standing
        let att = |i: &str, e: i64| -> VerifiedPair {
            VerifiedPair::for_test(
                i,
                json!({"id": "did:web:n", "attestor": i, "outcome": "ok", "epoch": e}),
            )
        };
        let atts = vec![
            att("did:web:p1", 100),
            att("did:web:p2", 90),
            att("did:web:p1", 80),
            att("did:web:n", 100),
            att("did:web:outsider", 100),
        ];
        let members: HashSet<String> = ["did:web:p1", "did:web:p2", "did:web:n"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let st = node_standing(
            &atts,
            "did:web:n",
            100,
            10.0,
            &members,
            &["ok", "success", "authenticated"],
        );
        assert!((st - 1.5).abs() < 1e-9);
    }

    /// Floating-point sums depend on their order, and a hash map's order
    /// changes from run to run. The standing adds its weights in issuer
    /// order, so it has the same bits however the attestations arrive.
    #[test]
    fn node_standing_has_the_same_bits_in_any_order() {
        let att = |i: &str, e: i64| -> VerifiedPair {
            VerifiedPair::for_test(
                i,
                json!({"id": "did:web:n", "attestor": i, "outcome": "ok", "epoch": e}),
            )
        };
        let names: Vec<String> = (0..24).map(|i| format!("did:web:p{i:02}")).collect();
        let mut atts: Vec<VerifiedPair> = names
            .iter()
            .enumerate()
            .map(|(i, d)| att(d, 1000 - (i as i64 * 37) % 500))
            .collect();
        let members: HashSet<String> = names.iter().cloned().collect();
        let mut want = 0.0;
        for (i, _) in names.iter().enumerate() {
            want += decay_weight((i as i64 * 37) % 500, 33.3, "exponential").unwrap();
        }
        for turn in 0..20 {
            atts.rotate_left(turn % 7 + 1);
            let st = node_standing(&atts, "did:web:n", 1000, 33.3, &members, &["ok"]);
            assert_eq!(st.to_bits(), want.to_bits(), "turn {turn}");
        }
    }

    #[test]
    fn bundle_trust_and_custody() {
        let (pk, did) = identity(&[29u8; 32]);
        let bc = bind_credential_to_bundle(
            &[29u8; 32],
            &did,
            "b-1",
            "sha256:abc",
            &json!({"action": "deliver"}),
            7,
            "bundle-1",
            None,
            "2026-07-19T12:00:00Z",
        )
        .unwrap();
        assert!(verify_bundle_trust(
            &bc,
            kd(&bc, &pk),
            "sha256:abc",
            &mut Replay::expecting(7, "bundle-1"),
            TNOW
        )
        .unwrap()
        .is_some());
        assert!(verify_bundle_trust(
            &bc,
            kd(&bc, &pk),
            "sha256:TAMPER",
            &mut Replay::expecting(7, "bundle-1"),
            TNOW
        )
        .unwrap()
        .is_none());
        let link = |i: &str, c: &str, prev: &str, e: i64| -> VerifiedPair {
            VerifiedPair::for_test(
                i,
                json!({"id": "b-1", "custodian": c, "previousCustodian": prev, "epoch": e}),
            )
        };
        let transfers = vec![
            link("did:web:relay1", "did:web:relay1", &did, 1),
            link("did:web:relay2", "did:web:relay2", "did:web:relay1", 2),
        ];
        assert!(custody_chain_ok(&transfers, "b-1", &did));
        let broken = vec![
            transfers[0].clone(),
            link("did:web:relay2", "did:web:relay2", "did:web:GHOST", 2),
        ];
        assert!(!custody_chain_ok(&broken, "b-1", &did));
        // A relay writing another custodian breaks the chain.
        let forged = vec![
            transfers[0].clone(),
            link("did:web:relay1", "did:web:relay2", "did:web:relay1", 2),
        ];
        assert!(!custody_chain_ok(&forged, "b-1", &did));
        // Epochs must strictly increase.
        let stale = vec![
            transfers[0].clone(),
            link("did:web:relay2", "did:web:relay2", "did:web:relay1", 1),
        ];
        assert!(!custody_chain_ok(&stale, "b-1", &did));
    }
}
