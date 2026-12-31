//! The pace: signed epochs that say how fast permission fades, and
//! permission to load a model.
//!
//! A pace epoch is a small record that a quorum of holders signs: a number
//! that only goes up, a fading rate, a start time and a scope. These rules
//! build the records, check that a quorum signed them, choose the epoch in
//! force, and work out how much standing a grant has left. The same fading
//! decides whether a set of model weights may be loaded, and how far.
//!
//! Each rule gives the answer of Python's `vouch.profiles.pacing.pace` or
//! `load_auth`, under the same name in camel case. Where Python raises, the
//! rule gives an error, and an error is a refusal. Nothing here reads a
//! clock: the caller passes `at`. The core never holds a private key, so a
//! rule that makes an endorsement gives it back unsigned, for the host to
//! sign with `prepare` and `attach`.
//!
//! `pacing.pace.accept` keeps the pace in force in the caller's store, so an
//! older or slower pace never comes back after a restart.

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::error::{CoreError, Result};
use crate::limit_record::{self, Stored, Swap};
use crate::robotics::mb64;

use crate::root_of_trust::post_quantum_in;
use crate::rule_request::object;
use crate::steady_math;

const ENDORSEMENT_TYPE: &str = "VouchPaceEpochEndorsement";
const AUTHORIZATION_ENDORSEMENT_TYPE: &str = "VouchLoadAuthorizationEndorsement";
const RUNTIME_ATTESTATION_TYPE: &str = "VouchRuntimeAttestation";

const PACING_CONTEXT_V1: &str = "https://vouch-protocol.com/pacing/v1";

/// The consequence classes, from least to most. Permission shrinks from the
/// top down.
const CONSEQUENCE_ORDER: [&str; 4] = ["routine", "elevated", "consequential", "irreversible"];

/// The standing each class needs when the caller gives no table.
const DEFAULT_THRESHOLDS: [(&str, f64); 4] = [
    ("routine", 0.20),
    ("elevated", 0.50),
    ("consequential", 0.75),
    ("irreversible", 0.90),
];

/// Why a pacing record whose signature does not hold is refused.
pub(crate) const INVALID_PROOF: &str = "invalid_proof";
const INVALID_ENDORSEMENT: &str = "invalid_endorsement";
const QUORUM_NOT_MET: &str = "quorum_not_met";
const DUPLICATE_HOLDER: &str = "duplicate_holder";
const NOT_A_HOLDER: &str = "not_a_holder";
const EPOCH_REGRESSION: &str = "epoch_regression";
const DIGEST_MISMATCH: &str = "epoch_digest_mismatch";

const NO_AUTHORIZATION: &str = "no_authorization_for_identifier";
const IDENTIFIER_MISMATCH: &str = "weight_identifier_mismatch";
const STANDING_TOO_LOW: &str = "standing_below_class_threshold";
const CLASS_NOT_IN_ENVELOPE: &str = "deployment_class_not_in_envelope";
const RUNTIME_NOT_ATTESTED: &str = "runtime_class_not_permitted";
const NOT_ATTENUATION: &str = "derived_envelope_expands_authority";
const MALFORMED_RECORD: &str = "malformed_authorization_record";
const BAD_PACE_RATE: &str = "invalid_pace_rate";
const NOT_YET_ANCHORED: &str = "not_yet_anchored";

/// `accept` found no pace in force: none a quorum signed at or above the
/// floor, and none stored at or above it.
const NO_PACE_IN_FORCE: &str = "no_pace_in_force";
/// An `accept` candidate governs other activity than the keeper's scope, or
/// writes its scope in a shape that is not a list of names.
const SCOPE_MISMATCH: &str = "scope_mismatch";
/// An `accept` candidate is not a record with endorsements that can be read.
const MALFORMED_CANDIDATE: &str = "malformed_candidate";
/// `accept` found nothing stored for this keeper, and the request gave no
/// `floorEpoch` and no `"newKeeper": true`. A keeper's first use says where
/// it starts.
const FLOOR_NEEDED: &str = "floor_needed";

/// The longest text one `accept` candidate may be.
const MAX_CANDIDATE_BYTES: usize = 4 * 1024 * 1024;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    INVALID_ENDORSEMENT,
    QUORUM_NOT_MET,
    DUPLICATE_HOLDER,
    NOT_A_HOLDER,
    EPOCH_REGRESSION,
    DIGEST_MISMATCH,
    NO_AUTHORIZATION,
    IDENTIFIER_MISMATCH,
    STANDING_TOO_LOW,
    CLASS_NOT_IN_ENVELOPE,
    RUNTIME_NOT_ATTESTED,
    NOT_ATTENUATION,
    MALFORMED_RECORD,
    BAD_PACE_RATE,
    NOT_YET_ANCHORED,
    NO_PACE_IN_FORCE,
    SCOPE_MISMATCH,
    MALFORMED_CANDIDATE,
    FLOOR_NEEDED,
    REASON_POST_QUANTUM_REQUIRED,
    REASON_MLDSA_KEY_MISSING,
];

const PACE_RULES: &[&str] = &[
    "paceEpoch",
    "epochDigest",
    "endorseEpoch",
    "quorumPolicy",
    "verifyEpoch",
    "selectEpoch",
    "effectiveLambda",
    "effectiveStanding",
    "permittedClasses",
    "permits",
    "halfLifeSeconds",
    "accept",
];

const LOAD_RULES: &[&str] = &[
    "canonicalTensorDigest",
    "deriveWeightIdentifier",
    "identifierFor",
    "loadAuthorization",
    "authorizationDigest",
    "endorseAuthorization",
    "runtimeAttestation",
    "attenuateEnvelope",
    "isAttenuation",
    "checkLoad",
];

/// How deep a value may nest before a rule that walks it refuses. Python's
/// credential check uses the same limit.
const MAX_NESTING: usize = 128;

/// The rules of `pacing.pace`, by the name after it.
pub(crate) fn pace_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "paceEpoch" => pace_epoch_json(request),
        "epochDigest" => epoch_digest_json(request),
        "endorseEpoch" => endorse_epoch_json(request),
        "quorumPolicy" => quorum_policy_json(request),
        "verifyEpoch" => verify_epoch_json(request),
        "selectEpoch" => select_epoch_json(request),
        "effectiveLambda" => effective_lambda_json(request),
        "effectiveStanding" => effective_standing_json(request),
        "permittedClasses" => permitted_classes_json(request),
        "permits" => permits_json(request),
        "halfLifeSeconds" => half_life_json(request),
        "accept" => accept_json(request),
        _ => unknown("pacing.pace.", PACE_RULES),
    }
}

/// The rules of `pacing.loadAuth`, by the name after it.
pub(crate) fn load_auth_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "canonicalTensorDigest" => tensor_digest_json(request),
        "deriveWeightIdentifier" => derive_identifier_json(request),
        "identifierFor" => identifier_for_json(request),
        "loadAuthorization" => load_authorization_json(request),
        "authorizationDigest" => authorization_digest_json(request),
        "endorseAuthorization" => endorse_authorization_json(request),
        "runtimeAttestation" => runtime_attestation_json(request),
        "attenuateEnvelope" => attenuate_envelope_json(request),
        "isAttenuation" => is_attenuation_json(request),
        "checkLoad" => check_load_json(request),
        _ => unknown("pacing.loadAuth.", LOAD_RULES),
    }
}

fn unknown<T>(prefix: &str, names: &[&str]) -> Result<T> {
    let all: Vec<String> = names.iter().map(|n| format!("{prefix}{n}")).collect();
    fail(format!("\"fn\" must be one of: {}", all.join(", ")))
}

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(CoreError::Json(message.into()))
}

// ---------------------------------------------------------------------------
// Reading a request
// ---------------------------------------------------------------------------

/// A member that is there and not null.
fn given<'a>(req: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    req.get(name).filter(|v| !v.is_null())
}

/// A JSON number as Python reads it: a whole number or a float.
#[derive(Clone, Copy, Debug)]
enum Num {
    Int(i128),
    Float(f64),
}

impl Num {
    /// Python's `float(x)`.
    fn float(self) -> f64 {
        match self {
            Num::Int(i) => i as f64,
            Num::Float(f) => f,
        }
    }
}

/// A number, or `None` for anything else (`true` and `false` too: Python
/// takes them as 1 and 0, the core does not).
fn num(v: &Value) -> Option<Num> {
    let Value::Number(n) = v else {
        return None;
    };
    if let Some(i) = n.as_i64() {
        return Some(Num::Int(i128::from(i)));
    }
    if let Some(u) = n.as_u64() {
        return Some(Num::Int(i128::from(u)));
    }
    n.as_f64().map(Num::Float)
}

/// A float in JSON. A value that is not finite never comes out of these
/// rules; it is null in case.
fn float_json(f: f64) -> Value {
    serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)
}

/// A whole number in JSON, when it fits.
fn whole_json(i: i128) -> Option<Value> {
    if let Ok(v) = i64::try_from(i) {
        return Some(Value::from(v));
    }
    u64::try_from(i).ok().map(Value::from)
}

/// Whether a float could have been a whole number too large for the
/// reader. JSON readers keep such a number as a float, where Python keeps
/// the whole number, so the rules refuse rather than guess.
fn maybe_large_whole(f: f64) -> bool {
    f == f.trunc() && f.abs() >= 9_223_372_036_854_775_808.0
}

/// A whole number, as Python's `isinstance(x, int)` (not a bool).
fn whole(v: &Value, name: &str) -> Result<Option<i128>> {
    match num(v) {
        Some(Num::Int(i)) => Ok(Some(i)),
        Some(Num::Float(f)) if maybe_large_whole(f) => {
            fail(format!("\"{name}\" is a whole number too large to read"))
        }
        _ => Ok(None),
    }
}

/// A number member that must be finite and zero or more.
fn rate_member(req: &Map<String, Value>, name: &str) -> Result<Num> {
    match given(req, name).and_then(num) {
        Some(n) if n.float().is_finite() && n.float() >= 0.0 => Ok(n),
        _ => fail(format!("\"{name}\" must be a non-negative number")),
    }
}

/// A number member that must be there.
fn number_member(req: &Map<String, Value>, name: &str) -> Result<Num> {
    match given(req, name).and_then(num) {
        Some(n) if n.float().is_finite() => Ok(n),
        _ => fail(format!("\"{name}\" must be a number")),
    }
}

fn text_member<'a>(req: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    given(req, name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a string")))
}

/// A protocol time, in whole microseconds since 1970, as Python's
/// `datetime` holds it (digits past the sixth are checked, then dropped).
fn time_member(req: &Map<String, Value>, name: &str) -> Result<i128> {
    let text = given(req, name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a protocol time")))?;
    let ns = crate::time::parse_protocol_time_ns(text)
        .map_err(|_| CoreError::Json(format!("\"{name}\" must be a protocol time")))?;
    Ok(ns.div_euclid(1000))
}

/// A protocol time read Python's way from a signed record: `None` when it is
/// not one.
fn record_time(v: Option<&Value>) -> Option<i128> {
    let text = v?.as_str()?;
    crate::time::parse_protocol_time_ns(text)
        .ok()
        .map(|ns| ns.div_euclid(1000))
}

/// Whole seconds in UTC, as Python's `iso()` writes them.
fn iso(micros: i128) -> String {
    crate::time::epoch_seconds_to_iso(micros.div_euclid(1_000_000) as i64)
}

/// A list of strings member, or an empty list when it is not given.
fn strings_member(req: &Map<String, Value>, name: &str) -> Result<Vec<String>> {
    match given(req, name) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a list of strings")))
            })
            .collect(),
        Some(_) => fail(format!("\"{name}\" must be a list of strings")),
    }
}

fn object_member<'a>(req: &'a Map<String, Value>, name: &str) -> Result<&'a Map<String, Value>> {
    given(req, name)
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be an object")))
}

fn array_member<'a>(req: &'a Map<String, Value>, name: &str) -> Result<&'a Vec<Value>> {
    given(req, name)
        .and_then(Value::as_array)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a list")))
}

// ---------------------------------------------------------------------------
// Python's view of JSON values
// ---------------------------------------------------------------------------

/// Compare a float with a whole number exactly, as Python does.
fn cmp_float_whole(x: f64, i: i128) -> Option<Ordering> {
    if x.is_nan() {
        return None;
    }
    // The whole numbers here fit in 65 bits; any float this far out is
    // larger or smaller than all of them.
    if x >= 1e30 {
        return Some(Ordering::Greater);
    }
    if x <= -1e30 {
        return Some(Ordering::Less);
    }
    let floor = x.floor();
    match (floor as i128).cmp(&i) {
        Ordering::Equal if x > floor => Some(Ordering::Greater),
        other => Some(other),
    }
}

/// Compare two numbers exactly, as Python does.
fn cmp_num(a: Num, b: Num) -> Option<Ordering> {
    match (a, b) {
        (Num::Int(x), Num::Int(y)) => Some(x.cmp(&y)),
        (Num::Float(x), Num::Float(y)) => x.partial_cmp(&y),
        (Num::Float(x), Num::Int(y)) => cmp_float_whole(x, y),
        (Num::Int(x), Num::Float(y)) => cmp_float_whole(y, x).map(Ordering::reverse),
    }
}

/// Python's `==` on two values read from JSON: `1 == 1.0 == True`.
pub(crate) fn py_eq(a: &Value, b: &Value) -> bool {
    fn numeric(v: &Value) -> Option<Num> {
        match v {
            Value::Bool(b) => Some(Num::Int(i128::from(*b))),
            other => num(other),
        }
    }
    let mut stack = vec![(a, b)];
    while let Some((a, b)) = stack.pop() {
        match (a, b) {
            (Value::Null, Value::Null) => {}
            (Value::String(x), Value::String(y)) => {
                if x != y {
                    return false;
                }
            }
            (Value::Array(x), Value::Array(y)) => {
                if x.len() != y.len() {
                    return false;
                }
                stack.extend(x.iter().zip(y));
            }
            (Value::Object(x), Value::Object(y)) => {
                if x.len() != y.len() {
                    return false;
                }
                for (key, v) in x {
                    match y.get(key) {
                        Some(w) => stack.push((v, w)),
                        None => return false,
                    }
                }
            }
            _ => match (numeric(a), numeric(b)) {
                (Some(x), Some(y)) if cmp_num(x, y) == Some(Ordering::Equal) => {}
                _ => return false,
            },
        }
    }
    true
}

/// Python's `str()` of a value read from JSON.
fn py_str(v: &Value) -> Result<String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        other => {
            if crate::attenuation::json_nesting_exceeds(other, MAX_NESTING) {
                return fail("a value nests too deep to read");
            }
            Ok(crate::grant_chain::py_repr(Some(other)))
        }
    }
}

/// The text Python's `json.dumps(value, sort_keys=True)` writes, with its
/// own separators (", " and ": "). Records of one epoch are sorted by it.
/// The one writer is in `limit_record.rs`; this adds the depth check.
fn sort_text(v: &Value) -> Result<String> {
    if crate::attenuation::json_nesting_exceeds(v, MAX_NESTING) {
        return fail("a value nests too deep to read");
    }
    Ok(limit_record::py_dumps_with(v, ", ", ": "))
}

// ---------------------------------------------------------------------------
// Digests and unsigned credentials
// ---------------------------------------------------------------------------

/// SHA-256 over the JCS form of a record without its `proof`, in multibase.
/// Endorsements bind to it, so a record signed later keeps its digest.
fn content_digest(record: &Value) -> Result<String> {
    let Some(members) = record.as_object() else {
        return fail("a content digest needs a JSON object");
    };
    let mut content = members.clone();
    content.remove("proof");
    Ok(mb64(&Sha256::digest(crate::jcs::canonicalize(
        &Value::Object(content),
    ))))
}

/// SHA-256 over the JCS form of a value, in multibase.
fn digest_of(value: &Value) -> String {
    mb64(&Sha256::digest(crate::jcs::canonicalize(value)))
}

/// An unsigned pacing credential, as Python's `base_credential` makes it
/// before the proof. `validFrom` (cut to whole seconds) and the optional
/// `id` come from the request. Shared by every pacing rule that makes one.
pub(crate) fn unsigned_credential(
    req: &Map<String, Value>,
    issuer: &str,
    kind: &str,
    subject: Value,
) -> Result<Value> {
    let valid_from = iso(time_member(req, "validFrom")?);
    pacing_credential(issuer, &valid_from, given(req, "id"), kind, subject)
}

/// A pacing credential with no proof, as Python's `base_credential` makes
/// it: `valid_from` in whole seconds, and a fresh `urn:uuid:` when `id` is
/// not given or empty.
fn pacing_credential(
    issuer: &str,
    valid_from: &str,
    id: Option<&Value>,
    kind: &str,
    subject: Value,
) -> Result<Value> {
    let id = match id {
        None | Some(Value::Null) => crate::issuance::new_credential_id()?,
        Some(Value::String(s)) if s.is_empty() => crate::issuance::new_credential_id()?,
        Some(Value::String(s)) => s.clone(),
        Some(_) => return fail("\"id\" must be a string"),
    };
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1, PACING_CONTEXT_V1],
        "type": ["VerifiableCredential", kind],
        "id": id,
        "issuer": issuer,
        "validFrom": valid_from,
        "credentialSubject": subject,
    }))
}

/// Python's `type_list`: the declared types of a credential. An error where
/// Python raises (a type that is a number or `true`).
fn type_list(credential: &Map<String, Value>) -> Result<Vec<Value>> {
    match credential.get("type") {
        Some(v) if !crate::grant_chain::truthy(Some(v)) => Ok(Vec::new()),
        None => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![Value::String(s.clone())]),
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(Value::Object(members)) => Ok(members.keys().cloned().map(Value::String).collect()),
        Some(_) => fail("a credential type must be a string or a list"),
    }
}

/// Python's `proof_carries_context`: a proof, or any proof in a set, that
/// carries an `@context` other than an exact copy of the credential's own.
/// The copy must be exact: `1` and `1.0` are two values here.
fn proof_carries_context(credential: &Map<String, Value>) -> bool {
    let context = credential.get("@context").unwrap_or(&Value::Null);
    let proofs: Vec<&Value> = match credential.get("proof") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(one) => vec![one],
        None => Vec::new(),
    };
    proofs.iter().any(|item| {
        item.as_object()
            .and_then(|p| p.get("@context"))
            .is_some_and(|own| own != context)
    })
}

/// The record has the Ed25519 proof alone, and both are asked for.
pub(crate) const REASON_POST_QUANTUM_REQUIRED: &str = "post_quantum_required";
/// No ML-DSA key was given for the signer, so the second proof cannot be
/// checked.
pub(crate) const REASON_MLDSA_KEY_MISSING: &str = "mldsa_key_missing";

/// How the proofs of pacing records are read: the `mldsaKeys` and
/// `requirePostQuantum` of a request. A record from a signer with an ML-DSA key
/// needs both proofs. For any other signer `requirePostQuantum` decides: true
/// refuses the record; false lets the Ed25519 proof decide; left out, a record
/// with the Ed25519 proof alone is checked by it, with a note, and a record
/// with two proofs is refused.
pub(crate) struct Proofs {
    mldsa_keys: BTreeMap<String, Vec<u8>>,
    require: Option<bool>,
}

/// Whose record it is: a DID the caller named, or the record's own issuer.
#[derive(Clone, Copy)]
pub(crate) enum By<'a> {
    Named(&'a str),
    Issuer,
}

impl Proofs {
    /// From the `mldsaKeys`? and `requirePostQuantum`? of a request.
    pub(crate) fn of(members: &Map<String, Value>) -> Result<Proofs> {
        Ok(Proofs {
            mldsa_keys: post_quantum_in(members)?.mldsa_keys,
            require: members.get("requirePostQuantum").and_then(Value::as_bool),
        })
    }

    /// Python's `credential_refusal`: why one pacing credential does not
    /// verify, or `None` when its proofs, its type and its key all hold.
    /// An error only where Python raises.
    pub(crate) fn refusal(
        &self,
        credential: &Value,
        by: By<'_>,
        key: Option<&Value>,
        kind: &str,
    ) -> Result<Option<&'static str>> {
        let Some(raw) = checkable(credential, key, kind)? else {
            return Ok(Some(INVALID_PROOF));
        };
        let signer = match by {
            By::Named(did) => Some(did),
            By::Issuer => credential.get("issuer").and_then(Value::as_str),
        };
        let mldsa = signer.and_then(|did| self.mldsa_keys.get(did));
        // The record says who issued it, so with keys pinned an issuer that
        // has none is not taken at its word.
        let unpinned = matches!(by, By::Issuer) && !self.mldsa_keys.is_empty();
        let mldsa = mldsa.map(Vec::as_slice);
        Ok(self.signature_refusal(credential, signer, &raw, mldsa, unpinned))
    }

    /// [`Proofs::refusal`] once the keys of `signer` are known. `unpinned`
    /// refuses a signer whose ML-DSA key is not known.
    pub(crate) fn signature_refusal(
        &self,
        credential: &Value,
        signer: Option<&str>,
        raw: &[u8],
        mldsa: Option<&[u8]>,
        unpinned: bool,
    ) -> Option<&'static str> {
        let held = match (credential.get("proof"), mldsa) {
            (Some(Value::Array(items)), mldsa) => {
                let Some(set) = crate::hybrid::set_members(items) else {
                    return Some(INVALID_PROOF);
                };
                match mldsa {
                    Some(mldsa) => {
                        crate::hybrid::verify_dual(credential, raw, mldsa).unwrap_or(false)
                    }
                    None if self.require != Some(false) || unpinned => {
                        crate::pacing_notes::mldsa_key_missing(signer);
                        return Some(REASON_MLDSA_KEY_MISSING);
                    }
                    None => eddsa_holds(credential, set.eddsa, raw),
                }
            }
            (_, Some(_)) => return Some(REASON_POST_QUANTUM_REQUIRED),
            _ if self.require == Some(true) => return Some(REASON_POST_QUANTUM_REQUIRED),
            _ if unpinned => return Some(REASON_MLDSA_KEY_MISSING),
            _ => {
                let held = crate::proof_json::verify_eddsa(credential, raw).unwrap_or(false);
                if held && self.require.is_none() {
                    crate::pacing_notes::one_signature(signer);
                }
                held
            }
        };
        (!held).then_some(INVALID_PROOF)
    }

    /// True when [`Proofs::refusal`] finds nothing.
    pub(crate) fn hold(
        &self,
        credential: &Value,
        by: By<'_>,
        key: Option<&Value>,
        kind: &str,
    ) -> Result<bool> {
        Ok(self.refusal(credential, by, key, kind)?.is_none())
    }
}

/// Python's `ed25519_signed`: whether the holder of `key` signed this record
/// with it, whatever its other proofs are. For a record that can only count
/// against something (an objection, a newer policy, a second work record), so
/// that a missing second proof never makes it go unseen.
pub(crate) fn ed25519_signed(credential: &Value, key: Option<&Value>, kind: &str) -> Result<bool> {
    let Some(raw) = checkable(credential, key, kind)? else {
        return Ok(false);
    };
    Ok(match credential.get("proof") {
        Some(Value::Array(items)) => items.iter().any(|p| eddsa_holds(credential, p, &raw)),
        _ => crate::proof_json::verify_eddsa(credential, &raw).unwrap_or(false),
    })
}

/// Whether `proof` alone is a good Ed25519 proof of `credential`.
fn eddsa_holds(credential: &Value, proof: &Value, key: &[u8]) -> bool {
    let mut alone = credential.clone();
    if let Some(members) = alone.as_object_mut() {
        members.insert("proof".into(), proof.clone());
    }
    crate::proof_json::verify_eddsa(&alone, key).unwrap_or(false)
}

/// The Ed25519 key to check a pacing credential with, once its shape and its
/// declared type hold. `None` on anything malformed. An error only where
/// Python raises.
fn checkable(credential: &Value, key: Option<&Value>, kind: &str) -> Result<Option<Vec<u8>>> {
    let Some(members) = credential.as_object() else {
        return Ok(None);
    };
    if crate::attenuation::json_nesting_exceeds(credential, MAX_NESTING) {
        return Ok(None);
    }
    if !type_list(members)?.iter().any(|t| t.as_str() == Some(kind)) {
        return Ok(None);
    }
    if proof_carries_context(members) {
        return Ok(None);
    }
    let Some(key) = key.filter(|k| !k.is_null()) else {
        return Ok(None);
    };
    match crate::decision::key_entry_from_json(key) {
        crate::decision::KeyEntry::Ed25519(raw) => Ok(Some(raw)),
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// The quorum
// ---------------------------------------------------------------------------

/// Who holds shares of the pace control, and how many must agree.
struct Quorum {
    holders: Vec<String>,
    minimum: usize,
}

fn quorum(v: &Value) -> Result<Quorum> {
    if !v.is_object() {
        return fail("\"policy\" must be an object with holders and minimum");
    }
    let members = object(v, &["holders", "minimum"])?;
    if !matches!(members.get("holders"), Some(Value::Array(_))) {
        return fail("\"policy.holders\" must be a list of strings");
    }
    let holders = strings_member(members, "holders")?;
    let minimum = match given(members, "minimum").map(|m| whole(m, "minimum")) {
        Some(Ok(Some(m))) => m,
        Some(Err(e)) => return Err(e),
        _ => return fail("\"policy.minimum\" must be a whole number"),
    };
    if minimum < 1 {
        return fail("\"policy.minimum\" must be at least 1");
    }
    if minimum > holders.len() as i128 {
        return fail("\"policy.minimum\" is more than the number of holders");
    }
    if holders.iter().collect::<BTreeSet<_>>().len() != holders.len() {
        return fail("\"policy.holders\" must be distinct");
    }
    Ok(Quorum {
        holders,
        minimum: minimum as usize,
    })
}

impl Quorum {
    fn holds(&self, holder: &Value) -> Option<String> {
        let h = holder.as_str()?;
        self.holders.iter().any(|x| x == h).then(|| h.to_string())
    }
}

/// The subject and holder of one endorsement, as Python reads them: a
/// subject that is false is an empty one; any other subject that is not an
/// object is an error, as in Python.
fn endorsement_subject(endorsement: &Value) -> Result<(Map<String, Value>, Value)> {
    let Some(members) = endorsement.as_object() else {
        return fail("each endorsement must be an object");
    };
    let subject = match members.get("credentialSubject") {
        Some(v) if !crate::grant_chain::truthy(Some(v)) => Map::new(),
        None => Map::new(),
        Some(Value::Object(s)) => s.clone(),
        Some(_) => return fail("an endorsement's credentialSubject must be an object"),
    };
    let holder = subject.get("holder").cloned().unwrap_or(Value::Null);
    Ok((subject, holder))
}

// ---------------------------------------------------------------------------
// pacing.pace
// ---------------------------------------------------------------------------

/// `{"epoch", "paceLambda", "effectiveFrom", "scope"?, "classOverrides"?,
/// "statement"?}` to `{"record"}`: the unsigned pace epoch record.
fn pace_epoch_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &[
            "fn",
            "epoch",
            "paceLambda",
            "effectiveFrom",
            "scope",
            "classOverrides",
            "statement",
        ],
    )?;
    let epoch = match given(req, "epoch").map(|e| whole(e, "epoch")) {
        Some(Ok(Some(e))) if e >= 0 => e,
        Some(Err(e)) => return Err(e),
        _ => return fail("\"epoch\" must be a whole number, zero or more"),
    };
    let rate = match given(req, "paceLambda").and_then(num) {
        Some(n) if n.float().is_finite() && n.float() >= 0.0 => n.float(),
        _ => return fail("\"paceLambda\" must be a non-negative number"),
    };
    let effective = time_member(req, "effectiveFrom")?;
    let scope = strings_member(req, "scope")?;
    let mut record = Map::new();
    record.insert("type".into(), "VouchPaceEpoch".into());
    record.insert("epoch".into(), whole_json(epoch).unwrap_or(Value::Null));
    record.insert("paceLambda".into(), float_json(rate));
    record.insert("effectiveFrom".into(), iso(effective).into());
    record.insert("scope".into(), json!(scope));
    if let Some(overrides) = given(req, "classOverrides") {
        let overrides = overrides
            .as_object()
            .ok_or_else(|| CoreError::Json("\"classOverrides\" must be an object".into()))?;
        if !overrides.is_empty() {
            let mut rates = Map::new();
            for (name, value) in overrides {
                match num(value) {
                    Some(n) if n.float().is_finite() && n.float() >= 0.0 => {
                        rates.insert(name.clone(), float_json(n.float()));
                    }
                    _ => return fail("each class override must be a non-negative number"),
                }
            }
            record.insert("classOverrides".into(), Value::Object(rates));
        }
    }
    match given(req, "statement") {
        None => {}
        Some(Value::String(s)) if s.is_empty() => {}
        Some(Value::String(s)) => {
            record.insert("statement".into(), s.clone().into());
        }
        Some(_) => return fail("\"statement\" must be a string"),
    }
    Ok(json!({ "record": record }))
}

/// `{"record"}` to `{"digest"}`: what endorsements of the record bind to.
fn epoch_digest_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "record"])?;
    let record = req.get("record").unwrap_or(&Value::Null);
    Ok(json!({ "digest": content_digest(record)? }))
}

/// `{"holder", "record", "validFrom", "id"?}` to `{"credential"}`: one
/// holder's endorsement, unsigned.
fn endorse_epoch_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "holder", "record", "validFrom", "id"])?;
    let record = req.get("record").unwrap_or(&Value::Null);
    let digest = content_digest(record)?;
    let epoch = match record.get("epoch") {
        None => -1,
        Some(e) => match whole(e, "epoch")? {
            Some(e) => e,
            None => return fail("the record's epoch must be a whole number"),
        },
    };
    let holder = text_member(req, "holder")?;
    let subject = json!({
        "id": digest,
        "holder": holder,
        "epoch": whole_json(epoch).unwrap_or(Value::Null),
    });
    let credential =
        unsigned_credential(req, text_member(req, "holder")?, ENDORSEMENT_TYPE, subject)?;
    Ok(json!({ "credential": credential }))
}

/// `{"holders", "minimum"}` to the same, or an error: a quorum checked once,
/// when a wrapper makes one.
fn quorum_policy_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "holders", "minimum"])?;
    let mut policy = req.clone();
    policy.remove("fn");
    let q = quorum(&Value::Object(policy))?;
    Ok(json!({ "holders": q.holders, "minimum": q.minimum }))
}

/// The reasons an epoch record is not in force: Python's `verify_epoch`.
///
/// With `each_alone`, an endorsement that cannot be read counts as
/// `invalid_endorsement` and the others are still judged. Without it, it is
/// an error, as in Python.
fn verify_epoch(
    record: &Value,
    endorsements: &[Value],
    policy: &Quorum,
    keys: &Map<String, Value>,
    proofs: &Proofs,
    each_alone: bool,
) -> Result<Vec<&'static str>> {
    let mut reasons = Vec::new();
    let digest = content_digest(record)?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for endorsement in endorsements {
        match endorsement_reason(endorsement, &digest, policy, keys, proofs, &mut seen) {
            Ok(None) => {}
            Ok(Some(reason)) => reasons.push(reason),
            Err(_) if each_alone => reasons.push(INVALID_ENDORSEMENT),
            Err(e) => return Err(e),
        }
    }
    if seen.len() < policy.minimum {
        reasons.push(QUORUM_NOT_MET);
    }
    Ok(reasons)
}

/// Why one endorsement does not count toward the quorum, or `None` when it
/// does. A holder that counts is added to `seen`.
fn endorsement_reason(
    endorsement: &Value,
    digest: &str,
    policy: &Quorum,
    keys: &Map<String, Value>,
    proofs: &Proofs,
    seen: &mut BTreeSet<String>,
) -> Result<Option<&'static str>> {
    let (subject, holder) = endorsement_subject(endorsement)?;
    let Some(holder) = policy.holds(&holder) else {
        return Ok(Some(NOT_A_HOLDER));
    };
    let by = By::Named(&holder);
    if let Some(why) = proofs.refusal(endorsement, by, keys.get(&holder), ENDORSEMENT_TYPE)? {
        return Ok(Some(endorsement_words(why)));
    }
    if endorsement.get("issuer").and_then(Value::as_str) != Some(holder.as_str()) {
        return Ok(Some(INVALID_ENDORSEMENT));
    }
    if subject.get("id").and_then(Value::as_str) != Some(digest) {
        return Ok(Some(DIGEST_MISMATCH));
    }
    if !seen.insert(holder) {
        return Ok(Some(DUPLICATE_HOLDER));
    }
    Ok(None)
}

/// Why an endorsement whose proofs do not hold is not counted.
fn endorsement_words(why: &'static str) -> &'static str {
    match why {
        INVALID_PROOF => INVALID_ENDORSEMENT,
        words => words,
    }
}

/// `{"record", "endorsements", "policy", "holderPublicKeys", "mldsaKeys"?,
/// "requirePostQuantum"?}` to `{"reasons"}`. No reasons means a quorum of distinct named holders
/// signed this exact record.
fn verify_epoch_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &[
            "fn",
            "record",
            "endorsements",
            "policy",
            "holderPublicKeys",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let policy = quorum(req.get("policy").unwrap_or(&Value::Null))?;
    let keys = object_member(req, "holderPublicKeys")?;
    let endorsements = array_member(req, "endorsements")?;
    let record = req.get("record").unwrap_or(&Value::Null);
    let reasons = verify_epoch(
        record,
        endorsements,
        &policy,
        keys,
        &Proofs::of(req)?,
        false,
    )?;
    Ok(json!({ "reasons": reasons }))
}

/// A decay rate read from a record: finite and zero or more, or `None`.
fn read_rate(v: Option<&Value>) -> Option<f64> {
    let rate = num(v?)?.float();
    (rate.is_finite() && rate >= 0.0).then_some(rate)
}

/// Python's `max(a, b)`: the first unless the second is larger.
fn py_max(a: f64, b: f64) -> f64 {
    if b > a {
        b
    } else {
        a
    }
}

/// A record's rates by class, as `effectiveLambda` reads them: Python's
/// `_overrides`. Anything but an object is no rates by class.
fn overrides_of(record: &Map<String, Value>) -> Option<&Map<String, Value>> {
    record.get("classOverrides").and_then(Value::as_object)
}

/// The rate a record gives one class, as it is written: its own, or the base
/// rate. Python's `_rate_for`.
fn rate_for<'a>(record: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    match overrides_of(record).and_then(|o| o.get(name)) {
        Some(own) => Some(own),
        None => record.get("paceLambda"),
    }
}

/// The fastest of some rates, or `None` when one of them cannot be read:
/// then nobody knows how fast the strictest one is, so the answer is no rate,
/// and `effectiveLambda` refuses. Python's `_strictest`.
fn strictest<'a>(values: impl Iterator<Item = Option<&'a Value>>) -> Option<f64> {
    let mut best: Option<f64> = None;
    for value in values {
        let rate = read_rate(value)?;
        best = Some(best.map_or(rate, |a| py_max(a, rate)));
    }
    best
}

/// The activity classes a record governs. Empty means all activity.
fn scope_of(record: &Map<String, Value>) -> Result<BTreeSet<String>> {
    match record.get("scope") {
        Some(Value::Array(items)) => items.iter().map(py_str).collect(),
        _ => Ok(BTreeSet::new()),
    }
}

/// The one record that stands for all the records that carry one epoch
/// number: Python's `_joined`. It is one of them when that one is the
/// strictest in everything, and a new record with the strictest part of each
/// when none is. A rate that cannot be read stays on the refusing side: the
/// answer carries no rate there. The answer is the same in any order.
fn joined(mut records: Vec<Map<String, Value>>) -> Result<Map<String, Value>> {
    if records.len() == 1 {
        return Ok(records.swap_remove(0));
    }
    let mut ordered = Vec::with_capacity(records.len());
    for record in records {
        let text = sort_text(&Value::Object(record.clone()))?;
        ordered.push((text, record));
    }
    // A stable sort, as Python's `sorted`.
    ordered.sort_by(|a, b| a.0.cmp(&b.0));
    if ordered.iter().all(|(text, _)| *text == ordered[0].0) {
        // One record, however often it was given.
        return Ok(ordered.swap_remove(0).1);
    }
    let records: Vec<Map<String, Value>> = ordered.into_iter().map(|(_, r)| r).collect();
    let names: BTreeSet<String> = records
        .iter()
        .filter_map(overrides_of)
        .flat_map(|o| o.keys().cloned())
        .collect();
    let base = strictest(records.iter().map(|r| r.get("paceLambda")));
    let by_class: BTreeMap<String, Option<f64>> = names
        .iter()
        .map(|name| {
            let rate = strictest(records.iter().map(|r| rate_for(r, name)));
            (name.clone(), rate)
        })
        .collect();
    let mut scopes = Vec::with_capacity(records.len());
    for record in &records {
        scopes.push(scope_of(record)?);
    }
    let scope: BTreeSet<String> = if scopes.iter().all(|s| !s.is_empty()) {
        scopes.iter().flatten().cloned().collect()
    } else {
        BTreeSet::new()
    };
    for (record, own_scope) in records.iter().zip(&scopes) {
        // A record with no base rate at all would be read with the caller's
        // default rate, which may be slower than another record's.
        if record.contains_key("paceLambda")
            && read_rate(record.get("paceLambda")) == base
            && by_class
                .iter()
                .all(|(name, rate)| read_rate(rate_for(record, name)) == *rate)
            && *own_scope == scope
        {
            return Ok(record.clone());
        }
    }
    // The other members come from the first of them, the same one in any
    // order.
    let rate_json = |rate: Option<f64>| rate.map_or(Value::Null, float_json);
    let mut merged = records[0].clone();
    merged.insert("paceLambda".into(), rate_json(base));
    merged.insert("scope".into(), json!(scope.into_iter().collect::<Vec<_>>()));
    let differ: Map<String, Value> = by_class
        .into_iter()
        .filter(|(_, rate)| *rate != base)
        .map(|(name, rate)| (name, rate_json(rate)))
        .collect();
    if differ.is_empty() {
        merged.remove("classOverrides");
    } else {
        merged.insert("classOverrides".into(), Value::Object(differ));
    }
    Ok(merged)
}

/// An epoch number from a record: `Some` for a whole number, `None` for
/// anything else, an error when it cannot be told.
fn epoch_number(record: &Map<String, Value>) -> Result<Option<i128>> {
    match record.get("epoch") {
        Some(v) => whole(v, "epoch"),
        None => Ok(None),
    }
}

/// The epoch in force: Python's `select_epoch`. The highest effective one,
/// never going back below `floor` or below `last_accepted`, which stays in
/// force until a higher epoch replaces it. Every record with the top number
/// is joined at once. Only a missing or null `last_accepted` means nothing
/// was saved; any other value must be a record with a whole epoch number.
fn select_epoch(
    records: &[Value],
    moment: i128,
    floor: i128,
    last_accepted: Option<&Value>,
) -> Result<Option<Map<String, Value>>> {
    let mut floor = floor;
    let mut top: Option<i128> = None;
    let mut in_force: Vec<Map<String, Value>> = Vec::new();
    if let Some(last) = last_accepted.filter(|v| !v.is_null()) {
        let number = match last.as_object() {
            Some(record) => epoch_number(record)?,
            None => None,
        };
        let (Some(number), Some(record)) = (number, last.as_object()) else {
            return fail("\"lastAccepted\" is not a pace epoch record");
        };
        if number >= floor {
            in_force.push(record.clone());
            top = Some(number);
            floor = number;
        }
    }
    for record in records {
        let Some(record) = record.as_object() else {
            continue;
        };
        let Some(effective) = record_time(record.get("effectiveFrom")) else {
            continue;
        };
        let Some(number) = epoch_number(record)? else {
            continue;
        };
        if number < floor || effective > moment {
            continue;
        }
        match top {
            Some(t) if number < t => {}
            Some(t) if number == t => in_force.push(record.clone()),
            _ => {
                in_force = vec![record.clone()];
                top = Some(number);
            }
        }
    }
    if in_force.is_empty() {
        return Ok(None);
    }
    joined(in_force).map(Some)
}

/// `{"records", "at", "floorEpoch"?, "lastAccepted"?}` to `{"record"}`:
/// the epoch in force, or null.
fn select_epoch_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &["fn", "records", "at", "floorEpoch", "lastAccepted"],
    )?;
    let records = array_member(req, "records")?;
    let moment = time_member(req, "at")?;
    let floor = floor_member(req)?;
    let chosen = select_epoch(records, moment, floor, req.get("lastAccepted"))?;
    Ok(json!({ "record": chosen }))
}

fn floor_member(req: &Map<String, Value>) -> Result<i128> {
    match given(req, "floorEpoch") {
        None => Ok(-1),
        Some(v) => match whole(v, "floorEpoch")? {
            Some(f) => Ok(f),
            None => fail("\"floorEpoch\" must be a whole number"),
        },
    }
}

/// Where an `accept` keeper starts when nothing is stored: `Some(floor)`
/// when the caller said, `None` when it did not. `floorEpoch` is a whole
/// number of 1 or more, the epoch the old keeper last accepted, and
/// `"newKeeper": true` says the keeper never had a pace, so it starts at 0,
/// the lowest epoch a pace record has. A floor of 0 or below is refused:
/// 0 is what every language gives a number nobody set, and it would let
/// every epoch in, so a wrapper that fills one in fails at once. Both at
/// once is refused, as is a `newKeeper` that is not true or false.
fn accept_floor(req: &Map<String, Value>) -> Result<Option<i128>> {
    let new_keeper = match given(req, "newKeeper") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return fail("\"newKeeper\" must be true or false"),
    };
    let floor = match given(req, "floorEpoch") {
        None => None,
        Some(v) => match whole(v, "floorEpoch")? {
            Some(f) if f >= 1 => Some(f),
            Some(_) => {
                return fail(
                    "\"floorEpoch\" must be 1 or more: the epoch the old keeper last \
                     accepted. For a keeper that never had a pace, send \"newKeeper\": true",
                )
            }
            None => return fail("\"floorEpoch\" must be a whole number"),
        },
    };
    match (floor, new_keeper) {
        (Some(_), true) => fail("send \"floorEpoch\" or \"newKeeper\", not both"),
        (Some(f), false) => Ok(Some(f)),
        (None, true) => Ok(Some(0)),
        (None, false) => Ok(None),
    }
}

/// A rate given by the caller: finite and zero or more, or not given.
fn optional_rate(req: &Map<String, Value>, name: &str) -> Result<Option<f64>> {
    match given(req, name) {
        None => Ok(None),
        Some(_) => Ok(Some(rate_member(req, name)?.float())),
    }
}

/// `{"record", "consequenceClass"?, "defaultLambda"?, "lastObserved"?,
/// "maxAgeSeconds"?, "staleLambda"?, "at"?}` to `{"lambda"}`: the decay
/// rate a verifier applies now. Silence makes it faster, never slower.
fn effective_lambda_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &[
            "fn",
            "record",
            "consequenceClass",
            "defaultLambda",
            "lastObserved",
            "maxAgeSeconds",
            "staleLambda",
            "at",
        ],
    )?;
    let class = match given(req, "consequenceClass") {
        None => "routine",
        Some(_) => text_member(req, "consequenceClass")?,
    };
    let default = optional_rate(req, "defaultLambda")?;
    let stale = optional_rate(req, "staleLambda")?;
    let max_age = match given(req, "maxAgeSeconds") {
        None => None,
        Some(v) => match num(v) {
            Some(Num::Int(i)) => Some(i),
            Some(Num::Float(f)) if f == f.trunc() && f.abs() < 1e18 => Some(f as i128),
            _ => return fail("\"maxAgeSeconds\" must be a whole number"),
        },
    };
    let base = match given(req, "record") {
        None => match (default, stale) {
            (None, None) => {
                return fail("no pace epoch in force and no default or stale rate given")
            }
            (d, s) => {
                let base = d.unwrap_or(0.0);
                s.map_or(base, |s| py_max(base, s))
            }
        },
        Some(record) => {
            let Some(record) = record.as_object() else {
                return fail("\"record\" must be a pace epoch record or null");
            };
            let mut value = match record.get("paceLambda") {
                Some(v) => Some(v.clone()),
                None => default.map(float_json),
            };
            if let Some(Value::Object(overrides)) = record.get("classOverrides") {
                if let Some(v) = overrides.get(class) {
                    value = Some(v.clone());
                }
            }
            let Some(rate) = value.as_ref().and_then(num) else {
                return fail("pace epoch record carries no numeric rate");
            };
            let rate = rate.float();
            if !rate.is_finite() || rate < 0.0 {
                return fail("pace epoch rate must be finite and non-negative");
            }
            rate
        }
    };
    let lambda = match (max_age, stale) {
        (Some(max_age), Some(stale)) => {
            let moment = time_member(req, "at")?;
            match given(req, "lastObserved") {
                None => py_max(base, stale),
                Some(_) => {
                    let observed = time_member(req, "lastObserved")?;
                    // The age is compared exactly, in microseconds.
                    if (moment - observed).abs() > max_age * 1_000_000 {
                        py_max(base, stale)
                    } else {
                        base
                    }
                }
            }
        }
        _ => base,
    };
    Ok(json!({ "lambda": float_json(lambda) }))
}

/// Standing at `at` of a grant anchored at `anchored`:
/// `initial * exp(-rate * seconds)`, and 0 before the anchor.
fn effective_standing(anchored: i128, initial: f64, rate: f64, at: i128) -> f64 {
    let elapsed_us = at - anchored;
    if elapsed_us < 0 {
        return 0.0;
    }
    if elapsed_us == 0 {
        return initial;
    }
    let elapsed = steady_math::ratio(elapsed_us, 1_000_000);
    initial * steady_math::exp(-rate * elapsed)
}

/// `{"anchoredAt", "initialStanding", "paceLambda", "at"}` to
/// `{"standing"}`.
fn effective_standing_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &["fn", "anchoredAt", "initialStanding", "paceLambda", "at"],
    )?;
    let initial = number_member(req, "initialStanding")?;
    if initial.float() < 0.0 {
        return fail("\"initialStanding\" must be non-negative");
    }
    let rate = number_member(req, "paceLambda")?;
    if rate.float() < 0.0 {
        return fail("\"paceLambda\" must be non-negative");
    }
    let at = time_member(req, "at")?;
    let anchored = time_member(req, "anchoredAt")?;
    let standing = effective_standing(anchored, initial.float(), rate.float(), at);
    Ok(json!({ "standing": float_json(standing) }))
}

/// A threshold table: the caller's, or the default one when it gives none
/// (an empty table counts as none, as in Python).
fn thresholds(req: &Map<String, Value>) -> Result<Vec<(String, Num)>> {
    match given(req, "thresholds") {
        Some(Value::Object(table)) if !table.is_empty() => table
            .iter()
            .map(|(name, value)| match num(value) {
                Some(n) if n.float().is_finite() => Ok((name.clone(), n)),
                _ => fail("each threshold must be a number"),
            })
            .collect(),
        None => Ok(default_thresholds()),
        Some(v) if !crate::grant_chain::truthy(Some(v)) => Ok(default_thresholds()),
        Some(_) => fail("\"thresholds\" must be an object"),
    }
}

fn default_thresholds() -> Vec<(String, Num)> {
    DEFAULT_THRESHOLDS
        .iter()
        .map(|(name, t)| (name.to_string(), Num::Float(*t)))
        .collect()
}

fn threshold<'a>(table: &'a [(String, Num)], class: &str) -> Option<&'a Num> {
    table.iter().find(|(name, _)| name == class).map(|(_, t)| t)
}

/// Whether `standing` is at least `limit`, exactly as Python compares.
fn at_least(standing: Num, limit: Num) -> bool {
    matches!(
        cmp_num(standing, limit),
        Some(Ordering::Greater | Ordering::Equal)
    )
}

/// The classes still open at this standing, from least to most.
fn permitted_classes(standing: Num, table: &[(String, Num)]) -> Vec<&'static str> {
    CONSEQUENCE_ORDER
        .iter()
        .copied()
        .filter(|class| {
            let limit = threshold(table, class).copied().unwrap_or(Num::Float(1.0));
            at_least(standing, limit)
        })
        .collect()
}

/// `{"standing", "thresholds"?}` to `{"classes"}`.
fn permitted_classes_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "standing", "thresholds"])?;
    let standing = number_member(req, "standing")?;
    let table = thresholds(req)?;
    Ok(json!({ "classes": permitted_classes(standing, &table) }))
}

/// `{"consequenceClass", "standing", "thresholds"?}` to `{"permits"}`.
fn permits_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &["fn", "consequenceClass", "standing", "thresholds"],
    )?;
    let class = text_member(req, "consequenceClass")?;
    let standing = number_member(req, "standing")?;
    let table = thresholds(req)?;
    // The error names no class, so the caller's own text never reaches a log.
    let Some(limit) = threshold(&table, class) else {
        return fail("unknown consequence class");
    };
    Ok(json!({ "permits": at_least(standing, *limit) }))
}

/// `{"paceLambda"}` to `{"seconds"}`: how long a grant takes to lose half
/// its standing. Null when it never does (a rate of 0, or one so small the
/// answer has no double).
fn half_life_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "paceLambda"])?;
    let rate = number_member(req, "paceLambda")?.float();
    let seconds = if rate <= 0.0 {
        Value::Null
    } else {
        float_json(steady_math::ln(2.0) / rate)
    };
    Ok(json!({ "seconds": seconds }))
}

// ---------------------------------------------------------------------------
// pacing.pace.accept: the pace in force, kept in the caller's store
// ---------------------------------------------------------------------------

/// The answer of `accept`: the shape every limit uses (`allowed`, `reasons`,
/// `numbers`), with `pace`, `storedPace`, `changed` and `candidates` added.
/// `allowed` is set in one place, in `limit_record::answer`: true only with
/// no reason.
fn accept_answer(
    reasons: &[&str],
    pace: Option<&Map<String, Value>>,
    stored: Option<&Map<String, Value>>,
    changed: bool,
    candidates: &[Vec<&str>],
) -> Value {
    let mut answer = limit_record::answer(reasons, None);
    answer["pace"] = json!(pace);
    answer["storedPace"] = json!(stored);
    answer["changed"] = json!(changed);
    answer["candidates"] = json!(candidates);
    answer
}

/// The pace a stored record holds. None when the text is not a record this
/// core wrote for this key.
fn read_pace(text: &str, key: &str) -> Option<(u64, Map<String, Value>)> {
    let record = limit_record::read(text, key)?;
    if record.fields.len() != 4 {
        return None;
    }
    let pace = record.fields.get("pace")?.as_object()?;
    matches!(epoch_number(pace), Ok(Some(_))).then(|| (record.n, pace.clone()))
}

/// True when a record governs all the activity the keeper keeps a pace for:
/// its scope is missing, null or an empty list (all activity), or a list of
/// names that holds every class of the keeper's scope. A scope of any other
/// shape names nothing this keeper can trust, so the record is not taken.
fn covers(record: &Map<String, Value>, keeper: &BTreeSet<String>) -> bool {
    let own: BTreeSet<&str> = match record.get("scope") {
        None | Some(Value::Null) => BTreeSet::new(),
        Some(Value::Array(items)) => {
            let names: Option<BTreeSet<&str>> = items.iter().map(Value::as_str).collect();
            match names {
                Some(names) => names,
                None => return false,
            }
        }
        Some(_) => return false,
    };
    own.is_empty() || (!keeper.is_empty() && keeper.iter().all(|c| own.contains(c.as_str())))
}

/// One `accept` candidate: the reasons it is not taken, and its record when
/// there is none. Each candidate is JSON text, read here on its own with the
/// same strict reader as a request (no name twice in one object, at most
/// 128 levels deep, whole numbers in 64 bits, no lone surrogate), and at
/// most 4 MiB long. A candidate that cannot be read gets
/// `malformed_candidate`, and the others are still looked at.
///
/// The holders sign the record without its `proof` (see `content_digest`),
/// so a `proof` is taken off before anything else: only what the holders
/// signed is judged, stored and given back. A record that could not be
/// stored under `key` gets `limit_record_full` in its own entry.
fn judge_candidate(
    candidate: &Value,
    policy: &Quorum,
    keys: &Map<String, Value>,
    proofs: &Proofs,
    keeper: &BTreeSet<String>,
    key: &str,
) -> (Vec<&'static str>, Option<Value>) {
    let malformed = || (vec![MALFORMED_CANDIDATE], None);
    let Some(text) = candidate
        .as_str()
        .filter(|t| t.len() <= MAX_CANDIDATE_BYTES)
    else {
        return malformed();
    };
    let Ok(candidate) = crate::authority_state::parse_json_no_duplicates(text) else {
        return malformed();
    };
    let Ok(members) = object(&candidate, &["record", "endorsements"]) else {
        return malformed();
    };
    let (Some(Value::Object(mut fields)), Some(endorsements)) = (
        members.get("record").cloned(),
        members.get("endorsements").and_then(Value::as_array),
    ) else {
        return malformed();
    };
    fields.shift_remove("proof");
    // A record with no epoch number or start time that can be read is never
    // in force.
    if !matches!(epoch_number(&fields), Ok(Some(_)))
        || record_time(fields.get("effectiveFrom")).is_none()
    {
        return malformed();
    }
    let covered = covers(&fields, keeper);
    let record = Value::Object(fields);
    let Ok(mut reasons) = verify_epoch(&record, endorsements, policy, keys, proofs, true) else {
        return malformed();
    };
    if !covered {
        reasons.push(SCOPE_MISMATCH);
    }
    if reasons.is_empty() {
        let mut stored = Map::new();
        stored.insert("pace".into(), record.clone());
        if !limit_record::fits(key, stored) {
            reasons.push(limit_record::FULL);
        }
    }
    let taken = reasons.is_empty().then_some(record);
    (reasons, taken)
}

/// True when every rate of a pace record can be read: its base rate, and
/// each rate by class. A pace is stored only then.
fn rates_readable(record: &Map<String, Value>) -> bool {
    read_rate(record.get("paceLambda")).is_some()
        && match record.get("classOverrides") {
            None | Some(Value::Null) => true,
            Some(Value::Object(rates)) => rates.values().all(|v| read_rate(Some(v)).is_some()),
            Some(_) => false,
        }
}

/// `{"policy", "holderPublicKeys", "candidates", "at", "scope"?,
/// "floorEpoch"?, "newKeeper"?, "stored"?, "mldsaKeys"?,
/// "requirePostQuantum"?}`: check each candidate epoch,
/// choose the one in force against the stored one, and store it when it
/// changed.
///
/// Each candidate is the JSON text of `{"record", "endorsements"}`, as the
/// host received it. The core reads each text on its own, so one that
/// cannot be read gets `malformed_candidate` and never stops another. An
/// entry that is not text is never read and gets `malformed_candidate` too.
/// A record's `proof` is taken off first, since the holders sign the record
/// without it. A record too large to store gets `limit_record_full` in its
/// own entry. Only a candidate that a quorum signed, and whose scope covers the
/// keeper's scope, is looked at. The stored pace stays in force until a
/// higher epoch replaces it, so an older or slower pace never comes back,
/// and a clock set back drops nothing. A pace is stored only when its rates
/// can be read; otherwise the answer refuses with `invalid_pace_rate`.
///
/// The pace is kept under the quorum's holders, its minimum and the
/// keeper's scope. A change to any of them (a holder replaced, a higher
/// minimum, a scope with a class more or less) finds nothing stored. So
/// when nothing is stored, the caller must say where the keeper starts, and
/// the answer refuses with `floor_needed` when it does not. Send
/// `floorEpoch`, the epoch the old keeper last accepted (1 or more), or
/// `"newKeeper": true` for a keeper that never had a pace. No epoch below
/// the floor is taken. A `floorEpoch` of 0 or below is refused as an error
/// on every call, so a wrapper that fills in a number nobody chose fails
/// at once. A wrapper never fills in either member on its own: it sends one
/// only when its caller gave it. Where a pace is stored, its epoch is the
/// floor, and `newKeeper` changes nothing.
///
/// `storedPace` is the pace the store holds as far as this answer knows:
/// the one read, or the new one once the swap is done. It is null when
/// nothing was stored or the store could not be read. A refusal never means
/// "use your default rate": keep the last pace you had, or the stricter of
/// that and your rate for a stale pace.
///
/// It answers in the loop of `limit_record.rs`: `read` with `ifFailed`,
/// `swap` with `ifSwapped`, `ifFailed` and `ifBusy`, or `done`. When no pace
/// is in force the answer refuses with `no_pace_in_force`.
fn accept_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &[
            "fn",
            "policy",
            "holderPublicKeys",
            "candidates",
            "at",
            "scope",
            "floorEpoch",
            "newKeeper",
            "stored",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let policy = quorum(req.get("policy").unwrap_or(&Value::Null))?;
    let keys = object_member(req, "holderPublicKeys")?;
    let proofs = Proofs::of(req)?;
    let moment = time_member(req, "at")?;
    let start = accept_floor(req)?;
    let scope: BTreeSet<String> = strings_member(req, "scope")?.into_iter().collect();
    let mut holders = policy.holders.clone();
    holders.sort();
    let named = json!({ "holders": holders, "minimum": policy.minimum, "scope": scope });
    let key = limit_record::key("pace", &named);

    let mut verified = Vec::new();
    let mut candidates = Vec::new();
    for candidate in array_member(req, "candidates")? {
        let (reasons, record) = judge_candidate(candidate, &policy, keys, &proofs, &scope, &key);
        verified.extend(record);
        candidates.push(reasons);
    }
    let not_read = |reason: &str| accept_answer(&[reason], None, None, false, &candidates);

    let text = match limit_record::stored(request, &key)? {
        Stored::NotRead => {
            return Ok(limit_record::ask_read(
                &key,
                not_read(limit_record::UNAVAILABLE),
            ))
        }
        Stored::NotText => return Ok(limit_record::done(not_read(limit_record::UNREADABLE))),
        Stored::Nothing => None,
        Stored::Text(text) => Some(text),
    };
    let (count, last) = match text {
        None => (0, None),
        Some(text) => match read_pace(text, &key) {
            Some((count, pace)) => (count, Some(pace)),
            None => return Ok(limit_record::done(not_read(limit_record::UNREADABLE))),
        },
    };
    // Nothing stored under this key: the caller must say where the keeper
    // starts, so a changed quorum or scope never takes an older epoch.
    if last.is_none() && start.is_none() {
        return Ok(limit_record::done(not_read(FLOOR_NEEDED)));
    }
    // With a pace stored, its epoch is the floor (see `select_epoch`).
    let floor = start.unwrap_or(-1);
    let refused = |reason: &str| accept_answer(&[reason], None, last.as_ref(), false, &candidates);
    let last_value = last.clone().map(Value::Object);
    let Some(chosen) = select_epoch(&verified, moment, floor, last_value.as_ref())? else {
        return Ok(limit_record::done(refused(NO_PACE_IN_FORCE)));
    };
    // A pace whose rate cannot be read would let a verifier fall back on a
    // rate of its own, so it is never stored or given as in force.
    if !rates_readable(&chosen) {
        return Ok(limit_record::done(refused(BAD_PACE_RATE)));
    }
    if last.as_ref() == Some(&chosen) {
        return Ok(limit_record::done(accept_answer(
            &[],
            Some(&chosen),
            Some(&chosen),
            false,
            &candidates,
        )));
    }
    let mut fields = Map::new();
    fields.insert("pace".into(), Value::Object(chosen.clone()));
    let Some(new) = count
        .checked_add(1)
        .and_then(|next| limit_record::write(&key, next, fields))
    else {
        return Ok(limit_record::done(refused(limit_record::FULL)));
    };
    Ok(limit_record::ask_swap(Swap {
        key,
        old: text.map(str::to_owned),
        new,
        keep_until: None,
        if_swapped: accept_answer(&[], Some(&chosen), Some(&chosen), true, &candidates),
        if_failed: refused(limit_record::UNAVAILABLE),
        if_busy: refused(limit_record::BUSY),
    }))
}

// ---------------------------------------------------------------------------
// pacing.loadAuth
// ---------------------------------------------------------------------------

/// The tensors of a request: `[{"name", "bytes"}]`, bytes in base64.
fn tensors(req: &Map<String, Value>) -> Result<Vec<(String, Vec<u8>)>> {
    let items = match given(req, "tensors") {
        Some(Value::Array(items)) => items,
        _ => return fail("\"tensors\" must be a list"),
    };
    if items.is_empty() {
        return fail("a parameter set must contain at least one tensor");
    }
    items
        .iter()
        .map(|item| {
            let item = object(item, &["name", "bytes"])
                .map_err(|_| CoreError::Json("each tensor must be a (name, bytes) pair".into()))?;
            let name = item.get("name").and_then(Value::as_str);
            let bytes = item
                .get("bytes")
                .and_then(Value::as_str)
                .and_then(|b| STANDARD.decode(b).ok());
            match (name, bytes) {
                (Some(name), Some(bytes)) => Ok((name.to_string(), bytes)),
                _ => fail("each tensor must be a (name, bytes) pair"),
            }
        })
        .collect()
}

/// The digest of a parameter set: tensors sorted by name, each with its
/// name, its length and its bytes.
fn tensor_digest(mut tensors: Vec<(String, Vec<u8>)>) -> Result<String> {
    tensors.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    hasher.update(b"vouch-pacing-tensors/v1\x00");
    for (name, payload) in &tensors {
        let name_len = u32::try_from(name.len())
            .map_err(|_| CoreError::Json("a tensor name is too long".into()))?;
        hasher.update(name_len.to_be_bytes());
        hasher.update(name.as_bytes());
        hasher.update((payload.len() as u64).to_be_bytes());
        hasher.update(payload);
    }
    Ok(mb64(&hasher.finalize()))
}

/// The identifier the parameters name themselves by.
fn weight_identifier(tensor_digest: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"vouch-pacing-weight-id/v1\x00");
    hasher.update(tensor_digest.as_bytes());
    format!("urn:vouch:weights:{}", mb64(&hasher.finalize()))
}

/// `{"tensors"}` to `{"digest"}`.
fn tensor_digest_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "tensors"])?;
    Ok(json!({ "digest": tensor_digest(tensors(req)?)? }))
}

/// `{"tensorDigest"}` to `{"identifier"}`.
fn derive_identifier_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "tensorDigest"])?;
    match given(req, "tensorDigest").and_then(Value::as_str) {
        Some(d) if !d.is_empty() => Ok(json!({ "identifier": weight_identifier(d) })),
        _ => fail("\"tensorDigest\" is required"),
    }
}

/// `{"tensors"}` to `{"identifier"}`.
fn identifier_for_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "tensors"])?;
    let digest = tensor_digest(tensors(req)?)?;
    Ok(json!({ "identifier": weight_identifier(&digest) }))
}

/// `{"weightIdentifier", "envelope", "decayLambda", "anchoredAt",
/// "initialStanding"?, "conditions"?, "parentIdentifier"?,
/// "runtimeClasses"?}` to `{"record"}`: the unsigned load authorization.
fn load_authorization_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &[
            "fn",
            "weightIdentifier",
            "envelope",
            "decayLambda",
            "anchoredAt",
            "initialStanding",
            "conditions",
            "parentIdentifier",
            "runtimeClasses",
        ],
    )?;
    let identifier = text_member(req, "weightIdentifier")?;
    if !identifier.starts_with("urn:vouch:weights:") {
        return fail("\"weightIdentifier\" must be a derived weights identifier");
    }
    let rate = match given(req, "decayLambda").and_then(num) {
        Some(n) if n.float().is_finite() && n.float() >= 0.0 => n.float(),
        _ => return fail("\"decayLambda\" must be non-negative"),
    };
    let envelope = match given(req, "envelope") {
        Some(Value::Object(e)) if !e.is_empty() => e.clone(),
        _ => return fail("\"envelope\" must be a non-empty object"),
    };
    let anchored = time_member(req, "anchoredAt")?;
    let initial = match given(req, "initialStanding") {
        None => 1.0,
        Some(_) => rate_member(req, "initialStanding")?.float(),
    };
    let mut record = Map::new();
    record.insert("type".into(), "VouchLoadAuthorization".into());
    record.insert("weightIdentifier".into(), identifier.into());
    record.insert("envelope".into(), Value::Object(envelope));
    record.insert("decayLambda".into(), float_json(rate));
    record.insert("anchoredAt".into(), iso(anchored).into());
    record.insert("initialStanding".into(), float_json(initial));
    if let Some(conditions) = given(req, "conditions") {
        let conditions = conditions
            .as_object()
            .ok_or_else(|| CoreError::Json("\"conditions\" must be an object of strings".into()))?;
        if !conditions.is_empty() {
            if conditions.values().any(|v| !v.is_string()) {
                return fail("\"conditions\" must be an object of strings");
            }
            record.insert("conditions".into(), Value::Object(conditions.clone()));
        }
    }
    match given(req, "parentIdentifier") {
        None => {}
        Some(Value::String(s)) if s.is_empty() => {}
        Some(Value::String(s)) => {
            record.insert("parentIdentifier".into(), s.clone().into());
        }
        Some(_) => return fail("\"parentIdentifier\" must be a string"),
    }
    let runtimes = strings_member(req, "runtimeClasses")?;
    if !runtimes.is_empty() {
        record.insert("runtimeClasses".into(), json!(runtimes));
    }
    Ok(json!({ "record": record }))
}

/// `{"record"}` to `{"digest"}`.
fn authorization_digest_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "record"])?;
    let record = req.get("record").unwrap_or(&Value::Null);
    Ok(json!({ "digest": content_digest(record)? }))
}

/// `{"holder", "record", "validFrom", "id"?}` to `{"credential"}`: one
/// holder's endorsement of a load authorization, unsigned.
fn endorse_authorization_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "holder", "record", "validFrom", "id"])?;
    let record = req.get("record").unwrap_or(&Value::Null);
    let digest = content_digest(record)?;
    let holder = text_member(req, "holder")?;
    let subject = json!({
        "id": digest,
        "holder": holder,
        "weightIdentifier": record.get("weightIdentifier").cloned().unwrap_or(Value::Null),
    });
    let credential = unsigned_credential(
        req,
        text_member(req, "holder")?,
        AUTHORIZATION_ENDORSEMENT_TYPE,
        subject,
    )?;
    Ok(json!({ "credential": credential }))
}

/// `{"runtime", "runtimeClass", "configuration", "validFrom", "id"?}` to
/// `{"credential"}`: a runtime's statement of its own class and setup,
/// unsigned.
fn runtime_attestation_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &[
            "fn",
            "runtime",
            "runtimeClass",
            "configuration",
            "validFrom",
            "id",
        ],
    )?;
    let runtime = text_member(req, "runtime")?;
    let class = text_member(req, "runtimeClass")?;
    let configuration = given(req, "configuration")
        .filter(|c| c.is_object())
        .ok_or_else(|| CoreError::Json("\"configuration\" must be an object".into()))?;
    let subject = json!({
        "id": runtime,
        "runtimeClass": class,
        "configurationDigest": digest_of(configuration),
    });
    let credential = unsigned_credential(
        req,
        text_member(req, "runtime")?,
        RUNTIME_ATTESTATION_TYPE,
        subject,
    )?;
    Ok(json!({ "credential": credential }))
}

/// The rank of a consequence class, or `None` when the value is not one.
fn rank(v: &Value) -> Option<usize> {
    let s = v.as_str()?;
    CONSEQUENCE_ORDER.iter().position(|c| *c == s)
}

/// The envelope in force at a standing: numbers scale down, lists and other
/// values stay, and the highest class narrows to what the standing permits.
fn attenuate_envelope(
    envelope: &Map<String, Value>,
    standing: Num,
    table: &[(String, Num)],
) -> Result<Map<String, Value>> {
    if standing.float() < 0.0 {
        return fail("\"standing\" must be non-negative");
    }
    let factor = {
        let s = standing.float();
        if s < 1.0 {
            s
        } else {
            1.0
        }
    };
    let allowed = permitted_classes(standing, table);
    let mut derived = Map::new();
    for (key, value) in envelope {
        let out = if key == "maxConsequenceClass" {
            match (allowed.last(), rank(value)) {
                (None, _) | (_, None) => Value::Null,
                (Some(top), Some(authorized)) => {
                    let permitted = CONSEQUENCE_ORDER.iter().position(|c| c == top).unwrap_or(0);
                    Value::from(CONSEQUENCE_ORDER[authorized.min(permitted)])
                }
            }
        } else {
            match (value, num(value)) {
                (Value::Bool(_), _) => value.clone(),
                (_, Some(Num::Int(i))) => {
                    // Python: int(value * factor), the product as a float.
                    let scaled = (i as f64 * factor).trunc();
                    whole_json(scaled as i128)
                        .ok_or_else(|| CoreError::Json("an envelope number is too large".into()))?
                }
                (_, Some(Num::Float(f))) => float_json(f * factor),
                _ => value.clone(),
            }
        };
        derived.insert(key.clone(), out);
    }
    Ok(derived)
}

/// `{"envelope", "standing", "thresholds"?}` to `{"envelope"}`.
fn attenuate_envelope_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "envelope", "standing", "thresholds"])?;
    let envelope = object_member(req, "envelope")?;
    let standing = number_member(req, "standing")?;
    let table = thresholds(req)?;
    Ok(json!({ "envelope": attenuate_envelope(envelope, standing, &table)? }))
}

/// Whether `derived` grants nothing that `authorized` does not. A new key,
/// a value of another kind or a longer list counts as more.
fn is_attenuation(derived: &Value, authorized: &Value) -> Result<bool> {
    let (Some(derived), Some(authorized)) = (derived.as_object(), authorized.as_object()) else {
        return Ok(false);
    };
    if derived.keys().any(|k| !authorized.contains_key(k)) {
        return Ok(false);
    }
    for (key, value) in derived {
        let original = &authorized[key.as_str()];
        if key == "maxConsequenceClass" {
            if value.is_null() {
                continue;
            }
            match (rank(value), rank(original)) {
                (Some(v), Some(o)) if v <= o => {}
                _ => return Ok(false),
            }
        } else if value.is_boolean() || original.is_boolean() {
            if !py_eq(value, original) {
                return Ok(false);
            }
        } else if let (Some(v), Some(o)) = (num(value), num(original)) {
            // Python: value > original + 1e-9, with the sum as a float.
            let limit = Num::Float(o.float() + 1e-9);
            if !matches!(cmp_num(v, limit), Some(Ordering::Less | Ordering::Equal)) {
                return Ok(false);
            }
        } else if let (Some(v), Some(o)) = (value.as_array(), original.as_array()) {
            let allowed: BTreeSet<String> = o.iter().map(py_str).collect::<Result<_>>()?;
            for item in v {
                if !allowed.contains(&py_str(item)?) {
                    return Ok(false);
                }
            }
        } else if !py_eq(value, original) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `{"derived", "authorized"}` to `{"attenuation"}`.
fn is_attenuation_json(request: &Value) -> Result<Value> {
    let req = object(request, &["fn", "derived", "authorized"])?;
    let derived = req.get("derived").unwrap_or(&Value::Null);
    let authorized = req.get("authorized").unwrap_or(&Value::Null);
    Ok(json!({ "attenuation": is_attenuation(derived, authorized)? }))
}

/// A number from a signed record that must be finite and zero or more.
fn non_negative_finite(v: Option<&Value>) -> Option<f64> {
    let n = num(v?)?.float();
    (n.is_finite() && n >= 0.0).then_some(n)
}

/// `{"record", "endorsements", "policy", "holderPublicKeys", "tensors",
/// "deploymentClass", "at", "paceLambda"?, "thresholds"?, "runtimeClass"?,
/// "mldsaKeys"?, "requirePostQuantum"?}`
/// to `{"admitted", "standing", "envelope", "reasons"}`: whether these
/// exact parameters may be loaded now, and under what envelope.
fn check_load_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &[
            "fn",
            "record",
            "endorsements",
            "policy",
            "holderPublicKeys",
            "tensors",
            "deploymentClass",
            "at",
            "paceLambda",
            "thresholds",
            "runtimeClass",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let policy = quorum(req.get("policy").unwrap_or(&Value::Null))?;
    let keys = object_member(req, "holderPublicKeys")?;
    let endorsements = array_member(req, "endorsements")?;
    let proofs = Proofs::of(req)?;
    let deployment = text_member(req, "deploymentClass")?;
    let at = time_member(req, "at")?;
    let table = thresholds(req)?;
    let runtime = match given(req, "runtimeClass") {
        None => Value::Null,
        Some(_) => Value::String(text_member(req, "runtimeClass")?.to_string()),
    };
    let pace = given(req, "paceLambda").map(num);
    let recomputed = weight_identifier(&tensor_digest(tensors(req)?)?);
    let Some(record) = req.get("record").and_then(Value::as_object) else {
        return fail("\"record\" must be an object");
    };
    if record.get("weightIdentifier").and_then(Value::as_str) != Some(recomputed.as_str()) {
        return Ok(load_decision(0.0, json!({}), vec![IDENTIFIER_MISMATCH]));
    }

    let mut reasons: Vec<&'static str> = Vec::new();
    let digest = content_digest(&Value::Object(record.clone()))?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for endorsement in endorsements {
        let (subject, holder) = endorsement_subject(endorsement)?;
        let Some(holder) = policy.holds(&holder) else {
            continue;
        };
        if let Some(why) = proofs.refusal(
            endorsement,
            By::Named(&holder),
            keys.get(&holder),
            AUTHORIZATION_ENDORSEMENT_TYPE,
        )? {
            reasons.push(endorsement_words(why));
            continue;
        }
        if endorsement.get("issuer").and_then(Value::as_str) != Some(holder.as_str())
            || subject.get("id").and_then(Value::as_str) != Some(digest.as_str())
        {
            reasons.push(INVALID_ENDORSEMENT);
            continue;
        }
        seen.insert(holder);
    }
    if seen.len() < policy.minimum {
        reasons.push(QUORUM_NOT_MET);
    }

    match record.get("runtimeClasses") {
        Some(v) if !crate::grant_chain::truthy(Some(v)) => {}
        None => {}
        // Only a list names runtimes: any other value admits none.
        Some(Value::Array(permitted)) => {
            if !permitted.iter().any(|p| py_eq(p, &runtime)) {
                reasons.push(RUNTIME_NOT_ATTESTED);
            }
        }
        Some(_) => reasons.push(RUNTIME_NOT_ATTESTED),
    }

    let refused = |mut reasons: Vec<&'static str>, reason: &'static str, standing: f64| {
        reasons.push(reason);
        Ok(load_decision(standing, json!({}), reasons))
    };
    let Some(anchored) = record_time(record.get("anchoredAt")) else {
        return refused(reasons, MALFORMED_RECORD, 0.0);
    };
    let initial = match record.get("initialStanding") {
        None => Some(1.0),
        Some(v) => non_negative_finite(Some(v)),
    };
    let (Some(record_rate), Some(initial)) =
        (non_negative_finite(record.get("decayLambda")), initial)
    else {
        return refused(reasons, MALFORMED_RECORD, 0.0);
    };
    // Before the anchor nothing is admitted, whatever the thresholds say.
    if at < anchored {
        return refused(reasons, NOT_YET_ANCHORED, 0.0);
    }
    let mut rate = record_rate;
    if let Some(pace) = pace {
        match pace.map(Num::float) {
            Some(p) if p.is_finite() && p >= 0.0 => rate = py_max(rate, p),
            _ => return refused(reasons, BAD_PACE_RATE, 0.0),
        }
    }
    let standing = effective_standing(anchored, initial, rate, at);
    let envelope = match record.get("envelope") {
        Some(Value::Object(e)) if !e.is_empty() => e,
        _ => return refused(reasons, MALFORMED_RECORD, standing),
    };
    let derived = attenuate_envelope(envelope, Num::Float(standing), &table)?;
    if !is_attenuation(
        &Value::Object(derived.clone()),
        &Value::Object(envelope.clone()),
    )? {
        reasons.push(NOT_ATTENUATION);
    }
    let authorized = envelope.get("maxConsequenceClass").and_then(rank);
    let wanted = CONSEQUENCE_ORDER.iter().position(|c| *c == deployment);
    match (threshold(&table, deployment), wanted, authorized) {
        (Some(limit), Some(wanted), Some(top)) => {
            if wanted > top {
                reasons.push(CLASS_NOT_IN_ENVELOPE);
            } else if !at_least(Num::Float(standing), *limit) {
                reasons.push(STANDING_TOO_LOW);
            }
        }
        _ => reasons.push(CLASS_NOT_IN_ENVELOPE),
    }
    Ok(load_decision(standing, Value::Object(derived), reasons))
}

/// The answer of `checkLoad`. It admits only when there is no reason.
fn load_decision(standing: f64, envelope: Value, reasons: Vec<&'static str>) -> Value {
    json!({
        "admitted": reasons.is_empty(),
        "standing": float_json(standing),
        "envelope": envelope,
        "reasons": reasons,
    })
}
