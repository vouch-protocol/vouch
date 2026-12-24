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

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::steady_math;

const ENDORSEMENT_TYPE: &str = "VouchPaceEpochEndorsement";
const AUTHORIZATION_ENDORSEMENT_TYPE: &str = "VouchLoadAuthorizationEndorsement";
const RUNTIME_ATTESTATION_TYPE: &str = "VouchRuntimeAttestation";

const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";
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

const RECORD_UNREADABLE: &str = "limit_record_unreadable";
const RECORD_FULL: &str = "limit_record_full";
const STORE_UNAVAILABLE: &str = "limit_store_unavailable";
const STORE_BUSY: &str = "limit_store_busy";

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
    RECORD_UNREADABLE,
    RECORD_FULL,
    STORE_UNAVAILABLE,
    STORE_BUSY,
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

/// The largest stored record, in bytes, as for every other limit.
const MAX_RECORD_BYTES: usize = 1024 * 1024;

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
    f == f.trunc() && f.abs() >= 9.223_372_036_854_775_808e18
}

/// A whole number, as Python's `isinstance(x, int)` (not a bool).
fn whole(v: &Value, name: &str) -> Result<Option<i128>> {
    match num(v) {
        Some(Num::Int(i)) => Ok(Some(i)),
        Some(Num::Float(f)) if maybe_large_whole(f) => {
            fail(format!("{name} is a whole number too large to read"))
        }
        _ => Ok(None),
    }
}

/// A number member that must be finite and zero or more.
fn rate_member(req: &Map<String, Value>, name: &str) -> Result<Num> {
    match given(req, name).and_then(num) {
        Some(n) if n.float().is_finite() && n.float() >= 0.0 => Ok(n),
        _ => fail(format!("{name} must be a non-negative number")),
    }
}

/// A number member that must be there.
fn number_member(req: &Map<String, Value>, name: &str) -> Result<Num> {
    match given(req, name).and_then(num) {
        Some(n) if n.float().is_finite() => Ok(n),
        _ => fail(format!("{name} must be a number")),
    }
}

fn text_member<'a>(req: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    given(req, name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("{name} must be a string")))
}

/// A protocol time, in whole microseconds since 1970, as Python's
/// `datetime` holds it (digits past the sixth are checked, then dropped).
fn time_member(req: &Map<String, Value>, name: &str) -> Result<i128> {
    let text = given(req, name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("{name} must be a protocol time")))?;
    let ns = crate::time::parse_protocol_time_ns(text)
        .map_err(|_| CoreError::Json(format!("{name} must be a protocol time")))?;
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
                    .ok_or_else(|| CoreError::Json(format!("{name} must be a list of strings")))
            })
            .collect(),
        Some(_) => fail(format!("{name} must be a list of strings")),
    }
}

fn object_member<'a>(req: &'a Map<String, Value>, name: &str) -> Result<&'a Map<String, Value>> {
    given(req, name)
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::Json(format!("{name} must be an object")))
}

fn array_member<'a>(req: &'a Map<String, Value>, name: &str) -> Result<&'a Vec<Value>> {
    given(req, name)
        .and_then(Value::as_array)
        .ok_or_else(|| CoreError::Json(format!("{name} must be a list")))
}

// ---------------------------------------------------------------------------
// Python's view of JSON values
// ---------------------------------------------------------------------------

/// Python's truth of a value: empty, zero, false and null are false.
fn truthy(v: &Value) -> bool {
    crate::grant_chain::truthy(Some(v))
}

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
fn py_eq(a: &Value, b: &Value) -> bool {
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

/// The text Python's `json.dumps(value, sort_keys=True)` writes, with the
/// given separators: names in order, non-ASCII letters escaped, floats as
/// Python's `repr` writes them.
fn py_dumps(v: &Value, item_sep: &str, key_sep: &str) -> Result<String> {
    if crate::attenuation::json_nesting_exceeds(v, MAX_NESTING) {
        return fail("a value nests too deep to read");
    }
    let mut out = String::new();
    dumps_into(v, item_sep, key_sep, &mut out);
    Ok(out)
}

fn dumps_into(v: &Value, item_sep: &str, key_sep: &str, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(_) => match num(v) {
            Some(Num::Float(f)) => out.push_str(&crate::grant_chain::py_repr_float(f)),
            _ => out.push_str(&v.to_string()),
        },
        Value::String(s) => dumps_text(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                dumps_into(item, item_sep, key_sep, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort();
            out.push('{');
            for (i, name) in names.iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                dumps_text(name, out);
                out.push_str(key_sep);
                dumps_into(&members[name.as_str()], item_sep, key_sep, out);
            }
            out.push('}');
        }
    }
}

/// A string as Python's `json.dumps` writes it with `ensure_ascii`.
fn dumps_text(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Digests and unsigned credentials
// ---------------------------------------------------------------------------

fn mb64(bytes: &[u8]) -> String {
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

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

/// A random `urn:uuid:` name, version 4.
fn uuid_urn() -> Result<String> {
    let mut b = [0u8; 16];
    crate::random::fill(&mut b).map_err(|e| CoreError::Crypto(format!("{e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// An unsigned pacing credential, as Python's `base_credential` makes it
/// before the proof. `issuer`, `validFrom` and the optional `id` come from
/// the request.
fn unsigned_credential(
    req: &Map<String, Value>,
    issuer_member: &str,
    kind: &str,
    subject: Value,
) -> Result<Value> {
    let issuer = text_member(req, issuer_member)?;
    let valid_from = time_member(req, "validFrom")?;
    let id = match given(req, "id") {
        None => uuid_urn()?,
        Some(Value::String(s)) if s.is_empty() => uuid_urn()?,
        Some(Value::String(s)) => s.clone(),
        Some(_) => return fail("id must be a string"),
    };
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1, PACING_CONTEXT_V1],
        "type": ["VerifiableCredential", kind],
        "id": id,
        "issuer": issuer,
        "validFrom": iso(valid_from),
        "credentialSubject": subject,
    }))
}

/// Python's `type_list`: the declared types of a credential. An error where
/// Python raises (a type that is a number or `true`).
fn type_list(credential: &Map<String, Value>) -> Result<Vec<Value>> {
    match credential.get("type") {
        Some(v) if !truthy(v) => Ok(Vec::new()),
        None => Ok(Vec::new()),
        Some(Value::String(s)) => Ok(vec![Value::String(s.clone())]),
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(Value::Object(members)) => Ok(members.keys().cloned().map(Value::String).collect()),
        Some(_) => fail("a credential type must be a string or a list"),
    }
}

/// Python's `proof_carries_context`: a proof that carries an `@context`
/// other than the credential's own.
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
            .is_some_and(|own| !py_eq(own, context))
    })
}

/// Python's `verify_credential`: the proof and the declared type of one
/// pacing credential. False on anything malformed. An error only where
/// Python raises.
fn verify_credential(credential: &Value, key: Option<&Value>, kind: &str) -> Result<bool> {
    let Some(members) = credential.as_object() else {
        return Ok(false);
    };
    if crate::attenuation::json_nesting_exceeds(credential, MAX_NESTING) {
        return Ok(false);
    }
    if !type_list(members)?.iter().any(|t| t.as_str() == Some(kind)) {
        return Ok(false);
    }
    if proof_carries_context(members) {
        return Ok(false);
    }
    let Some(key) = key.filter(|k| !k.is_null()) else {
        return Ok(false);
    };
    let crate::decision::KeyEntry::Ed25519(raw) = crate::decision::key_entry_from_json(key) else {
        return Ok(false);
    };
    Ok(crate::proof_json::verify_eddsa(credential, &raw).unwrap_or(false))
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
        return fail("policy must be an object with holders and minimum");
    }
    let members = object(v, &["holders", "minimum"])?;
    if !matches!(members.get("holders"), Some(Value::Array(_))) {
        return fail("policy.holders must be a list of strings");
    }
    let holders = strings_member(members, "holders")?;
    let minimum = match given(members, "minimum").map(|m| whole(m, "minimum")) {
        Some(Ok(Some(m))) => m,
        Some(Err(e)) => return Err(e),
        _ => return fail("policy.minimum must be a whole number"),
    };
    if minimum < 1 {
        return fail("quorum minimum must be at least 1");
    }
    if minimum > holders.len() as i128 {
        return fail("quorum minimum exceeds the number of holders");
    }
    if holders.iter().collect::<BTreeSet<_>>().len() != holders.len() {
        return fail("holders must be distinct");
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
        Some(v) if !truthy(v) => Map::new(),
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
        _ => return fail("epoch must be a non-negative int"),
    };
    let rate = match given(req, "paceLambda").and_then(num) {
        Some(n) if n.float().is_finite() && n.float() >= 0.0 => n.float(),
        _ => return fail("pace_lambda must be a non-negative number"),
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
            .ok_or_else(|| CoreError::Json("classOverrides must be an object".into()))?;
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
        Some(_) => return fail("statement must be a string"),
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
    let credential = unsigned_credential(req, "holder", ENDORSEMENT_TYPE, subject)?;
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
fn verify_epoch(
    record: &Value,
    endorsements: &[Value],
    policy: &Quorum,
    keys: &Map<String, Value>,
) -> Result<Vec<&'static str>> {
    let mut reasons = Vec::new();
    let digest = content_digest(record)?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for endorsement in endorsements {
        let (subject, holder) = endorsement_subject(endorsement)?;
        let Some(holder) = policy.holds(&holder) else {
            reasons.push(NOT_A_HOLDER);
            continue;
        };
        if !verify_credential(endorsement, keys.get(&holder), ENDORSEMENT_TYPE)? {
            reasons.push(INVALID_ENDORSEMENT);
            continue;
        }
        if endorsement.get("issuer").and_then(Value::as_str) != Some(holder.as_str()) {
            reasons.push(INVALID_ENDORSEMENT);
            continue;
        }
        if subject.get("id").and_then(Value::as_str) != Some(digest.as_str()) {
            reasons.push(DIGEST_MISMATCH);
            continue;
        }
        if !seen.insert(holder) {
            reasons.push(DUPLICATE_HOLDER);
            continue;
        }
    }
    if seen.len() < policy.minimum {
        reasons.push(QUORUM_NOT_MET);
    }
    Ok(reasons)
}

/// `{"record", "endorsements", "policy", "holderPublicKeys"}` to
/// `{"reasons"}`. No reasons means a quorum of distinct named holders
/// signed this exact record.
fn verify_epoch_json(request: &Value) -> Result<Value> {
    let req = object(
        request,
        &["fn", "record", "endorsements", "policy", "holderPublicKeys"],
    )?;
    let policy = quorum(req.get("policy").unwrap_or(&Value::Null))?;
    let keys = object_member(req, "holderPublicKeys")?;
    let endorsements = array_member(req, "endorsements")?;
    let record = req.get("record").unwrap_or(&Value::Null);
    let reasons = verify_epoch(record, endorsements, &policy, keys)?;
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

/// A record's base rate, its rates by class, and whether every one could be
/// read.
fn rates_of(record: &Map<String, Value>) -> (Option<f64>, BTreeMap<String, f64>, bool) {
    let base = read_rate(record.get("paceLambda"));
    let overrides = match record.get("classOverrides") {
        Some(v) if !truthy(v) => return (base, BTreeMap::new(), base.is_some()),
        None => return (base, BTreeMap::new(), base.is_some()),
        Some(Value::Object(o)) => o,
        Some(_) => return (base, BTreeMap::new(), false),
    };
    let mut rates = BTreeMap::new();
    for (name, value) in overrides {
        if let Some(rate) = read_rate(Some(value)) {
            rates.insert(name.clone(), rate);
        }
    }
    let readable = base.is_some() && rates.len() == overrides.len();
    (base, rates, readable)
}

/// The activity classes a record governs. Empty means all activity.
fn scope_of(record: &Map<String, Value>) -> Result<BTreeSet<String>> {
    match record.get("scope") {
        Some(Value::Array(items)) => items.iter().map(py_str).collect(),
        _ => Ok(BTreeSet::new()),
    }
}

/// The stricter of two records with one epoch number, or a new record that
/// takes the stricter part of each: Python's `_stricter`. A rate that cannot
/// be read never counts against one that can.
fn stricter(one: &Map<String, Value>, other: &Map<String, Value>) -> Result<Map<String, Value>> {
    let sides = [(one, rates_of(one)), (other, rates_of(other))];
    let base = sides
        .iter()
        .filter_map(|(_, (b, _, _))| *b)
        .fold(None, |best: Option<f64>, b| {
            Some(best.map_or(b, |a| py_max(a, b)))
        });
    let names: BTreeSet<&String> = sides.iter().flat_map(|(_, (_, r, _))| r.keys()).collect();
    let mut rates: BTreeMap<String, f64> = BTreeMap::new();
    for name in names {
        let mut best: Option<f64> = None;
        for (_, (own_base, own, _)) in &sides {
            // Python's `own_base or 0.0`: a base of -0.0 counts as 0.0 too.
            let fallback = own_base.filter(|b| *b != 0.0).unwrap_or(0.0);
            let rate = own.get(name).copied().unwrap_or(fallback);
            best = Some(best.map_or(rate, |a| py_max(a, rate)));
        }
        rates.insert(name.clone(), best.unwrap_or(0.0));
    }
    let scopes = [scope_of(one)?, scope_of(other)?];
    let scope: BTreeSet<String> = if scopes.iter().all(|s| !s.is_empty()) {
        scopes[0].union(&scopes[1]).cloned().collect()
    } else {
        BTreeSet::new()
    };
    for (record, (own_base, own, readable)) in &sides {
        let same_rates = rates
            .iter()
            .all(|(name, rate)| own.get(name).copied().or(*own_base) == Some(*rate));
        if *readable && *own_base == base && same_rates && scope_of(record)? == scope {
            return Ok((*record).clone());
        }
    }
    // The other members come from one of the two, the same one in any order.
    let first = if py_dumps(&Value::Object(other.clone()), ", ", ": ")?
        < py_dumps(&Value::Object(one.clone()), ", ", ": ")?
    {
        other
    } else {
        one
    };
    let mut merged = first.clone();
    merged.insert("paceLambda".into(), base.map_or(Value::Null, float_json));
    merged.insert("scope".into(), json!(scope.into_iter().collect::<Vec<_>>()));
    let rates: Map<String, Value> = rates
        .into_iter()
        .map(|(name, rate)| (name, float_json(rate)))
        .collect();
    merged.insert("classOverrides".into(), Value::Object(rates));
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
/// force until a higher epoch replaces it.
fn select_epoch(
    records: &[Value],
    moment: i128,
    floor: i128,
    last_accepted: Option<&Value>,
) -> Result<Option<Map<String, Value>>> {
    let mut floor = floor;
    let mut best: Option<Map<String, Value>> = None;
    if let Some(last) = last_accepted.filter(|v| truthy(v)) {
        let number = match last.as_object() {
            Some(record) => epoch_number(record)?,
            None => None,
        };
        let Some(number) = number else {
            return fail("last_accepted is not a pace epoch record");
        };
        if number >= floor {
            best = last.as_object().cloned();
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
        best = Some(match best {
            None => record.clone(),
            Some(current) => {
                let current_number = epoch_number(&current)?.unwrap_or(-1);
                if number > current_number {
                    record.clone()
                } else if number == current_number {
                    stricter(&current, record)?
                } else {
                    current
                }
            }
        });
    }
    Ok(best)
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
            None => fail("floorEpoch must be a whole number"),
        },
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
            _ => return fail("maxAgeSeconds must be a whole number"),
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
                return fail("record must be a pace epoch record or null");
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
        return fail("initial_standing must be non-negative");
    }
    let rate = number_member(req, "paceLambda")?;
    if rate.float() < 0.0 {
        return fail("pace_lambda must be non-negative");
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
        Some(v) if !truthy(v) => Ok(default_thresholds()),
        Some(_) => fail("thresholds must be an object"),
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
    let Some(limit) = threshold(&table, class) else {
        return fail(format!(
            "unknown consequence class: {}",
            crate::grant_chain::py_repr_str(class)
        ));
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

/// The answer of `accept`, in the shape every limit uses.
fn accept_answer(
    allowed: bool,
    reasons: &[&str],
    pace: Option<&Map<String, Value>>,
    changed: bool,
    candidates: &[Vec<&str>],
) -> Value {
    json!({
        "allowed": allowed,
        "reasons": reasons,
        "pace": pace,
        "changed": changed,
        "candidates": candidates,
    })
}

/// The stored record: its count and the pace in it. `Err(())` when it is
/// not a record this core wrote for this key.
fn read_pace_record(text: &str, key: &str) -> core::result::Result<(u64, Map<String, Value>), ()> {
    if text.len() > MAX_RECORD_BYTES {
        return Err(());
    }
    let record = crate::authority_state::parse_json_no_duplicates(text).map_err(|_| ())?;
    let members = record.as_object().ok_or(())?;
    let format = members.get("format").and_then(Value::as_u64);
    let count = members.get("n").and_then(Value::as_u64);
    let pace = members.get("pace").and_then(Value::as_object);
    let (Some(1), Some(count), Some(pace)) = (format, count, pace) else {
        return Err(());
    };
    if members.len() != 4 || members.get("key").and_then(Value::as_str) != Some(key) {
        return Err(());
    }
    if !matches!(epoch_number(pace), Ok(Some(_))) {
        return Err(());
    }
    // The one text a record has: a repeated name or a stray space is not it.
    if py_dumps(&record, ",", ":").map_err(|_| ())? != text {
        return Err(());
    }
    Ok((count, pace.clone()))
}

/// The text of a record: sorted JSON with no spaces, ASCII only, as every
/// limit writes it. `n` goes up by one with each change, so an old text
/// never comes back.
fn write_pace_record(key: &str, count: u64, pace: &Map<String, Value>) -> Result<Option<String>> {
    let record = json!({ "format": 1, "key": key, "n": count, "pace": pace });
    let text = py_dumps(&record, ",", ":")?;
    Ok((text.len() <= MAX_RECORD_BYTES).then_some(text))
}

/// `{"policy", "holderPublicKeys", "candidates", "at", "scope"?,
/// "floorEpoch"?, "stored"?}`: check each candidate epoch, choose the one in
/// force against the stored one, and store it when it changed.
///
/// Each candidate is `{"record", "endorsements"}`. Only one that a quorum
/// signed is looked at. The stored pace stays in force until a higher epoch
/// replaces it, so an older or slower pace never comes back, and a clock
/// set back drops nothing.
///
/// Answers, as every limit: `{"next":"read","key"}`, then
/// `{"next":"swap","key","old","new","keepUntil":null,"ifSwapped","ifFailed"}`
/// or `{"next":"done","answer"}`. An answer is `{"allowed", "reasons",
/// "pace", "changed", "candidates"}`, with the reasons of each candidate
/// that was not taken.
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
            "stored",
        ],
    )?;
    let policy = quorum(req.get("policy").unwrap_or(&Value::Null))?;
    let keys = object_member(req, "holderPublicKeys")?;
    let moment = time_member(req, "at")?;
    let floor = floor_member(req)?;
    let scope: BTreeSet<String> = strings_member(req, "scope")?.into_iter().collect();
    let mut holders = policy.holders.clone();
    holders.sort();
    let named = json!({ "holders": holders, "minimum": policy.minimum, "scope": scope });
    let digest = Sha256::digest(crate::jcs::canonicalize(&named));
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let key = format!("vouch-limit:pace:{hex}");

    let mut verified = Vec::new();
    let mut candidates = Vec::new();
    for candidate in array_member(req, "candidates")? {
        let candidate = object(candidate, &["record", "endorsements"])?;
        let record = candidate.get("record").unwrap_or(&Value::Null);
        let endorsements = array_member(candidate, "endorsements")?;
        let reasons = verify_epoch(record, endorsements, &policy, keys)?;
        if reasons.is_empty() {
            verified.push(record.clone());
        }
        candidates.push(reasons);
    }

    let Some(stored) = given(req, "stored") else {
        return Ok(json!({ "next": "read", "key": key }));
    };
    let stored = stored
        .as_object()
        .filter(|s| s.len() == 1)
        .and_then(|s| s.get(&key))
        .ok_or_else(|| CoreError::Json(format!("stored must hold the text of {key} only")))?;
    let refuse = |reason: &str| {
        json!({
            "next": "done",
            "answer": accept_answer(false, &[reason], None, false, &candidates),
        })
    };
    let (old, count, last) = match stored {
        Value::Null => (Value::Null, 0, None),
        Value::String(text) => match read_pace_record(text, &key) {
            Ok((count, pace)) => (Value::String(text.clone()), count, Some(pace)),
            Err(()) => return Ok(refuse(RECORD_UNREADABLE)),
        },
        _ => return fail("a stored record must be text or null"),
    };
    let last_value = last.clone().map(Value::Object);
    let chosen = select_epoch(&verified, moment, floor, last_value.as_ref())?;
    let Some(chosen) = chosen else {
        return Ok(json!({
            "next": "done",
            "answer": accept_answer(true, &[], None, false, &candidates),
        }));
    };
    if last.as_ref() == Some(&chosen) {
        return Ok(json!({
            "next": "done",
            "answer": accept_answer(true, &[], Some(&chosen), false, &candidates),
        }));
    }
    let Some(next) = count.checked_add(1) else {
        return Ok(refuse(RECORD_FULL));
    };
    let Some(new) = write_pace_record(&key, next, &chosen)? else {
        return Ok(refuse(RECORD_FULL));
    };
    Ok(json!({
        "next": "swap",
        "key": key,
        "old": old,
        "new": new,
        "keepUntil": null,
        "ifSwapped": accept_answer(true, &[], Some(&chosen), true, &candidates),
        "ifFailed": accept_answer(false, &[STORE_UNAVAILABLE], None, false, &candidates),
    }))
}

// ---------------------------------------------------------------------------
// pacing.loadAuth
// ---------------------------------------------------------------------------

/// The tensors of a request: `[{"name", "bytes"}]`, bytes in base64.
fn tensors(req: &Map<String, Value>) -> Result<Vec<(String, Vec<u8>)>> {
    let items = match given(req, "tensors") {
        Some(Value::Array(items)) => items,
        _ => return fail("tensors must be a list"),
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
        _ => fail("tensor_digest is required"),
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
        return fail("weight_identifier must be a derived weights identifier");
    }
    let rate = match given(req, "decayLambda").and_then(num) {
        Some(n) if n.float().is_finite() && n.float() >= 0.0 => n.float(),
        _ => return fail("decay_lambda must be non-negative"),
    };
    let envelope = match given(req, "envelope") {
        Some(Value::Object(e)) if !e.is_empty() => e.clone(),
        _ => return fail("envelope must be a non-empty object"),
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
            .ok_or_else(|| CoreError::Json("conditions must be an object of strings".into()))?;
        if !conditions.is_empty() {
            if conditions.values().any(|v| !v.is_string()) {
                return fail("conditions must be an object of strings");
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
        Some(_) => return fail("parentIdentifier must be a string"),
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
    let credential = unsigned_credential(req, "holder", AUTHORIZATION_ENDORSEMENT_TYPE, subject)?;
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
        .ok_or_else(|| CoreError::Json("configuration must be an object".into()))?;
    let subject = json!({
        "id": runtime,
        "runtimeClass": class,
        "configurationDigest": digest_of(configuration),
    });
    let credential = unsigned_credential(req, "runtime", RUNTIME_ATTESTATION_TYPE, subject)?;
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
        return fail("standing must be non-negative");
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
/// "deploymentClass", "at", "paceLambda"?, "thresholds"?, "runtimeClass"?}`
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
        ],
    )?;
    let policy = quorum(req.get("policy").unwrap_or(&Value::Null))?;
    let keys = object_member(req, "holderPublicKeys")?;
    let endorsements = array_member(req, "endorsements")?;
    let deployment = text_member(req, "deploymentClass")?;
    let at = time_member(req, "at")?;
    let table = thresholds(req)?;
    let runtime = match given(req, "runtimeClass") {
        None => Value::Null,
        Some(_) => Value::String(text_member(req, "runtimeClass")?.to_string()),
    };
    let pace = match given(req, "paceLambda") {
        None => None,
        Some(v) => Some(num(v)),
    };
    let recomputed = weight_identifier(&tensor_digest(tensors(req)?)?);
    let Some(record) = req.get("record").and_then(Value::as_object) else {
        return fail("record must be an object");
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
        if !verify_credential(
            endorsement,
            keys.get(&holder),
            AUTHORIZATION_ENDORSEMENT_TYPE,
        )? {
            reasons.push(INVALID_ENDORSEMENT);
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
        Some(v) if !truthy(v) => {}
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
