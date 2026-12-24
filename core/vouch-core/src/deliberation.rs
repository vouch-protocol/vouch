//! Proof of deliberation: announce a risky action, wait, then act.
//!
//! Some actions cannot be undone: wiring money, deleting with no backup,
//! publishing. For those you want the pause before the action, so it runs in
//! two steps:
//!
//! 1. `commitIntent`: the agent signs an announcement (a
//!    `VouchIntentCredential`). It names the action, how hard the action is to
//!    undo (its class), how long to wait, and who may object. A digest fixes
//!    the exact action.
//! 2. `execute`: after the wait, the agent signs a `VouchExecuteCredential`
//!    for that announcement.
//!
//! In between, anyone the announcement names may sign a `VouchVetoCredential`
//! with `vetoIntent`.
//!
//! `checkExecution` checks it all on the checker's own clock (`now`). A risky
//! action also needs a witness for the start of its wait: the time the checker
//! first saw the announcement (`seenAt`), an escrow receipt or a public log
//! receipt. Without one it is refused, unless the caller turns that off with
//! `requireWitness: false`. [`REQUIRE_WITNESS_BY_DEFAULT`] is the one place
//! that sets the default.
//!
//! Each record is an ordinary `eddsa-jcs-2022` Verifiable Credential, written
//! as the Python reference writes it. The proof of an announcement and of an
//! execution must name a key of the record's own issuer. Keys in requests are
//! standard base64 of the raw 32 bytes; an empty text is a key that checks
//! nothing.
//!
//! What stays with the caller: the keys (take them from a source you trust),
//! the class (it is the agent's own word; compare it with your own rule for
//! that kind of action), collecting vetoes before the check, and keeping the
//! ids of the executions you accepted, so that each counts once.
//!
//! Nothing here reads a file, the clock or the network. The host gives every
//! time.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// The type of an announcement.
pub const INTENT_TYPE: &str = "VouchIntentCredential";
/// The type of the record that the action was done.
pub const EXECUTE_TYPE: &str = "VouchExecuteCredential";
/// The type of a no from someone who may stop the action.
pub const VETO_TYPE: &str = "VouchVetoCredential";
/// How the action and the announcement are hashed.
pub const DIGEST_ALGORITHM: &str = "sha-256-jcs";

/// An action that can be undone at no cost. It needs no wait.
pub const CLASS_REVERSIBLE: &str = "reversible";
/// An action that can be undone at a cost. It needs no wait.
pub const CLASS_REVERSIBLE_COSTLY: &str = "reversible-costly";
/// Money that cannot be brought back.
pub const CLASS_IRREVERSIBLE_FINANCIAL: &str = "irreversible-financial";
/// Something deleted or broken for good.
pub const CLASS_IRREVERSIBLE_DESTRUCTIVE: &str = "irreversible-destructive";
/// Something sent out that cannot be called back.
pub const CLASS_IRREVERSIBLE_EXTERNAL: &str = "irreversible-external";

const KNOWN_CLASSES: [&str; 5] = [
    CLASS_REVERSIBLE,
    CLASS_REVERSIBLE_COSTLY,
    CLASS_IRREVERSIBLE_FINANCIAL,
    CLASS_IRREVERSIBLE_DESTRUCTIVE,
    CLASS_IRREVERSIBLE_EXTERNAL,
];

/// Whether a risky action needs a witness for the start of its wait when the
/// caller does not say (`requireWitness`). This is the one place to change it.
pub const REQUIRE_WITNESS_BY_DEFAULT: bool = true;

/// The execution's signature does not hold under the key given.
pub const REASON_INVALID_PROOF: &str = "invalid_proof";
/// The record is not a `VouchExecuteCredential`.
pub const REASON_NOT_EXECUTE: &str = "not_execute_credential";
/// The execution is for another announcement or another action.
pub const REASON_INTENT_MISMATCH: &str = "intent_mismatch";
/// The execution is signed by someone other than the agent that announced it.
pub const REASON_UNAUTHORIZED_EXECUTOR: &str = "unauthorized_executor";
/// The wait is not over.
pub const REASON_WINDOW_NOT_ELAPSED: &str = "challenge_window_not_elapsed";
/// Someone the announcement names said no.
pub const REASON_VETOED: &str = "vetoed";
/// No key given checked the announcement's signature.
pub const REASON_INTENT_NOT_CHECKED: &str = "intent_not_checked";
/// The announcement of a risky action sets no wait that can be read.
pub const REASON_WINDOW_MISSING: &str = "window_missing";
/// The closing time is later than the checker's clock.
pub const REASON_CLOSED_IN_FUTURE: &str = "closed_in_future";
/// Nobody but the agent says when the wait of a risky action began.
pub const REASON_WINDOW_NOT_WITNESSED: &str = "window_not_witnessed";
/// A named person's no came without that person's key. The answer carries
/// whose: `veto_not_checked:issuer=<did>`.
pub const REASON_VETO_NOT_CHECKED: &str = "veto_not_checked";
/// The same action was also announced with more care.
pub const REASON_INTENT_WEAKENED: &str = "intent_weakened";
/// A time in the announcement or the execution cannot be read.
pub const REASON_MALFORMED_TIME: &str = "malformed_time";
/// A public log's tree head does not hold up.
pub const REASON_INVALID_TREE_HEAD: &str = "invalid_signed_tree_head";
/// A public log's receipt does not show the announcement in the log.
pub const REASON_INCLUSION_FAILED: &str = "inclusion_failed";

/// How deep a record may nest and still be checked, as in the reference.
pub(crate) const MAX_NESTING: usize = 128;
const NS: i128 = 1_000_000_000;

// ---------------------------------------------------------------------------
// Reading requests and records
// ---------------------------------------------------------------------------

pub(crate) fn refused(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

/// A key from a request. Text that is not a key the strict Ed25519 rules
/// take (an empty text, the wrong length, a weak point) checks nothing.
#[derive(Clone)]
pub(crate) enum Key {
    Usable(Vec<u8>),
    Unusable,
}

impl Key {
    /// Standard base64 text. Anything else is an error in the request.
    pub(crate) fn read(value: &Value, name: &str) -> Result<Key> {
        let text = value
            .as_str()
            .ok_or_else(|| refused(format!("{name} must be text (standard base64)")))?;
        let raw = STANDARD
            .decode(text)
            .map_err(|_| refused(format!("{name} is not standard base64")))?;
        Ok(match crate::proof_json::ed25519_public_key_problem(&raw) {
            None => Key::Usable(raw),
            Some(_) => Key::Unusable,
        })
    }

    /// The raw bytes, empty for a key that checks nothing.
    fn raw(&self) -> &[u8] {
        match self {
            Key::Usable(raw) => raw,
            Key::Unusable => &[],
        }
    }
}

/// A member that must be there and not null.
pub(crate) fn required<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    request
        .get(name)
        .filter(|v| !v.is_null())
        .ok_or_else(|| refused(format!("{name} is required")))
}

/// A member that may be left out; null counts as left out.
pub(crate) fn present<'a>(request: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    request.get(name).filter(|v| !v.is_null())
}

fn optional_key(request: &Map<String, Value>, name: &str) -> Result<Option<Key>> {
    present(request, name)
        .map(|v| Key::read(v, name))
        .transpose()
}

fn text<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    required(request, name)?
        .as_str()
        .ok_or_else(|| refused(format!("{name} must be text")))
}

/// A protocol time from the host, as exact nanoseconds.
fn time(request: &Map<String, Value>, name: &str) -> Result<i128> {
    crate::time::parse_protocol_time_ns(text(request, name)?)
}

fn list<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a [Value]> {
    match present(request, name) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(refused("vetoes and otherIntents are lists of credentials")),
    }
}

/// The object at `names` inside `value`; None when there is none.
pub(crate) fn obj<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Map<String, Value>> {
    let mut at = value;
    for name in names {
        at = at.get(name)?;
    }
    at.as_object()
}

pub(crate) fn get<'a>(map: Option<&'a Map<String, Value>>, name: &str) -> Option<&'a Value> {
    map.and_then(|m| m.get(name))
}

pub(crate) fn has_type(credential: &Value, name: &str) -> bool {
    match credential.get("type") {
        Some(Value::String(t)) => t == name,
        Some(Value::Array(types)) => types.iter().any(|t| t.as_str() == Some(name)),
        _ => false,
    }
}

fn issuer(credential: &Value) -> Option<&str> {
    crate::credentials::issuer_did(credential)
}

/// Python's truth of a JSON value: null, false, 0, "", [] and {} are false.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

pub(crate) fn too_deep(value: &Value) -> bool {
    crate::attenuation::json_nesting_exceeds(value, MAX_NESTING)
}

/// A good `eddsa-jcs-2022` proof made with `key`.
fn signed_by(credential: &Value, key: Option<&Key>) -> bool {
    let Some(Key::Usable(raw)) = key else {
        return false;
    };
    credential.is_object()
        && !too_deep(credential)
        && matches!(crate::proof_json::verify_eddsa(credential, raw), Ok(true))
}

/// [`signed_by`], and the proof names a key of the record's own issuer
/// (`assertionMethod`), so the key and the name on the record agree.
fn signed_as_issuer(credential: &Value, key: Option<&Key>) -> bool {
    let named = match (issuer(credential), credential.get("proof")) {
        (Some(did), Some(proof)) => crate::credentials::proof_bound_to_issuer(proof, did),
        _ => false,
    };
    named && signed_by(credential, key)
}

pub(crate) fn mb64(bytes: &[u8]) -> String {
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// A wait in whole seconds. A number of 2^64 or more is `Rounded`: the JSON
/// reader keeps such a number only to the nearest double, so it may stand for
/// another whole number close by.
#[derive(Clone, Copy, Debug)]
enum Wait {
    Exact(u64),
    Rounded(f64),
}

impl Wait {
    /// A wait: a whole number of seconds, zero or more. None for anything
    /// else (a fraction, a negative number, text, true or false).
    fn read(value: &Value) -> Option<Wait> {
        let Value::Number(n) = value else {
            return None;
        };
        if let Some(whole) = n.as_u64() {
            return Some(Wait::Exact(whole));
        }
        if n.as_i64().is_some() {
            return None;
        }
        let f = n.as_f64()?;
        if !f.is_finite() || crate::float::fract(f) != 0.0 || f < 0.0 {
            return None;
        }
        if f < 18_446_744_073_709_551_616.0 {
            Some(Wait::Exact(f as u64))
        } else {
            Some(Wait::Rounded(f))
        }
    }

    fn is_zero(self) -> bool {
        matches!(self, Wait::Exact(0))
    }

    /// In nanoseconds. A rounded wait is longer than any two protocol times
    /// are apart, so it never ends.
    fn ns(self) -> i128 {
        match self {
            Wait::Exact(s) => i128::from(s) * NS,
            Wait::Rounded(_) => i128::MAX,
        }
    }

    /// True when this wait is surely at least `other`. Two rounded waits
    /// that read the same may differ, so they answer false.
    fn surely_at_least(self, other: Wait) -> bool {
        match (self, other) {
            (Wait::Exact(a), Wait::Exact(b)) => a >= b,
            (Wait::Exact(_), Wait::Rounded(_)) => false,
            (Wait::Rounded(_), Wait::Exact(_)) => true,
            (Wait::Rounded(a), Wait::Rounded(b)) => a > b,
        }
    }
}

/// The people who may object. Absent or null is nobody; None when it is not
/// a list of text.
fn dids(value: Option<&Value>) -> Option<Vec<&str>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(Value::as_str).collect(),
        Some(_) => None,
    }
}

/// True if the class must wait before the action: anything but the two
/// reversible classes, text or not.
pub fn requires_window(class: Option<&Value>) -> bool {
    !matches!(
        class.and_then(Value::as_str),
        Some(CLASS_REVERSIBLE | CLASS_REVERSIBLE_COSTLY)
    )
}

/// The digest that fixes an action: multibase SHA-256 of its canonical JSON.
pub fn action_digest(intent: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent);
    if !intent.is_object() {
        return Err(refused("intent must be a JSON object"));
    }
    Ok(mb64(&Sha256::digest(crate::jcs::canonicalize(intent))))
}

/// The digest that names one announcement: multibase SHA-256 of its
/// canonical JSON without the proof. It covers the wait and the class. Keep
/// the time you first saw an announcement under it, and give it to an escrow.
pub fn announcement_digest(credential: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let Some(members) = credential.as_object() else {
        return Err(refused("the announcement must be a JSON object"));
    };
    let mut unsigned = members.clone();
    unsigned.remove("proof");
    Ok(mb64(&Sha256::digest(crate::jcs::canonicalize(
        &Value::Object(unsigned),
    ))))
}

fn is_action(intent: Option<&Value>, digest: &str) -> bool {
    intent
        .and_then(|i| action_digest(i).ok())
        .is_some_and(|d| d == digest)
}

/// The digest of the announced action. None when there is none, or when the
/// action shown is not the one the digest fixes.
fn announced_digest(subject: Option<&Map<String, Value>>) -> Option<String> {
    let digest = get(subject, "actionDigest")
        .and_then(|d| d.get("digest"))
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())?;
    is_action(get(subject, "intent"), digest).then(|| digest.to_string())
}

// ---------------------------------------------------------------------------
// Making the three records
// ---------------------------------------------------------------------------

/// The request members of a builder: the signing ones and `extra`.
fn members_with(extra: &[&'static str]) -> Vec<&'static str> {
    let mut all = vec![
        "fn",
        "seed",
        "issuerDid",
        "verificationMethod",
        "credentialId",
        "created",
    ];
    all.extend_from_slice(extra);
    all
}

/// The credential's id: the one given, else a fresh `urn:uuid:` id.
fn credential_id(request: &Map<String, Value>) -> Result<String> {
    match present(request, "credentialId") {
        None => crate::issuance::new_credential_id(),
        Some(Value::String(id)) if id.is_empty() => crate::issuance::new_credential_id(),
        Some(Value::String(id)) => Ok(id.clone()),
        Some(_) => Err(refused("credentialId must be text")),
    }
}

/// The start of every record: contexts, types, id, issuer and `validFrom`.
fn record(
    request: &Map<String, Value>,
    kind: &str,
    valid_from: &str,
) -> Result<Map<String, Value>> {
    let mut credential = Map::new();
    credential.insert(
        "@context".into(),
        json!([
            crate::reasoning::VC_CONTEXT_V2,
            crate::reasoning::VOUCH_CONTEXT_V1
        ]),
    );
    credential.insert("type".into(), json!(["VerifiableCredential", kind]));
    credential.insert("id".into(), Value::String(credential_id(request)?));
    credential.insert("issuer".into(), json!(text(request, "issuerDid")?));
    credential.insert("validFrom".into(), json!(valid_from));
    Ok(credential)
}

/// Sign `credential` with the request's seed, or hand it back unsigned for
/// the host to sign (proof rules `prepare` and `attach`). The proof's
/// `created` is the request's, else `valid_from`.
fn finish(
    request: &Map<String, Value>,
    credential: Map<String, Value>,
    valid_from: &str,
) -> Result<Value> {
    let method = text(request, "verificationMethod")?;
    let created = match present(request, "created") {
        None => valid_from.to_string(),
        Some(Value::String(created)) => created.clone(),
        Some(_) => return Err(refused("created must be text")),
    };
    let mut credential = Value::Object(credential);
    let Some(seed) = present(request, "seed") else {
        return Ok(credential);
    };
    let seed = seed
        .as_str()
        .ok_or_else(|| refused("seed must be text (standard base64)"))?;
    let mut raw = zeroize::Zeroizing::new(Vec::with_capacity(48));
    STANDARD
        .decode_vec(seed, &mut raw)
        .map_err(|_| refused("seed is not standard base64"))?;
    let options = crate::data_integrity::BuildProofOptions::new(method, created);
    let proof = crate::data_integrity::build_proof(&credential, &raw, &options)?;
    if let Some(members) = credential.as_object_mut() {
        members.insert("proof".into(), proof);
    }
    Ok(credential)
}

/// A list of DIDs or places as the reference takes it: one text is a list
/// of one; absent or null is an empty list.
fn listed(value: Option<&Value>) -> Result<Vec<Value>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(one)) => Ok(vec![Value::String(one.clone())]),
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => Ok(items.clone()),
        Some(_) => Err(refused("vetoAuthorities and broadcast are lists of text")),
    }
}

/// `{"seed"?, "issuerDid", "verificationMethod", "intent",
/// "reversibilityClass", "minSeconds"? (0), "vetoAuthorities"?,
/// "broadcast"?, "opensAt", "credentialId"?, "created"?}` to the
/// announcement. Without a seed the answer is the unsigned announcement, for
/// the host to sign.
pub(crate) fn commit_intent_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let r = object(
        request,
        &members_with(&[
            "intent",
            "reversibilityClass",
            "minSeconds",
            "vetoAuthorities",
            "broadcast",
            "opensAt",
        ]),
    )?;
    let Some(intent) = r
        .get("intent")
        .filter(|i| i.is_object() && truthy(i.get("action")) && truthy(i.get("target")))
    else {
        return Err(refused(
            "intent must be a JSON object with at least action and target",
        ));
    };
    let class = required(r, "reversibilityClass")?;
    let class = class
        .as_str()
        .filter(|c| KNOWN_CLASSES.contains(c))
        .ok_or_else(|| refused(format!("unknown reversibility class: {class}")))?;
    // Left out means no wait. Null is refused, as the reference refuses it.
    let wait = match r.get("minSeconds") {
        None => 0,
        Some(v) => match Wait::read(v) {
            Some(Wait::Exact(seconds)) => seconds,
            _ => {
                return Err(refused(
                    "minSeconds must be a whole number of seconds, zero or more, below 2^64",
                ))
            }
        },
    };
    if !matches!(class, CLASS_REVERSIBLE | CLASS_REVERSIBLE_COSTLY) && wait == 0 {
        return Err(refused(format!(
            "class {class:?} is irreversible and requires minSeconds > 0"
        )));
    }
    let opened = crate::issuance::format_protocol_time(time(r, "opensAt")?)?;

    let mut window = Map::new();
    window.insert("minSeconds".into(), json!(wait));
    window.insert("opensAt".into(), json!(opened));
    window.insert(
        "vetoAuthorities".into(),
        Value::Array(listed(r.get("vetoAuthorities"))?),
    );
    if truthy(r.get("broadcast")) {
        window.insert(
            "broadcast".into(),
            Value::Array(listed(r.get("broadcast"))?),
        );
    }
    let mut credential = record(r, INTENT_TYPE, &opened)?;
    credential.insert(
        "credentialSubject".into(),
        json!({
            "intent": intent,
            "actionDigest": {"algorithm": DIGEST_ALGORITHM, "digest": action_digest(intent)?},
            "reversibilityClass": class,
            "challengeWindow": window,
        }),
    );
    finish(r, credential, &opened)
}

/// `{"credential", "publicKey"}` to `{"ok", "subject"}`: the announcement is
/// signed under the key by the agent it names, and the action shown is the
/// one its digest fixes.
pub(crate) fn verify_intent_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let r = object(request, &["fn", "credential", "publicKey"])?;
    let credential = required(r, "credential")?;
    let key = Key::read(required(r, "publicKey")?, "publicKey")?;
    let subject = obj(credential, &["credentialSubject"]);
    let ok = has_type(credential, INTENT_TYPE)
        && signed_as_issuer(credential, Some(&key))
        && announced_digest(subject).is_some();
    let subject = match subject {
        Some(subject) if ok => Value::Object(subject.clone()),
        _ => Value::Null,
    };
    Ok(json!({"ok": ok, "subject": subject}))
}

/// The action digest an announcement fixes, read without checking anything.
/// A builder refuses a record that has none.
fn digest_to_act_on(intent: &Value, what: &str) -> Result<Value> {
    get(obj(intent, &["credentialSubject"]), "actionDigest")
        .and_then(|d| d.get("digest"))
        .filter(|d| truthy(Some(d)))
        .cloned()
        .ok_or_else(|| refused(format!("intent credential has no action digest{what}")))
}

/// `{"seed"?, "issuerDid", "verificationMethod", "intentCredential",
/// "reason"? (""), "validFrom", "credentialId"?, "created"?}` to the veto.
pub(crate) fn veto_intent_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let r = object(
        request,
        &members_with(&["intentCredential", "reason", "validFrom"]),
    )?;
    let digest = digest_to_act_on(required(r, "intentCredential")?, " to veto")?;
    let reason = match r.get("reason") {
        None => String::new(),
        Some(Value::String(reason)) => reason.clone(),
        Some(_) => return Err(refused("reason must be text")),
    };
    let valid_from = crate::issuance::format_protocol_time(time(r, "validFrom")?)?;
    let mut credential = record(r, VETO_TYPE, &valid_from)?;
    credential.insert(
        "credentialSubject".into(),
        json!({
            "intentDigest": {"algorithm": DIGEST_ALGORITHM, "digest": digest},
            "decision": "block",
            "reason": reason,
        }),
    );
    finish(r, credential, &valid_from)
}

/// `{"seed"?, "issuerDid", "verificationMethod", "intentCredential",
/// "closedAt", "credentialId"?, "created"?}` to the execution. It names the
/// announcement and repeats its action and digest.
pub(crate) fn execute_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let r = object(request, &members_with(&["intentCredential", "closedAt"]))?;
    let intent = required(r, "intentCredential")?;
    let digest = digest_to_act_on(intent, "")?;
    let closed = crate::issuance::format_protocol_time(time(r, "closedAt")?)?;
    let action = obj(intent, &["credentialSubject", "intent"])
        .cloned()
        .unwrap_or_default();
    let mut credential = record(r, EXECUTE_TYPE, &closed)?;
    credential.insert(
        "credentialSubject".into(),
        json!({
            "intentRef": intent.get("id").cloned().unwrap_or(Value::Null),
            "intentDigest": {"algorithm": DIGEST_ALGORITHM, "digest": digest},
            "intent": action,
            "windowEvidence": {"mode": "timestamp", "closedAt": closed},
        }),
    );
    finish(r, credential, &closed)
}

// ---------------------------------------------------------------------------
// Checking an execution
// ---------------------------------------------------------------------------

/// The time a witness gives, in nanoseconds; or the reason it does not hold.
type Witness = core::result::Result<i128, String>;

fn no(reason: &str) -> Witness {
    Err(reason.to_string())
}

/// When an escrow took in the announcement's digest.
fn escrow_time(receipt: &Value, key: Option<&Key>, intent: &Value) -> Witness {
    use crate::reasoning::{
        REASON_ESCROW_AGENT_MISMATCH, REASON_ESCROW_DIGEST_MISMATCH, REASON_ESCROW_INVALID,
    };
    let Some(Key::Usable(raw)) = key else {
        return no(REASON_ESCROW_INVALID);
    };
    if !receipt.is_object() || too_deep(receipt) {
        return no(REASON_ESCROW_INVALID);
    }
    let (ok, subject) = crate::reasoning::verify_escrow_receipt(receipt, raw);
    let Some(subject) = subject.filter(|_| ok) else {
        return no(REASON_ESCROW_INVALID);
    };
    if subject.get("agent").and_then(Value::as_str) != issuer(intent) {
        return no(REASON_ESCROW_AGENT_MISMATCH);
    }
    let committed = subject.get("committedDigest").and_then(Value::as_str);
    match announcement_digest(intent) {
        Ok(digest) if committed == Some(digest.as_str()) => {}
        _ => return no(REASON_ESCROW_DIGEST_MISMATCH),
    }
    subject
        .get("depositedAt")
        .and_then(Value::as_str)
        .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
        .ok_or_else(|| REASON_ESCROW_INVALID.to_string())
}

/// Ask the public log rules whether the tree head holds the entry with this
/// digest. `Ok(None)` is a yes. An error, or an answer that is not
/// `{"reason": null | text}`, is `Err`.
fn log_inclusion(
    head_text: &str,
    digest: &str,
    index: &Value,
    proof: &Value,
    key: &[u8],
) -> core::result::Result<Option<String>, ()> {
    let answer = crate::transparency::check_inclusion_json(&json!({
        "fn": "checkInclusion",
        "digest": digest,
        "index": index,
        "treeHead": head_text,
        "proof": proof,
        "logPublicKey": STANDARD.encode(key),
    }))
    .map_err(|_| ())?;
    match answer.get("reason") {
        Some(Value::Null) => Ok(None),
        Some(Value::String(reason)) if !reason.is_empty() => Ok(Some(reason.clone())),
        _ => Err(()),
    }
}

/// When a public log signed a tree head that holds the announcement. The
/// receipt is `{"index", "proof", "sth"}`; the log's entry is the whole
/// announcement, proof included.
fn log_time(receipt: &Value, key: Option<&Key>, intent: &Value) -> Witness {
    let empty = Value::Object(Map::new());
    let head = receipt
        .get("sth")
        .filter(|h| h.is_object())
        .unwrap_or(&empty);
    let Some(Key::Usable(raw)) = key else {
        return no(REASON_INVALID_TREE_HEAD);
    };
    if too_deep(head) {
        return no(REASON_INVALID_TREE_HEAD);
    }
    let Some(signed_at) = head
        .get("validFrom")
        .and_then(Value::as_str)
        .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
    else {
        return no(REASON_INVALID_TREE_HEAD);
    };
    if get(obj(head, &["credentialSubject"]), "treeSize").is_some_and(Value::is_boolean) {
        return no(REASON_INVALID_TREE_HEAD);
    }
    let Ok(head_text) = serde_json::to_string(head) else {
        return no(REASON_INVALID_TREE_HEAD);
    };
    let digest = mb64(&Sha256::digest(crate::jcs::canonicalize(intent)));
    // The head's own signature comes first. Ask about place 0 with no steps:
    // the answer speaks for the head whatever the receipt holds.
    match log_inclusion(&head_text, &digest, &json!(0), &json!([]), raw) {
        Ok(Some(reason)) if reason == REASON_INVALID_TREE_HEAD => {
            return no(REASON_INVALID_TREE_HEAD)
        }
        Err(()) => return no(REASON_INVALID_TREE_HEAD),
        _ => {}
    }
    let index = receipt.get("index").filter(|i| i.is_u64() || i.is_i64());
    let steps = receipt.get("proof").filter(|p| p.is_array());
    let (Some(index), Some(steps)) = (index, steps) else {
        return no(REASON_INCLUSION_FAILED);
    };
    match log_inclusion(&head_text, &digest, index, steps, raw) {
        Ok(None) => Ok(signed_at),
        Ok(Some(reason)) => Err(reason),
        Err(()) => no(REASON_INCLUSION_FAILED),
    }
}

/// A receipt and the key of whoever signed it, each when given.
type Receipt<'a> = (Option<&'a Value>, Option<&'a Key>);

/// The checker's witnesses for an execution.
struct Witnesses<'a> {
    seen_at: Option<&'a Value>,
    escrow: Receipt<'a>,
    log: Receipt<'a>,
}

type Reader = fn(&Value, Option<&Key>, &Value) -> Witness;

/// The latest time a witness gives: `Ok(None)` with no witness, `Err` with
/// the reason when a witness does not hold up. The agent cannot be its own
/// witness. A `seenAt` that is not a protocol time is an error.
fn witnessed(
    intent: &Value,
    agent_keys: [Option<&Key>; 2],
    w: &Witnesses,
) -> Result<core::result::Result<Option<i128>, String>> {
    let mut times = Vec::new();
    if let Some(seen) = w.seen_at {
        let seen = seen
            .as_str()
            .ok_or_else(|| refused("seenAt must be a protocol time"))?;
        times.push(crate::time::parse_protocol_time_ns(seen)?);
    }
    let agent = issuer(intent);
    let readers: [(Receipt, Reader, bool); 2] =
        [(w.escrow, escrow_time, true), (w.log, log_time, false)];
    for ((receipt, key), read, is_escrow) in readers {
        let Some(receipt) = receipt else {
            continue;
        };
        let when = match read(receipt, key, intent) {
            Ok(when) => when,
            Err(reason) => return Ok(Err(reason)),
        };
        let signer = if is_escrow {
            issuer(receipt)
        } else {
            receipt.get("sth").and_then(issuer)
        };
        let theirs = key.map(Key::raw).unwrap_or_default();
        let same_key = agent_keys.iter().flatten().any(|k| k.raw() == theirs);
        if (signer.is_some() && signer == agent) || same_key {
            return Ok(Err(REASON_WINDOW_NOT_WITNESSED.into()));
        }
        times.push(when);
    }
    Ok(Ok(times.into_iter().max()))
}

/// The reason the vetoes give, or None. A veto counts when a named person
/// signed it, it says `block`, and it is for this action. When there is no
/// usable key for a named person, nobody can tell, so that refuses too.
fn veto_problem(
    vetoes: &[Value],
    intent_digest: &str,
    authorities: &[&str],
    keys: &Map<String, Value>,
) -> Result<Option<String>> {
    let mut unchecked: Option<&str> = None;
    for veto in vetoes {
        if !veto.is_object() {
            return Err(refused(
                "each veto must be a VouchVetoCredential, as a JSON object",
            ));
        }
        let subject = obj(veto, &["credentialSubject"]);
        let Some(by) = issuer(veto).filter(|did| authorities.contains(did)) else {
            continue;
        };
        let for_this = get(subject, "intentDigest")
            .and_then(|d| d.get("digest"))
            .and_then(Value::as_str)
            == Some(intent_digest);
        if !has_type(veto, VETO_TYPE)
            || get(subject, "decision").and_then(Value::as_str) != Some("block")
            || !for_this
        {
            continue;
        }
        let key = match keys.get(by) {
            None | Some(Value::Null) => Key::Unusable,
            Some(v) => Key::read(v, "vetoPublicKeys")?,
        };
        if matches!(key, Key::Unusable) {
            unchecked = unchecked.or(Some(by));
        } else if signed_by(veto, Some(&key)) {
            // A no counts under the key given for that person, whatever its
            // proof names: a stricter check could only let the action pass.
            return Ok(Some(REASON_VETOED.into()));
        }
    }
    Ok(unchecked.map(|did| format!("{REASON_VETO_NOT_CHECKED}:issuer={did}")))
}

/// How much care an announcement takes: class, wait, people who may object.
fn care(subject: Option<&Map<String, Value>>) -> (u8, Wait, Vec<&str>) {
    let window = get(subject, "challengeWindow").and_then(Value::as_object);
    let class = get(subject, "reversibilityClass");
    let rank = if requires_window(class) {
        2
    } else {
        u8::from(class.and_then(Value::as_str) == Some(CLASS_REVERSIBLE_COSTLY))
    };
    (
        rank,
        get(window, "minSeconds")
            .and_then(Wait::read)
            .unwrap_or(Wait::Exact(0)),
        dids(get(window, "vetoAuthorities")).unwrap_or_default(),
    )
}

/// The reason when the same agent also announced the same action with more
/// care: a riskier class, a longer wait, or more people who may object.
fn weakened(
    intent: &Value,
    intent_digest: &str,
    others: &[Value],
    key: &Key,
) -> Result<Option<String>> {
    let (rank, wait, people) = care(obj(intent, &["credentialSubject"]));
    let named_key = get(obj(intent, &["proof"]), "verificationMethod");
    for other in others {
        if !other.is_object() {
            return Err(refused(
                "each of otherIntents must be an announcement (JSON object)",
            ));
        }
        let subject = obj(other, &["credentialSubject"]);
        let same_action = get(subject, "actionDigest")
            .and_then(|d| d.get("digest"))
            .and_then(Value::as_str)
            == Some(intent_digest)
            || is_action(get(subject, "intent"), intent_digest);
        if !has_type(other, INTENT_TYPE) || issuer(other) != issuer(intent) || !same_action {
            continue;
        }
        let (other_rank, other_wait, other_people) = care(subject);
        if rank >= other_rank
            && wait.surely_at_least(other_wait)
            && other_people.iter().all(|p| people.contains(p))
        {
            continue;
        }
        // A plain signature check: a stricter one would skip this
        // announcement and say yes.
        if signed_by(other, Some(key)) {
            return Ok(Some(REASON_INTENT_WEAKENED.into()));
        }
        if get(obj(other, &["proof"]), "verificationMethod") != named_key {
            // Signed with another key of the same agent: nobody checked it here.
            return Ok(Some(REASON_INTENT_NOT_CHECKED.into()));
        }
    }
    Ok(None)
}

const CHECK_MEMBERS: [&str; 16] = [
    "fn",
    "executeCredential",
    "intentCredential",
    "executorPublicKey",
    "intentPublicKey",
    "vetoes",
    "vetoPublicKeys",
    "now",
    "clockSkewSeconds",
    "seenAt",
    "escrowReceipt",
    "escrowPublicKey",
    "logReceipt",
    "logPublicKey",
    "otherIntents",
    "requireWitness",
];

/// The checks of `checkExecution`, in this order:
///
/// 1. The type (`not_execute_credential`), and the execution's proof under
///    `executorPublicKey`, naming a key of its issuer (`invalid_proof`).
/// 2. The executor is the agent that made the announcement
///    (`unauthorized_executor`).
/// 3. The announcement's proof, naming a key of its issuer: under
///    `intentPublicKey` when given (`invalid_proof`), else under
///    `executorPublicKey` (`intent_not_checked`).
/// 4. The execution names this announcement (`intentRef` is its `id`) and
///    exactly its action (`intent_mismatch`).
/// 5. A wait that can be read, above zero for a risky class
///    (`window_missing`), and times that can be read (`malformed_time`).
/// 6. The closing time is no later than `now` plus the skew
///    (`closed_in_future`).
/// 7. Each witness given holds up (the escrow and log reasons), and the
///    agent is not its own witness (`window_not_witnessed`). A risky action
///    with no witness is `window_not_witnessed` while witnesses are required.
/// 8. The wait is over (`challenge_window_not_elapsed`): from the opening
///    time to the closing time and, with a witness, from the latest witness
///    to `now`, with no skew.
/// 9. No veto from a named person (`vetoed`), and none whose key is missing
///    (`veto_not_checked:issuer=<did>`).
/// 10. No other announcement of the same action with more care
///     (`intent_weakened`).
fn check_execution(r: &Map<String, Value>) -> Result<Option<String>> {
    // Caller errors first, before any check, as the reference raises them.
    let now = time(r, "now")?;
    let skew = match present(r, "clockSkewSeconds") {
        None => 30,
        Some(v) => crate::time::clock_skew_from_json(v)?,
    };
    let skew = crate::time::check_clock_skew(skew)?;
    let vetoes = list(r, "vetoes")?;
    let others = list(r, "otherIntents")?;
    let require_witness = match present(r, "requireWitness") {
        None => REQUIRE_WITNESS_BY_DEFAULT,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(refused("requireWitness must be true, false or null")),
    };
    let executor_key = Key::read(required(r, "executorPublicKey")?, "executorPublicKey")?;
    let intent_key = optional_key(r, "intentPublicKey")?;
    let escrow_key = optional_key(r, "escrowPublicKey")?;
    let log_key = optional_key(r, "logPublicKey")?;
    let empty = Map::new();
    let veto_keys = match present(r, "vetoPublicKeys") {
        None => &empty,
        Some(Value::Object(keys)) => keys,
        Some(_) => return Err(refused("vetoPublicKeys must map each DID to its key")),
    };
    for key in veto_keys.values().filter(|v| !v.is_null()) {
        Key::read(key, "vetoPublicKeys")?;
    }
    let execution = required(r, "executeCredential")?;
    let intent = required(r, "intentCredential")?;

    if !has_type(execution, EXECUTE_TYPE) {
        return Ok(Some(REASON_NOT_EXECUTE.into()));
    }
    if !signed_as_issuer(execution, Some(&executor_key)) {
        return Ok(Some(REASON_INVALID_PROOF.into()));
    }

    // Only the agent that made the announcement may carry it out.
    let agent = issuer(intent);
    if agent.is_none() || issuer(execution) != agent {
        return Ok(Some(REASON_UNAUTHORIZED_EXECUTOR.into()));
    }

    let announcer_key = intent_key.as_ref().unwrap_or(&executor_key);
    if !has_type(intent, INTENT_TYPE) || !signed_as_issuer(intent, Some(announcer_key)) {
        let reason = if intent_key.is_none() {
            REASON_INTENT_NOT_CHECKED
        } else {
            REASON_INVALID_PROOF
        };
        return Ok(Some(reason.into()));
    }

    // The execution is for this announcement, and for exactly its action.
    let esub = obj(execution, &["credentialSubject"]);
    let isub = obj(intent, &["credentialSubject"]);
    let announced_id = intent
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty());
    let (Some(intent_digest), Some(announced_id)) = (announced_digest(isub), announced_id) else {
        return Ok(Some(REASON_INTENT_MISMATCH.into()));
    };
    let ref_matches = get(esub, "intentRef").and_then(Value::as_str) == Some(announced_id);
    let digest_matches = get(esub, "intentDigest")
        .and_then(|d| d.get("digest"))
        .and_then(Value::as_str)
        == Some(intent_digest.as_str());
    let shown_matches = match get(esub, "intent") {
        None => true,
        Some(shown) => is_action(Some(shown), &intent_digest),
    };
    if !ref_matches || !digest_matches || !shown_matches {
        return Ok(Some(REASON_INTENT_MISMATCH.into()));
    }

    let window = get(isub, "challengeWindow").and_then(Value::as_object);
    let wait = match get(window, "minSeconds") {
        None => Some(Wait::Exact(0)),
        Some(v) => Wait::read(v),
    };
    let authorities = dids(get(window, "vetoAuthorities"));
    let risky = requires_window(get(isub, "reversibilityClass"));
    let (Some(wait), Some(authorities)) = (wait, authorities) else {
        return Ok(Some(REASON_WINDOW_MISSING.into()));
    };
    if risky && wait.is_zero() {
        return Ok(Some(REASON_WINDOW_MISSING.into()));
    }
    let read_time = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
    };
    let opened = read_time(get(window, "opensAt"));
    let evidence = obj(execution, &["credentialSubject", "windowEvidence"]);
    let closed = read_time(get(evidence, "closedAt"));
    let (Some(mut opened), Some(closed)) = (opened, closed) else {
        return Ok(Some(REASON_MALFORMED_TIME.into()));
    };
    if closed > now + skew {
        return Ok(Some(REASON_CLOSED_IN_FUTURE.into()));
    }

    let witnesses = Witnesses {
        seen_at: present(r, "seenAt"),
        escrow: (present(r, "escrowReceipt"), escrow_key.as_ref()),
        log: (present(r, "logReceipt"), log_key.as_ref()),
    };
    match witnessed(
        intent,
        [Some(&executor_key), intent_key.as_ref()],
        &witnesses,
    )? {
        Err(reason) => return Ok(Some(reason)),
        Ok(None) => {
            if risky && require_witness {
                return Ok(Some(REASON_WINDOW_NOT_WITNESSED.into()));
            }
        }
        Ok(Some(seen)) => {
            if !wait.is_zero() {
                if now - seen < wait.ns() {
                    return Ok(Some(REASON_WINDOW_NOT_ELAPSED.into()));
                }
                // The closing time is written in whole seconds, so compare
                // whole seconds.
                opened = opened.max(seen.div_euclid(NS) * NS);
            }
        }
    }
    if closed - opened < wait.ns() {
        return Ok(Some(REASON_WINDOW_NOT_ELAPSED.into()));
    }

    if let Some(reason) = veto_problem(vetoes, &intent_digest, &authorities, veto_keys)? {
        return Ok(Some(reason));
    }
    weakened(intent, &intent_digest, others, announcer_key)
}

/// `{"executeCredential", "intentCredential", "executorPublicKey",
/// "intentPublicKey"?, "vetoes"?, "vetoPublicKeys"? {did: key}, "now",
/// "clockSkewSeconds"? (30), "seenAt"?, "escrowReceipt"?, "escrowPublicKey"?,
/// "logReceipt"? {index, proof, sth}, "logPublicKey"?, "otherIntents"?,
/// "requireWitness"? (true)}` to `{"ok", "reason"}`. `ok` is true only when
/// there is no reason. A request that cannot be used is an error.
pub(crate) fn check_execution_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let reason = check_execution(object(request, &CHECK_MEMBERS)?)?;
    let ok = reason.is_none();
    Ok(json!({"ok": ok, "reason": reason}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-24T12:00:00Z";
    const AGENT: &str = "did:web:agent.example";
    const BOSS: &str = "did:web:boss.example";

    fn seed(n: u8) -> String {
        STANDARD.encode([n; 32])
    }

    fn key(n: u8) -> String {
        STANDARD.encode(crate::keys::Ed25519KeyPair::from_seed(&[n; 32]).public_key())
    }

    fn announce(opened: &str, wait: u64) -> Value {
        commit_intent_json(&json!({
            "fn": "commitIntent", "seed": seed(1), "issuerDid": AGENT,
            "verificationMethod": format!("{AGENT}#key-1"),
            "intent": {"action": "transfer_funds", "target": "acct:vendor-1"},
            "reversibilityClass": CLASS_IRREVERSIBLE_FINANCIAL, "minSeconds": wait,
            "vetoAuthorities": [BOSS], "opensAt": opened, "credentialId": "urn:uuid:1",
        }))
        .unwrap()
    }

    fn run(intent: &Value, closed: &str) -> Value {
        execute_json(&json!({
            "fn": "execute", "seed": seed(1), "issuerDid": AGENT,
            "verificationMethod": format!("{AGENT}#key-1"), "intentCredential": intent,
            "closedAt": closed, "credentialId": "urn:uuid:2",
        }))
        .unwrap()
    }

    fn check(extra: Value) -> Value {
        let intent = announce("2026-12-23T11:59:00Z", 86_400);
        let mut request = json!({
            "fn": "checkExecution", "executeCredential": run(&intent, NOW),
            "intentCredential": intent, "executorPublicKey": key(1), "now": NOW,
            "seenAt": "2026-12-20T00:00:00Z",
        });
        for (name, value) in extra.as_object().unwrap() {
            request[name] = value.clone();
        }
        check_execution_json(&request).unwrap_or_else(|e| json!({"error": e.to_string()}))
    }

    #[test]
    fn a_waited_and_witnessed_action_is_accepted() {
        assert_eq!(check(json!({})), json!({"ok": true, "reason": null}));
    }

    #[test]
    fn a_risky_action_with_no_witness_is_refused_by_default() {
        let answer = check(json!({"seenAt": null}));
        assert_eq!(answer["reason"], json!(REASON_WINDOW_NOT_WITNESSED));
        assert_eq!(answer["ok"], json!(false));
        assert_eq!(
            check(json!({"seenAt": null, "requireWitness": false})),
            json!({"ok": true, "reason": null})
        );
        assert_eq!(
            check(json!({"seenAt": null, "requireWitness": null}))["reason"],
            json!(REASON_WINDOW_NOT_WITNESSED)
        );
        assert!(check(json!({"requireWitness": "no"}))
            .get("error")
            .is_some());
        assert!(check(json!({"requireWitness": 0})).get("error").is_some());
    }

    #[test]
    fn a_witness_seen_late_restarts_the_wait() {
        let answer = check(json!({"seenAt": "2026-12-24T00:00:00Z"}));
        assert_eq!(answer["reason"], json!(REASON_WINDOW_NOT_ELAPSED));
        assert!(check(json!({"seenAt": "yesterday"})).get("error").is_some());
        assert!(check(json!({"seenAt": 5})).get("error").is_some());
    }

    #[test]
    fn the_wrong_key_and_a_missing_key_never_pass() {
        assert_eq!(
            check(json!({"executorPublicKey": key(2)}))["reason"],
            json!(REASON_INVALID_PROOF)
        );
        assert_eq!(
            check(json!({"executorPublicKey": ""}))["reason"],
            json!(REASON_INVALID_PROOF)
        );
        assert!(check(json!({"executorPublicKey": null}))
            .get("error")
            .is_some());
        assert!(check(json!({"executorPublicKey": "%%"}))
            .get("error")
            .is_some());
        assert_eq!(
            check(json!({"intentPublicKey": key(2)}))["reason"],
            json!(REASON_INVALID_PROOF)
        );
    }

    #[test]
    fn an_unknown_member_is_refused() {
        assert!(check(json!({"seenAT": NOW})).get("error").is_some());
        assert!(check(json!({"ok": true})).get("error").is_some());
    }

    #[test]
    fn waits_compare_exactly_or_refuse() {
        let w = |s: &str| Wait::read(&serde_json::from_str::<Value>(s).unwrap());
        assert!(matches!(w("0"), Some(Wait::Exact(0))));
        assert!(matches!(w("-0.0"), Some(Wait::Exact(0))));
        assert!(matches!(w("5.0"), Some(Wait::Exact(5))));
        assert!(w("5.5").is_none() && w("-1").is_none() && w("true").is_none());
        assert!(w("\"5\"").is_none() && w("null").is_none());
        let huge = w("100000000000000000001").unwrap();
        assert!(matches!(huge, Wait::Rounded(_)));
        assert_eq!(huge.ns(), i128::MAX);
        let exact = w("18446744073709551615").unwrap();
        assert!(matches!(exact, Wait::Exact(u64::MAX)));
        assert!(huge.surely_at_least(exact) && !exact.surely_at_least(huge));
        // Two numbers past 64 bits that read the same may differ.
        let twin = w("100000000000000000007").unwrap();
        assert!(!huge.surely_at_least(twin) && !twin.surely_at_least(huge));
    }

    #[test]
    fn the_two_digests_match_their_definitions() {
        let intent = json!({"target": "b", "action": "a"});
        let expected = mb64(&Sha256::digest(br#"{"action":"a","target":"b"}"#));
        assert_eq!(action_digest(&intent).unwrap(), expected);
        assert!(action_digest(&json!(["a"])).is_err());
        let announcement = announce(NOW, 60);
        let mut unsigned = announcement.clone();
        unsigned.as_object_mut().unwrap().remove("proof");
        assert_eq!(
            announcement_digest(&announcement).unwrap(),
            announcement_digest(&unsigned).unwrap()
        );
        assert!(announcement_digest(&json!("x")).is_err());
    }

    #[test]
    fn truth_follows_the_reference() {
        let falsy = [
            json!(null),
            json!(false),
            json!(0),
            json!(0.0),
            json!(""),
            json!([]),
            json!({}),
        ];
        for value in falsy {
            assert!(!truthy(Some(&value)), "{value}");
        }
        let true_ones = [
            json!(true),
            json!(1),
            json!(-0.5),
            json!("x"),
            json!([0]),
            json!({"a": 0}),
        ];
        for value in true_ones {
            assert!(truthy(Some(&value)), "{value}");
        }
        assert!(!truthy(None));
    }
}
