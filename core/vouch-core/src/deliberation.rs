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
//! `checkExecution` checks it all on the checker's own clock (`now`). An action
//! that is risky or sets a wait also needs a witness for the start of its
//! wait: the time the checker first saw the announcement (`seenAt`), an escrow
//! receipt or a public log receipt. Without one it is refused, unless the
//! caller turns that off with `requireWitness: false`.
//! [`REQUIRE_WITNESS_BY_DEFAULT`] is the one place that sets the default.
//!
//! Each record is an ordinary `eddsa-jcs-2022` Verifiable Credential, written
//! as the Python reference writes it. Records go in and come out as JSON
//! text, so no number changes on the way. The builders take a `signer`
//! (see [`crate::signed_record`]) and answer `{"document": text, "signed"}`.
//! The proof of an announcement and of an execution must name a key of the
//! record's own issuer, and a did:key issuer's proof must be made with the
//! key its DID holds. A key is Multikey text, a JWK or standard base64; a key
//! that cannot be used checks nothing.
//!
//! What stays with the caller: the keys (take them from a source you trust),
//! the class and the wait (they are the agent's own word; give your own rule
//! for that kind of action as `minClass` and `minWaitSeconds`), collecting
//! vetoes before the check, and keeping the ids of the executions you
//! accepted, so that each counts once.
//!
//! Nothing here reads a file, the clock or the network. The host gives every
//! time.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::grant_chain::truthy;
use crate::merkle::encode_multibase;
use crate::record_proof::{MLDSA_KEY_MISSING, POST_QUANTUM_REQUIRED};
use crate::rule_request::{
    credential_id, get, has_type, obj, object, present, protocol_time, protocol_time_ns,
    record_text, record_texts, refused, required, required_record, too_deep,
};
use crate::signed_record::{signer_member, Created, SecondProof, SignerKeys};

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

/// Whether an action that is risky or sets a wait needs a witness for the
/// start of its wait when the caller does not say (`requireWitness`). This is
/// the one place to change it.
pub const REQUIRE_WITNESS_BY_DEFAULT: bool = true;

/// The execution's signature does not hold under the key given.
pub use crate::reasoning::REASON_INVALID_PROOF;
/// The record is not a `VouchExecuteCredential`.
pub const REASON_NOT_EXECUTE: &str = "not_execute_credential";
/// The record is not a `VouchIntentCredential`.
pub const REASON_NOT_INTENT: &str = "not_intent_credential";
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
/// A veto names a person who may object, and the key given for that person
/// does not verify it: no key, another key of theirs, or a veto changed after
/// signing. When the DID is plain text the answer carries whose:
/// `veto_not_checked:issuer=<did>`.
pub const REASON_VETO_NOT_CHECKED: &str = "veto_not_checked";
/// The announcement gives the action a safer class than the caller's own
/// rule (`minClass`).
pub const REASON_CLASS_BELOW_MINIMUM: &str = "class_below_minimum";
/// The announcement sets a shorter wait than the caller's own rule
/// (`minWaitSeconds`).
pub const REASON_WAIT_BELOW_MINIMUM: &str = "wait_below_minimum";
/// The same action was also announced with more care.
pub const REASON_INTENT_WEAKENED: &str = "intent_weakened";
/// An announcement of the same action with more care is not verified by the
/// key given, so it was not checked here.
pub const REASON_OTHER_INTENT_NOT_CHECKED: &str = "other_intent_not_checked";
/// A time in the announcement or the execution cannot be read.
pub const REASON_MALFORMED_TIME: &str = "malformed_time";
/// A public log's tree head does not hold up (`invalid_signed_tree_head`),
/// or its receipt does not show the announcement in the log
/// (`inclusion_failed`).
pub use crate::transparency::{REASON_INCLUSION_FAILED, REASON_INVALID_STH};

const NS: i128 = 1_000_000_000;

/// How many proofs of a proof set are looked at. Vouch Protocol makes sets of
/// up to three.
const MAX_PROOFS: usize = 8;

/// The longest DID copied into a reason.
const MAX_DID_IN_REASON: usize = 256;

// ---------------------------------------------------------------------------
// Reading requests and records
// ---------------------------------------------------------------------------

fn issuer(credential: &Value) -> Option<&str> {
    crate::credentials::issuer_did(credential)
}

/// A good `eddsa-jcs-2022` proof made with `key`.
fn signed_by(credential: &Value, key: Option<&[u8; 32]>) -> bool {
    let Some(raw) = key else {
        return false;
    };
    credential.is_object()
        && !too_deep(credential)
        && matches!(crate::proof_json::verify_eddsa(credential, raw), Ok(true))
}

/// The record holds under the signer's keys, and each proof names a key of
/// the record's own issuer (`assertionMethod`), so the keys and the name on
/// the record agree. A did:key issuer holds one Ed25519 key, so only that key
/// signs for it.
fn signed_as_issuer(credential: &Value, keys: &SignerKeys) -> bool {
    unsigned(credential, keys, REASON_INVALID_PROOF).is_none()
}

/// Why the record does not hold under the signer's keys: what its second proof
/// lacks, or `general`.
fn unsigned(credential: &Value, keys: &SignerKeys, general: &'static str) -> Option<&'static str> {
    if !credential.is_object() || too_deep(credential) {
        return Some(general);
    }
    let problem = keys.problem(credential, issuer(credential))?;
    Some(problem.reason(general))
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

/// How much care a class takes: 0 reversible, 1 reversible at a cost, 2
/// every other class. A class nobody knows counts as risky.
fn class_rank(class: Option<&Value>) -> u8 {
    match class.and_then(Value::as_str) {
        Some(CLASS_REVERSIBLE) => 0,
        Some(CLASS_REVERSIBLE_COSTLY) => 1,
        _ => 2,
    }
}

/// The digest that fixes an action: multibase SHA-256 of its canonical JSON.
pub fn action_digest(intent: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent);
    if !intent.is_object() {
        return Err(refused("intent must be a JSON object"));
    }
    Ok(encode_multibase(&Sha256::digest(crate::jcs::canonicalize(
        intent,
    ))))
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
    Ok(encode_multibase(&Sha256::digest(crate::jcs::canonicalize(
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

/// A DID written as plain text: `did:`, a method in lower case letters and
/// digits, `:`, then letters, digits and `._:%-`, not ending in `:`, and at
/// most [`MAX_DID_IN_REASON`] characters. Only such a DID is copied into a
/// reason.
fn is_plain_did(did: &str) -> bool {
    if did.len() > MAX_DID_IN_REASON {
        return false;
    }
    let Some(rest) = did.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    let id_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '%' | '-');
    !method.is_empty()
        && method
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && id.chars().all(id_char)
        && id.chars().last().is_some_and(|c| c != ':')
}

// ---------------------------------------------------------------------------
// Making the three records
// ---------------------------------------------------------------------------

/// The start of every record: contexts, types, id, issuer and `validFrom`.
fn record(
    request: &Map<String, Value>,
    issuer: &str,
    kind: &str,
    valid_from: &str,
) -> Result<Map<String, Value>> {
    let mut credential = Map::new();
    credential.insert(
        "@context".into(),
        json!([
            crate::credentials::VC_CONTEXT_V2,
            crate::credentials::VOUCH_CONTEXT_V1
        ]),
    );
    credential.insert("type".into(), json!(["VerifiableCredential", kind]));
    credential.insert("id".into(), Value::String(credential_id(request)?));
    credential.insert("issuer".into(), json!(issuer));
    credential.insert("validFrom".into(), json!(valid_from));
    Ok(credential)
}

/// A builder's request: its signer and its own members. A builder signs
/// with [`crate::signed_record::Signer::answer`], and its proof is dated
/// the signer's `created`, else the record's own time.
fn builder<'a>(
    request: &'a Value,
    extra: &[&str],
) -> Result<(&'a Map<String, Value>, crate::signed_record::Signer)> {
    let mut allowed = vec!["fn", "signer", "credentialId"];
    allowed.extend_from_slice(extra);
    let r = object(request, &allowed)?;
    Ok((r, signer_member(r, Created::Optional)?))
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

/// `{"signer", "intent", "reversibilityClass", "minSeconds"? (0),
/// "vetoAuthorities"?, "broadcast"?, "opensAt", "credentialId"?}` to
/// `{"document", "signed"}`, the announcement.
pub(crate) fn commit_intent_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let (r, mut signer) = builder(
        request,
        &[
            "intent",
            "reversibilityClass",
            "minSeconds",
            "vetoAuthorities",
            "broadcast",
            "opensAt",
        ],
    )?;
    let Some(intent) = r
        .get("intent")
        .filter(|i| i.is_object() && truthy(i.get("action")) && truthy(i.get("target")))
    else {
        return Err(refused(
            "intent must be a JSON object with at least action and target",
        ));
    };
    let class = required(r, "reversibilityClass")?
        .as_str()
        .filter(|c| KNOWN_CLASSES.contains(c))
        .ok_or_else(|| {
            refused(format!(
                "reversibilityClass must be one of: {}",
                KNOWN_CLASSES.join(", ")
            ))
        })?;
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
    let opened = crate::issuance::format_protocol_time(protocol_time(r, "opensAt")?.1)?;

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
    let mut credential = record(r, &signer.did, INTENT_TYPE, &opened)?;
    credential.insert(
        "credentialSubject".into(),
        json!({
            "intent": intent,
            "actionDigest": {"algorithm": DIGEST_ALGORITHM, "digest": action_digest(intent)?},
            "reversibilityClass": class,
            "challengeWindow": window,
        }),
    );
    signer.created_or(&opened);
    signer.answer(Value::Object(credential))
}

/// `{"credential": text, "publicKey", "mldsaPublicKey"?,
/// "requirePostQuantum"?}` to `{"ok", "reason", "subject"}`: the announcement
/// is signed under the keys by the agent it names, and the action shown is the one its digest fixes. `subject` is the credential subject's
/// JSON text when it holds, so no number in it changes on the way, else null.
/// The reason is `not_intent_credential`, `invalid_proof` (or
/// `post_quantum_required` or `mldsa_key_missing`, for the second proof) or
/// `intent_mismatch` (the action shown is not the one its digest fixes), or
/// null when it holds.
pub(crate) fn verify_intent_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let r = object(
        request,
        &[
            "fn",
            "credential",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let credential = required_record(r, "credential")?;
    let keys = SignerKeys::required(r, "publicKey", "mldsaPublicKey")?;
    let subject = obj(&credential, &["credentialSubject"]);
    let reason = if !has_type(&credential, INTENT_TYPE) {
        Some(REASON_NOT_INTENT)
    } else if let Some(reason) = unsigned(&credential, &keys, REASON_INVALID_PROOF) {
        Some(reason)
    } else if announced_digest(subject).is_none() {
        Some(REASON_INTENT_MISMATCH)
    } else {
        None
    };
    let ok = reason.is_none();
    let subject = match subject {
        Some(subject) if ok => Value::String(
            serde_json::to_string(subject)
                .map_err(|e| crate::error::CoreError::Json(e.to_string()))?,
        ),
        _ => Value::Null,
    };
    Ok(json!({"ok": ok, "reason": reason, "subject": subject}))
}

/// The announcement a builder acts on, given as JSON text.
fn intent_member(r: &Map<String, Value>) -> Result<Value> {
    required_record(r, "intentCredential")
}

/// The action digest an announcement fixes. A builder refuses a record that
/// has none, or that shows another action than the one its digest fixes, so
/// nobody signs for a digest that does not stand for the action they saw.
/// With `intentPublicKey` (and `intentMldsaPublicKey` beside it), the
/// announcement must also be signed under those keys by the agent it names.
/// Check an announcement with `verifyIntent` before you act on it.
fn digest_to_act_on(r: &Map<String, Value>, intent: &Value, what: &str) -> Result<Value> {
    if let Some(keys) = SignerKeys::optional(r, "intentPublicKey", "intentMldsaPublicKey")? {
        if !has_type(intent, INTENT_TYPE) || !signed_as_issuer(intent, &keys) {
            return Err(refused(
                "the announcement does not verify under intentPublicKey",
            ));
        }
    }
    let subject = obj(intent, &["credentialSubject"]);
    if get(subject, "actionDigest")
        .and_then(|d| d.get("digest"))
        .filter(|d| truthy(Some(d)))
        .is_none()
    {
        return Err(refused(format!(
            "intent credential has no action digest{what}"
        )));
    }
    announced_digest(subject).map(Value::String).ok_or_else(|| {
        refused("the action shown in the announcement is not the one its digest fixes")
    })
}

/// `{"signer", "intentCredential": text, "intentPublicKey"?,
/// "intentMldsaPublicKey"?, "requirePostQuantum"?, "reason"? (""),
/// "validFrom", "credentialId"?}` to `{"document", "signed"}`, the veto.
pub(crate) fn veto_intent_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let (r, mut signer) = builder(
        request,
        &[
            "intentCredential",
            "intentPublicKey",
            "intentMldsaPublicKey",
            "requirePostQuantum",
            "reason",
            "validFrom",
        ],
    )?;
    let digest = digest_to_act_on(r, &intent_member(r)?, " to veto")?;
    let reason = match r.get("reason") {
        None => String::new(),
        Some(Value::String(reason)) => reason.clone(),
        Some(_) => return Err(refused("reason must be text")),
    };
    let valid_from = crate::issuance::format_protocol_time(protocol_time(r, "validFrom")?.1)?;
    let mut credential = record(r, &signer.did, VETO_TYPE, &valid_from)?;
    credential.insert(
        "credentialSubject".into(),
        json!({
            "intentDigest": {"algorithm": DIGEST_ALGORITHM, "digest": digest},
            "decision": "block",
            "reason": reason,
        }),
    );
    signer.created_or(&valid_from);
    signer.answer(Value::Object(credential))
}

/// `{"signer", "intentCredential": text, "intentPublicKey"?,
/// "intentMldsaPublicKey"?, "requirePostQuantum"?, "closedAt",
/// "credentialId"?}` to `{"document", "signed"}`, the execution. It names the
/// announcement and repeats its action and digest.
pub(crate) fn execute_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let (r, mut signer) = builder(
        request,
        &[
            "intentCredential",
            "intentPublicKey",
            "intentMldsaPublicKey",
            "requirePostQuantum",
            "closedAt",
        ],
    )?;
    let intent = intent_member(r)?;
    let digest = digest_to_act_on(r, &intent, "")?;
    let closed = crate::issuance::format_protocol_time(protocol_time(r, "closedAt")?.1)?;
    let action = obj(&intent, &["credentialSubject", "intent"])
        .cloned()
        .unwrap_or_default();
    let mut credential = record(r, &signer.did, EXECUTE_TYPE, &closed)?;
    credential.insert(
        "credentialSubject".into(),
        json!({
            "intentRef": intent.get("id").cloned().unwrap_or(Value::Null),
            "intentDigest": {"algorithm": DIGEST_ALGORITHM, "digest": digest},
            "intent": action,
            "windowEvidence": {"mode": "timestamp", "closedAt": closed},
        }),
    );
    signer.created_or(&closed);
    signer.answer(Value::Object(credential))
}

// ---------------------------------------------------------------------------
// Checking an execution
// ---------------------------------------------------------------------------

/// The time a witness gives, in nanoseconds; or the reason it does not hold.
type Witness = core::result::Result<i128, String>;

fn no(reason: &str) -> Witness {
    Err(reason.to_string())
}

/// When an escrow took in the announcement's digest. The receipt is checked
/// under the escrow's keys, both proofs unless the caller asks for the Ed25519
/// one alone.
fn escrow_time(receipt: &Value, keys: Option<&SignerKeys>, intent: &Value) -> Witness {
    use crate::reasoning::{
        REASON_ESCROW_AGENT_MISMATCH, REASON_ESCROW_DIGEST_MISMATCH, REASON_ESCROW_INVALID,
    };
    let Some((raw, keys)) = keys.and_then(|k| Some((k.ed25519.as_ref()?, k))) else {
        return no(REASON_ESCROW_INVALID);
    };
    let rule = crate::hybrid::RecordRule {
        require_post_quantum: keys.second == SecondProof::Required,
        mldsa_public: keys.mldsa.as_deref(),
    };
    if !receipt.is_object() || too_deep(receipt) {
        return no(REASON_ESCROW_INVALID);
    }
    let (ok, subject) = crate::reasoning::verify_escrow_receipt_with(receipt, raw, rule);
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
    keys: &SignerKeys,
) -> core::result::Result<Option<String>, ()> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mldsa = match &keys.mldsa {
        None => None,
        Some(raw) => Some(crate::multikey::encode_mldsa_public(raw).map_err(|_| ())?),
    };
    let answer = crate::transparency::check_inclusion_json(&json!({
        "fn": "checkInclusion",
        "digest": digest,
        "index": index,
        "treeHead": head_text,
        "proof": proof,
        "logPublicKey": STANDARD.encode(keys.bytes()),
        "logMldsaPublicKey": mldsa,
        "requirePostQuantum": keys.second.to_json(),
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
/// announcement, proof included. The receipt was read strictly, so the head
/// written out again here is the same JSON the log signed.
fn log_time(receipt: &Value, keys: Option<&SignerKeys>, intent: &Value) -> Witness {
    let empty = Value::Object(Map::new());
    let head = receipt
        .get("sth")
        .filter(|h| h.is_object())
        .unwrap_or(&empty);
    let Some(keys) = keys.filter(|k| k.ed25519.is_some()) else {
        return no(REASON_INVALID_STH);
    };
    if too_deep(head) {
        return no(REASON_INVALID_STH);
    }
    let Some(signed_at) = head
        .get("validFrom")
        .and_then(Value::as_str)
        .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
    else {
        return no(REASON_INVALID_STH);
    };
    if get(obj(head, &["credentialSubject"]), "treeSize").is_some_and(Value::is_boolean) {
        return no(REASON_INVALID_STH);
    }
    let Ok(head_text) = serde_json::to_string(head) else {
        return no(REASON_INVALID_STH);
    };
    let digest = encode_multibase(&Sha256::digest(crate::jcs::canonicalize(intent)));
    // The head's own signature comes first. Ask about place 0 with no steps:
    // the answer speaks for the head whatever the receipt holds.
    match log_inclusion(&head_text, &digest, &json!(0), &json!([]), keys) {
        Ok(Some(reason))
            if [REASON_INVALID_STH, POST_QUANTUM_REQUIRED, MLDSA_KEY_MISSING]
                .contains(&reason.as_str()) =>
        {
            return no(&reason)
        }
        Err(()) => return no(REASON_INVALID_STH),
        _ => {}
    }
    let index = receipt.get("index").filter(|i| i.is_u64() || i.is_i64());
    let steps = receipt.get("proof").filter(|p| p.is_array());
    let (Some(index), Some(steps)) = (index, steps) else {
        return no(REASON_INCLUSION_FAILED);
    };
    match log_inclusion(&head_text, &digest, index, steps, keys) {
        Ok(None) => Ok(signed_at),
        Ok(Some(reason)) => Err(reason),
        Err(()) => no(REASON_INCLUSION_FAILED),
    }
}

/// A receipt and the keys of whoever signed it, each when given.
type Receipt<'a> = (Option<&'a Value>, Option<&'a SignerKeys>);

/// The checker's witnesses for an execution.
struct Witnesses<'a> {
    seen_at: Option<&'a Value>,
    escrow: Receipt<'a>,
    /// Whether an escrow receipt with the Ed25519 proof alone is refused.
    log: Receipt<'a>,
}

/// The latest time a witness gives: `Ok(None)` with no witness, `Err` with
/// the reason when a witness does not hold up. The agent cannot be its own
/// witness. A `seenAt` that is not a protocol time is an error.
fn witnessed(
    intent: &Value,
    agent_keys: [Option<&SignerKeys>; 2],
    w: &Witnesses,
) -> Result<core::result::Result<Option<i128>, String>> {
    let mut times = Vec::new();
    if let Some(seen) = w.seen_at {
        let seen = seen
            .as_str()
            .ok_or_else(|| refused("seenAt must be a protocol time"))?;
        times.push(protocol_time_ns(seen, "seenAt")?);
    }
    let agent = issuer(intent);
    for ((receipt, keys), is_escrow) in [(w.escrow, true), (w.log, false)] {
        let Some(receipt) = receipt else {
            continue;
        };
        let read = match is_escrow {
            true => escrow_time(receipt, keys, intent),
            false => log_time(receipt, keys, intent),
        };
        let when = match read {
            Ok(when) => when,
            Err(reason) => return Ok(Err(reason)),
        };
        let signer = if is_escrow {
            issuer(receipt)
        } else {
            receipt.get("sth").and_then(issuer)
        };
        let theirs = keys.and_then(|k| k.ed25519);
        let same_key = theirs.is_some() && agent_keys.iter().flatten().any(|k| k.ed25519 == theirs);
        if (signer.is_some() && signer == agent) || same_key {
            return Ok(Err(REASON_WINDOW_NOT_WITNESSED.into()));
        }
        times.push(when);
    }
    Ok(Ok(times.into_iter().max()))
}

/// Whether a record that speaks against the action (a veto, or another
/// announcement with more care) is signed by whom it names. Where both proofs
/// are asked for, it must hold under both keys. Else one good
/// `eddsa-jcs-2022` proof is enough, alone or among the first [`MAX_PROOFS`]
/// of a proof set: counting such a record can only refuse the action.
fn speaks_against(credential: &Value, keys: &SignerKeys) -> bool {
    if keys.rule().needs_both() {
        return signed_as_issuer(credential, keys);
    }
    let key = keys.ed25519.as_ref();
    let Some(Value::Array(proofs)) = credential.get("proof") else {
        return signed_by(credential, key);
    };
    proofs.iter().take(MAX_PROOFS).any(|proof| {
        proof.get("cryptosuite").and_then(Value::as_str)
            == Some(crate::data_integrity::CRYPTOSUITE_ID)
            && {
                let mut one = credential.clone();
                one["proof"] = proof.clone();
                signed_by(&one, key)
            }
    })
}

/// The credential's subjects: one object, or each object of a list.
fn subjects(credential: &Value) -> Vec<&Map<String, Value>> {
    match credential.get("credentialSubject") {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_object).collect(),
        Some(Value::Object(subject)) => vec![subject],
        _ => Vec::new(),
    }
}

/// The digest a subject names in `intentDigest`.
fn named_digest(subject: &Map<String, Value>) -> Option<&str> {
    subject
        .get("intentDigest")
        .and_then(|d| d.get("digest"))
        .and_then(Value::as_str)
}

/// The reason the vetoes give, or None.
///
/// A veto blocks when a person who may object signed it, it says `block`,
/// and it is for this exact action. A person who may object is one the
/// announcement names, or one the caller gave a key for in `vetoPublicKeys`:
/// a veto already filed still counts when the same action is announced again
/// without that person.
///
/// A veto is picked by its issuer and the digest it names, and only then is
/// its signature checked. When the keys given for that person do not verify
/// it (no key, another key of theirs, a proof that names another key, or any
/// change after signing, to its type or its decision too), nobody here can
/// tell whether it is theirs, so that refuses too ([`speaks_against`]). A
/// veto that verifies blocks
/// when it is a `VouchVetoCredential` that says `block`.
fn veto_problem(
    vetoes: &[Value],
    intent_digest: &str,
    authorities: &[&str],
    keys: &BTreeMap<String, SignerKeys>,
) -> Option<String> {
    let mut unchecked: Option<&str> = None;
    for veto in vetoes {
        let Some(by) =
            issuer(veto).filter(|did| authorities.contains(did) || keys.contains_key(*did))
        else {
            continue;
        };
        let picked = subjects(veto);
        if !picked
            .iter()
            .any(|s| named_digest(s) == Some(intent_digest))
        {
            continue;
        }
        // A key that is missing, null or cannot be used checks nothing.
        if !keys.get(by).is_some_and(|keys| speaks_against(veto, keys)) {
            unchecked = unchecked.or(Some(by));
            continue;
        }
        let blocks = picked.iter().any(|s| {
            s.get("decision").and_then(Value::as_str) == Some("block")
                && named_digest(s) == Some(intent_digest)
        });
        if has_type(veto, VETO_TYPE) && blocks {
            return Some(REASON_VETOED.into());
        }
    }
    unchecked.map(|did| {
        if is_plain_did(did) {
            format!("{REASON_VETO_NOT_CHECKED}:issuer={did}")
        } else {
            REASON_VETO_NOT_CHECKED.to_string()
        }
    })
}

/// How much care an announcement takes: class, wait, people who may object.
/// None when its wait or its people cannot be read.
fn care(subject: Option<&Map<String, Value>>) -> Option<(u8, Wait, Vec<&str>)> {
    let window = get(subject, "challengeWindow").and_then(Value::as_object);
    let wait = match get(window, "minSeconds") {
        None => Wait::Exact(0),
        Some(v) => Wait::read(v)?,
    };
    let people = dids(get(window, "vetoAuthorities"))?;
    Some((class_rank(get(subject, "reversibilityClass")), wait, people))
}

/// The reason when the same agent also announced the same action with more
/// care: a riskier class, a longer wait, or more people who may object.
///
/// A kept announcement is picked by its issuer and the action it names. One
/// whose wait or people cannot be read counts as taking more care. Its
/// signature is checked next: one the keys given do not verify is
/// `other_intent_not_checked`, whatever its proof names, and one that
/// verifies counts when it is a `VouchIntentCredential`.
fn weakened(
    intent: &Value,
    intent_digest: &str,
    others: &[Value],
    keys: &SignerKeys,
) -> Option<String> {
    let Some((rank, wait, people)) = care(obj(intent, &["credentialSubject"])) else {
        return Some(REASON_WINDOW_MISSING.into());
    };
    for other in others {
        let subject = obj(other, &["credentialSubject"]);
        let same_action = get(subject, "actionDigest")
            .and_then(|d| d.get("digest"))
            .and_then(Value::as_str)
            == Some(intent_digest)
            || is_action(get(subject, "intent"), intent_digest);
        if issuer(other) != issuer(intent) || !same_action {
            continue;
        }
        if let Some((other_rank, other_wait, other_people)) = care(subject) {
            if rank >= other_rank
                && wait.surely_at_least(other_wait)
                && other_people.iter().all(|p| people.contains(p))
            {
                continue;
            }
        }
        if !speaks_against(other, keys) {
            // Another key of the agent, the same key id after a key change,
            // or a changed copy: nobody checked it here.
            return Some(REASON_OTHER_INTENT_NOT_CHECKED.into());
        }
        if has_type(other, INTENT_TYPE) {
            return Some(REASON_INTENT_WEAKENED.into());
        }
    }
    None
}

const CHECK_MEMBERS: [&str; 24] = [
    "fn",
    "executeCredential",
    "intentCredential",
    "executorPublicKey",
    "executorMldsaPublicKey",
    "intentPublicKey",
    "intentMldsaPublicKey",
    "vetoes",
    "vetoPublicKeys",
    "vetoMldsaPublicKeys",
    "now",
    "clockSkewSeconds",
    "seenAt",
    "escrowReceipt",
    "escrowPublicKey",
    "escrowMldsaPublicKey",
    "requirePostQuantum",
    "logReceipt",
    "logPublicKey",
    "logMldsaPublicKey",
    "otherIntents",
    "requireWitness",
    "minClass",
    "minWaitSeconds",
];

/// The records a list member holds: each a JSON object.
fn object_records(request: &Map<String, Value>, name: &str, what: &str) -> Result<Vec<Value>> {
    let records = record_texts(request, name)?;
    if records.iter().any(|r| !r.is_object()) {
        return Err(refused(format!(
            "each of {name} must be {what}, as a JSON object"
        )));
    }
    Ok(records)
}

/// The keys of each person who may object, by DID: `vetoPublicKeys`, and
/// `vetoMldsaPublicKeys` beside it.
fn veto_keys(r: &Map<String, Value>, second: SecondProof) -> Result<BTreeMap<String, SignerKeys>> {
    let empty = Map::new();
    let map = |name: &str| match present(r, name) {
        None => Ok(&empty),
        Some(Value::Object(keys)) => Ok(keys),
        Some(_) => Err(refused(format!("{name} must map each DID to its key"))),
    };
    let (ed25519, mldsa) = (map("vetoPublicKeys")?, map("vetoMldsaPublicKeys")?);
    if let Some(did) = mldsa.keys().find(|did| !ed25519.contains_key(*did)) {
        return Err(refused(format!(
            "vetoMldsaPublicKeys names {}, which vetoPublicKeys does not",
            if is_plain_did(did) { did } else { "a DID" }
        )));
    }
    ed25519
        .iter()
        .map(|(did, key)| {
            let keys = SignerKeys {
                ed25519: crate::signed_record::public_key(key),
                mldsa: crate::hybrid::mldsa_public_member(mldsa.get(did), "vetoMldsaPublicKeys")?,
                second,
            };
            Ok((did.clone(), keys))
        })
        .collect()
}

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
/// 5. With `minClass`, the announced class takes at least that much care
///    (`class_below_minimum`).
/// 6. A wait that can be read, above zero for a risky class
///    (`window_missing`). With `minWaitSeconds`, the wait is at least that
///    long (`wait_below_minimum`). Times that can be read
///    (`malformed_time`).
/// 7. The closing time is no later than `now` plus the skew
///    (`closed_in_future`).
/// 8. Each witness given holds up (the escrow and log reasons). The agent is not its own witness (`window_not_witnessed`). An action that
///    is risky or sets a wait, with no witness, is `window_not_witnessed`
///    while witnesses are required.
/// 9. The wait is over (`challenge_window_not_elapsed`). It starts at the
///    opening time, or at the latest witness when that is later. With a
///    witness it must be over on `now`, and the closing time must be a full
///    wait after that start (to the whole second), with no skew. With no
///    witness the closing time must be a full wait after the opening time.
/// 10. No veto from a person who may object (`vetoed`), and none that names
///     such a person and this action and that the key given does not verify
///     (`veto_not_checked`, with `:issuer=<did>` for a plain DID).
/// 11. No other announcement of the same action by the same agent with more
///     care (`intent_weakened`), and none of those that the agent's keys do
///     not verify (`other_intent_not_checked`).
///
/// An ML-DSA proof is checked with the key given for its signer:
/// `executorMldsaPublicKey`, `intentMldsaPublicKey`, `vetoMldsaPublicKeys` (by
/// DID), `escrowMldsaPublicKey` and `logMldsaPublicKey`. Every record must
/// carry both proofs. With `requirePostQuantum` false each record is checked
/// with its Ed25519 proof alone; an escrow receipt whose ML-DSA key is given
/// still needs both.
fn check_execution(r: &Map<String, Value>) -> Result<Option<String>> {
    // Caller errors first, before any check, as the reference raises them.
    let now = protocol_time(r, "now")?.1;
    let skew = match present(r, "clockSkewSeconds") {
        None => 30,
        Some(v) => crate::time::clock_skew_from_json(v)?,
    };
    let skew = crate::time::check_clock_skew(skew)?;
    let vetoes = object_records(r, "vetoes", "a VouchVetoCredential")?;
    let others = object_records(r, "otherIntents", "an announcement")?;
    let require_witness = match present(r, "requireWitness") {
        None => REQUIRE_WITNESS_BY_DEFAULT,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(refused("requireWitness must be true, false or null")),
    };
    let min_class = match present(r, "minClass") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .filter(|c| KNOWN_CLASSES.contains(c))
                .map(|c| class_rank(Some(&json!(c))))
                .ok_or_else(|| {
                    refused(format!(
                        "minClass must be one of: {}",
                        KNOWN_CLASSES.join(", ")
                    ))
                })?,
        ),
    };
    let min_wait =
        match present(r, "minWaitSeconds") {
            None => None,
            Some(v) => match Wait::read(v) {
                Some(floor @ Wait::Exact(_)) => Some(floor),
                _ => return Err(refused(
                    "minWaitSeconds must be a whole number of seconds, zero or more, below 2^64",
                )),
            },
        };
    let second = SecondProof::from_json(r.get("requirePostQuantum"))?;
    let keys = |key: &str, mldsa: &str| -> Result<Option<SignerKeys>> {
        let keys = SignerKeys::optional(r, key, mldsa)?;
        Ok(keys.map(|keys| SignerKeys { second, ..keys }))
    };
    let executor_key = SignerKeys {
        second,
        ..SignerKeys::required(r, "executorPublicKey", "executorMldsaPublicKey")?
    };
    let intent_key = keys("intentPublicKey", "intentMldsaPublicKey")?;
    // An escrow's ML-DSA key alone checks nothing, and was never an error.
    let escrow_key = match present(r, "escrowPublicKey") {
        Some(_) => keys("escrowPublicKey", "escrowMldsaPublicKey")?,
        None => {
            crate::hybrid::mldsa_public_member(
                r.get("escrowMldsaPublicKey"),
                "escrowMldsaPublicKey",
            )?;
            None
        }
    };
    let log_key = keys("logPublicKey", "logMldsaPublicKey")?;
    let veto_keys = veto_keys(r, second)?;
    let execution = required_record(r, "executeCredential")?;
    let intent = required_record(r, "intentCredential")?;
    let escrow_receipt = record_text(r, "escrowReceipt")?;
    let log_receipt = record_text(r, "logReceipt")?;

    if !has_type(&execution, EXECUTE_TYPE) {
        return Ok(Some(REASON_NOT_EXECUTE.into()));
    }
    if let Some(reason) = unsigned(&execution, &executor_key, REASON_INVALID_PROOF) {
        return Ok(Some(reason.into()));
    }

    // Only the agent that made the announcement may carry it out.
    let agent = issuer(&intent);
    if agent.is_none() || issuer(&execution) != agent {
        return Ok(Some(REASON_UNAUTHORIZED_EXECUTOR.into()));
    }

    let announcer_key = intent_key.as_ref().unwrap_or(&executor_key);
    let general = match intent_key {
        None => REASON_INTENT_NOT_CHECKED,
        Some(_) => REASON_INVALID_PROOF,
    };
    if !has_type(&intent, INTENT_TYPE) {
        return Ok(Some(general.into()));
    }
    if let Some(reason) = unsigned(&intent, announcer_key, general) {
        return Ok(Some(reason.into()));
    }

    // The execution is for this announcement, and for exactly its action.
    let esub = obj(&execution, &["credentialSubject"]);
    let isub = obj(&intent, &["credentialSubject"]);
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
    let class = get(isub, "reversibilityClass");
    if min_class.is_some_and(|floor| class_rank(class) < floor) {
        return Ok(Some(REASON_CLASS_BELOW_MINIMUM.into()));
    }

    let window = get(isub, "challengeWindow").and_then(Value::as_object);
    let wait = match get(window, "minSeconds") {
        None => Some(Wait::Exact(0)),
        Some(v) => Wait::read(v),
    };
    let authorities = dids(get(window, "vetoAuthorities"));
    let risky = requires_window(class);
    let (Some(wait), Some(authorities)) = (wait, authorities) else {
        return Ok(Some(REASON_WINDOW_MISSING.into()));
    };
    if risky && wait.is_zero() {
        return Ok(Some(REASON_WINDOW_MISSING.into()));
    }
    if min_wait.is_some_and(|floor| !wait.surely_at_least(floor)) {
        return Ok(Some(REASON_WAIT_BELOW_MINIMUM.into()));
    }
    let read_time = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
    };
    let opened = read_time(get(window, "opensAt"));
    let evidence = obj(&execution, &["credentialSubject", "windowEvidence"]);
    let closed = read_time(get(evidence, "closedAt"));
    let (Some(mut opened), Some(closed)) = (opened, closed) else {
        return Ok(Some(REASON_MALFORMED_TIME.into()));
    };
    if closed > now + skew {
        return Ok(Some(REASON_CLOSED_IN_FUTURE.into()));
    }

    let witnesses = Witnesses {
        seen_at: present(r, "seenAt"),
        escrow: (escrow_receipt.as_ref(), escrow_key.as_ref()),
        log: (log_receipt.as_ref(), log_key.as_ref()),
    };
    match witnessed(
        &intent,
        [Some(&executor_key), intent_key.as_ref()],
        &witnesses,
    )? {
        Err(reason) => return Ok(Some(reason)),
        Ok(None) => {
            if (risky || !wait.is_zero()) && require_witness {
                return Ok(Some(REASON_WINDOW_NOT_WITNESSED.into()));
            }
        }
        Ok(Some(seen)) => {
            if !wait.is_zero() {
                // The wait starts at the later of the opening time and the
                // witness. It must be over on the checker's clock, and the
                // closing time the agent wrote must say so too: no skew
                // shortens it. Closing times are written in whole seconds, so
                // that one compares with the start's whole second.
                opened = opened.max(seen);
                if now - opened < wait.ns() {
                    return Ok(Some(REASON_WINDOW_NOT_ELAPSED.into()));
                }
                opened = opened.div_euclid(NS) * NS;
            }
        }
    }
    if closed - opened < wait.ns() {
        return Ok(Some(REASON_WINDOW_NOT_ELAPSED.into()));
    }

    if let Some(reason) = veto_problem(&vetoes, &intent_digest, &authorities, &veto_keys) {
        return Ok(Some(reason));
    }
    Ok(weakened(&intent, &intent_digest, &others, announcer_key))
}

/// `{"executeCredential": text, "intentCredential": text,
/// "executorPublicKey", "executorMldsaPublicKey"?, "intentPublicKey"?,
/// "intentMldsaPublicKey"?, "vetoes"? [text], "vetoPublicKeys"? {did: key},
/// "vetoMldsaPublicKeys"? {did: key}, "now", "clockSkewSeconds"? (30), "seenAt"?,
/// "escrowReceipt"? text, "escrowPublicKey"?, "escrowMldsaPublicKey"?,
/// "requirePostQuantum"? (true), "logReceipt"? text of {index,
/// proof, sth}, "logPublicKey"?, "logMldsaPublicKey"?, "otherIntents"? [text], "requireWitness"?
/// (true), "minClass"?, "minWaitSeconds"?}` to `{"ok", "reason"}`. `ok` is
/// true only when there is no reason. A request that cannot be used is an error.
pub(crate) fn check_execution_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let reason = check_execution(object(request, &CHECK_MEMBERS)?)?;
    let ok = reason.is_none();
    Ok(json!({"ok": ok, "reason": reason}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    const NOW: &str = "2026-12-24T12:00:00Z";
    const AGENT: &str = "did:web:agent.example";
    const BOSS: &str = "did:web:boss.example";

    fn seed(n: u8) -> String {
        STANDARD.encode([n; 32])
    }

    fn key(n: u8) -> String {
        STANDARD.encode(crate::keys::Ed25519KeyPair::from_seed(&[n; 32]).public_key())
    }

    fn signer(did: &str, n: u8) -> Value {
        json!({"did": did, "verificationMethod": format!("{did}#key-1"), "seed": seed(n),
               "postQuantum": false})
    }

    /// The record a builder answered, read back.
    fn document(answer: Result<Value>) -> Value {
        let answer = answer.unwrap();
        assert_eq!(answer["signed"], json!(true));
        serde_json::from_str(answer["document"].as_str().unwrap()).unwrap()
    }

    fn announce_as(class: &str, opened: &str, wait: u64) -> Value {
        document(commit_intent_json(&json!({
            "fn": "commitIntent", "signer": signer(AGENT, 1),
            "intent": {"action": "transfer_funds", "target": "acct:vendor-1"},
            "reversibilityClass": class, "minSeconds": wait,
            "vetoAuthorities": [BOSS], "opensAt": opened, "credentialId": "urn:uuid:1",
        })))
    }

    fn announce(opened: &str, wait: u64) -> Value {
        announce_as(CLASS_IRREVERSIBLE_FINANCIAL, opened, wait)
    }

    fn run(intent: &Value, closed: &str) -> Value {
        document(execute_json(&json!({
            "fn": "execute", "signer": signer(AGENT, 1), "intentCredential": intent.to_string(),
            "closedAt": closed, "credentialId": "urn:uuid:2",
        })))
    }

    fn veto(intent: &Value, by: &str, n: u8) -> Value {
        document(veto_intent_json(&json!({
            "fn": "vetoIntent", "signer": signer(by, n), "intentCredential": intent.to_string(),
            "validFrom": NOW, "credentialId": "urn:uuid:3",
        })))
    }

    fn check_on(intent: &Value, extra: Value) -> Value {
        let mut request = json!({
            "fn": "checkExecution", "executeCredential": run(intent, NOW).to_string(),
            "intentCredential": intent.to_string(), "executorPublicKey": key(1), "now": NOW,
            "seenAt": "2026-12-20T00:00:00Z", "requirePostQuantum": false,
        });
        for (name, value) in extra.as_object().unwrap() {
            request[name] = value.clone();
        }
        check_execution_json(&request).unwrap_or_else(|e| json!({"error": e.to_string()}))
    }

    /// The answer to a good action.
    fn accepted() -> Value {
        json!({"ok": true, "reason": null})
    }

    fn check(extra: Value) -> Value {
        check_on(&announce("2026-12-23T11:59:00Z", 86_400), extra)
    }

    #[test]
    fn a_waited_and_witnessed_action_is_accepted() {
        assert_eq!(check(json!({})), accepted());
    }

    #[test]
    fn a_risky_action_with_no_witness_is_refused_by_default() {
        let answer = check(json!({"seenAt": null}));
        assert_eq!(answer["reason"], json!(REASON_WINDOW_NOT_WITNESSED));
        assert_eq!(answer["ok"], json!(false));
        assert_eq!(
            check(json!({"seenAt": null, "requireWitness": false})),
            accepted()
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
    fn a_costly_action_with_a_wait_needs_a_witness_too() {
        let intent = announce_as(CLASS_REVERSIBLE_COSTLY, "2026-12-22T12:00:00Z", 86_400);
        for asked in [json!(true), json!(null)] {
            let answer = check_on(&intent, json!({"seenAt": null, "requireWitness": asked}));
            assert_eq!(answer["reason"], json!(REASON_WINDOW_NOT_WITNESSED));
        }
        let taken = check_on(&intent, json!({"seenAt": null, "requireWitness": false}));
        assert_eq!(taken, accepted());
        // With no wait there is nothing to witness.
        let at_once = announce_as(CLASS_REVERSIBLE_COSTLY, NOW, 0);
        assert_eq!(
            check_on(&at_once, json!({"seenAt": null, "requireWitness": true})),
            accepted()
        );
    }

    #[test]
    fn the_callers_class_rule_stops_a_relabelled_action() {
        let relabelled = announce_as(CLASS_REVERSIBLE, NOW, 0);
        let refused = check_on(
            &relabelled,
            json!({"minClass": CLASS_IRREVERSIBLE_FINANCIAL}),
        );
        assert_eq!(refused["reason"], json!(REASON_CLASS_BELOW_MINIMUM));
        let costly = check_on(&relabelled, json!({"minClass": CLASS_REVERSIBLE_COSTLY}));
        assert_eq!(costly["reason"], json!(REASON_CLASS_BELOW_MINIMUM));
        assert_eq!(
            check_on(&relabelled, json!({"minClass": CLASS_REVERSIBLE})),
            accepted()
        );
        assert_eq!(
            check(json!({"minClass": CLASS_IRREVERSIBLE_EXTERNAL})),
            accepted()
        );
        for odd in [json!("risky"), json!(2), json!([CLASS_REVERSIBLE])] {
            let answer = check(json!({ "minClass": odd }));
            assert!(answer.get("error").is_some(), "{odd}");
            assert!(!answer["error"].as_str().unwrap().contains("risky"));
        }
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
        assert_eq!(
            check(json!({"executorPublicKey": "%%"}))["reason"],
            json!(REASON_INVALID_PROOF)
        );
        assert!(check(json!({"executorPublicKey": null}))
            .get("error")
            .is_some());
        assert_eq!(
            check(json!({"executorPublicKey": 5}))["reason"],
            json!(REASON_INVALID_PROOF)
        );
        assert_eq!(
            check(json!({"intentPublicKey": key(2)}))["reason"],
            json!(REASON_INVALID_PROOF)
        );
    }

    #[test]
    fn a_did_key_issuer_signs_only_with_its_own_key() {
        let public = crate::keys::Ed25519KeyPair::from_seed(&[2; 32]).public_key();
        let b = format!(
            "did:key:{}",
            crate::multikey::encode_ed25519_public(&public).unwrap()
        );
        let vm = format!("{b}#{}", b.trim_start_matches("did:key:"));
        let request = json!({
            "fn": "commitIntent",
            "signer": {"did": b, "verificationMethod": vm, "seed": seed(1), "postQuantum": false},
            "intent": {"action": "pay", "target": "x"}, "reversibilityClass": "reversible",
            "opensAt": NOW,
        });
        let refused = commit_intent_json(&request).unwrap_err().to_string();
        assert!(refused.contains("not the key of signer.did"), "{refused}");
        // A record made by hand with key 1 under B's name never checks.
        let mut record = request.clone();
        record["signer"] = json!({"did": b, "verificationMethod": vm});
        let answer = commit_intent_json(&record).unwrap();
        assert_eq!(answer["signed"], json!(false));
        let unsigned: Value = serde_json::from_str(answer["document"].as_str().unwrap()).unwrap();
        let options = crate::data_integrity::BuildProofOptions::new(&vm, NOW);
        let mut forged = unsigned.clone();
        let proof = crate::data_integrity::build_proof(&unsigned, &[1u8; 32], &options).unwrap();
        forged["proof"] = proof;
        let verify = |k: String| {
            verify_intent_json(
                &json!({"fn": "verifyIntent", "credential": forged.to_string(),
                        "publicKey": k, "requirePostQuantum": false}),
            )
            .unwrap()["ok"]
                .clone()
        };
        assert_eq!(verify(key(1)), json!(false));
        assert_eq!(verify(key(2)), json!(false));
    }

    #[test]
    fn a_veto_from_a_person_given_a_key_counts_even_when_not_listed() {
        let first = announce(NOW, 60);
        let no = veto(&first, BOSS, 7);
        // The same action announced again as reversible, with nobody listed.
        let again = document(commit_intent_json(&json!({
            "fn": "commitIntent", "signer": signer(AGENT, 1),
            "intent": {"action": "transfer_funds", "target": "acct:vendor-1"},
            "reversibilityClass": CLASS_REVERSIBLE, "opensAt": NOW, "credentialId": "urn:uuid:1",
        })));
        let with_key = check_on(
            &again,
            json!({"vetoes": [no.to_string()], "vetoPublicKeys": {BOSS: key(7)}}),
        );
        assert_eq!(with_key["reason"], json!(REASON_VETOED));
        let null_key = check_on(
            &again,
            json!({"vetoes": [no.to_string()], "vetoPublicKeys": {BOSS: null}}),
        );
        assert_eq!(
            null_key["reason"],
            json!(format!("{REASON_VETO_NOT_CHECKED}:issuer={BOSS}"))
        );
        let nobody = check_on(&again, json!({"vetoes": [no.to_string()]}));
        assert_eq!(nobody, accepted());
    }

    #[test]
    fn a_veto_naming_its_person_that_does_not_verify_refuses() {
        let intent = announce("2026-12-23T11:59:00Z", 86_400);
        let no = veto(&intent, BOSS, 7);
        // Signed with a newer key of the person, while the caller holds the
        // older one.
        let older = check_on(
            &intent,
            json!({"vetoes": [no.to_string()], "vetoPublicKeys": {BOSS: key(8)}}),
        );
        assert_eq!(
            older["reason"],
            json!(format!("{REASON_VETO_NOT_CHECKED}:issuer={BOSS}"))
        );
        let mut changed = no.clone();
        changed["credentialSubject"]["reason"] = json!("changed");
        let broken = check_on(
            &intent,
            json!({"vetoes": [changed.to_string()], "vetoPublicKeys": {BOSS: key(7)}}),
        );
        assert_eq!(
            broken["reason"],
            json!(format!("{REASON_VETO_NOT_CHECKED}:issuer={BOSS}"))
        );
        // A key that cannot be used checks nothing: never an error.
        for odd in [json!(5), json!("%%"), json!("")] {
            let answer = check_on(
                &intent,
                json!({"vetoes": [no.to_string()], "vetoPublicKeys": {BOSS: odd}}),
            );
            assert_eq!(
                answer["reason"],
                json!(format!("{REASON_VETO_NOT_CHECKED}:issuer={BOSS}"))
            );
        }
        // A proof that names another party's key does not verify under this
        // person's key either: nobody here can tell, so it refuses too.
        let mut other = no.clone();
        other["proof"]["verificationMethod"] = json!("did:web:other.example#key-1");
        let held = check_on(
            &intent,
            json!({"vetoes": [other.to_string()], "vetoPublicKeys": {BOSS: key(8)}}),
        );
        assert_eq!(
            held["reason"],
            json!(format!("{REASON_VETO_NOT_CHECKED}:issuer={BOSS}"))
        );
        // A veto for another action is not picked at all.
        let mut elsewhere = no;
        elsewhere["credentialSubject"]["intentDigest"]["digest"] = json!("uAAAA");
        let skipped = check_on(
            &intent,
            json!({"vetoes": [elsewhere.to_string()], "vetoPublicKeys": {BOSS: key(8)}}),
        );
        assert_eq!(skipped, accepted());
    }

    #[test]
    fn a_builder_signs_only_for_the_action_shown() {
        let intent = announce("2026-12-23T11:59:00Z", 86_400);
        // The digest of another action, put into a copy of the announcement.
        let mut swapped = intent.clone();
        swapped["credentialSubject"]["actionDigest"]["digest"] =
            json!(action_digest(&json!({"action": "read", "target": "weather"})).unwrap());
        type Build = fn(&Value) -> Result<Value>;
        let builders: [(&str, Build, Value); 2] = [
            (
                "vetoIntent",
                veto_intent_json,
                json!({"validFrom": "2026-12-23T12:00:00Z"}),
            ),
            (
                "execute",
                execute_json,
                json!({"closedAt": "2026-12-24T12:00:00Z"}),
            ),
        ];
        for (name, build, extra) in builders {
            let mut request = json!({
                "fn": name, "signer": signer(BOSS, 7), "intentCredential": swapped.to_string(),
            });
            request
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            assert!(build(&request).is_err(), "{name}");
            // With the agent's key the announcement must verify too.
            request["intentCredential"] = json!(intent.to_string());
            request["intentPublicKey"] = json!(key(1));
            request["requirePostQuantum"] = json!(false);
            assert!(build(&request).is_ok(), "{name}");
            request["intentPublicKey"] = json!(key(8));
            assert!(build(&request).is_err(), "{name}");
        }
    }

    #[test]
    fn only_a_plain_did_goes_into_a_reason() {
        for plain in [
            "did:web:boss.example",
            "did:key:z6Mk",
            "did:a1:b:c%2F",
            "did:x:-",
        ] {
            assert!(is_plain_did(plain), "{plain}");
        }
        assert!(is_plain_did(&format!("did:web:{}", "a".repeat(248))));
        assert!(!is_plain_did(&format!("did:web:{}", "a".repeat(249))));
        for odd in [
            "did:web:x\nvetoed",
            "did:web:",
            "did:web:x:",
            "did:Web:x",
            "did:web:x y",
            "did::x",
            "web:x",
            "did:web:x\u{2028}",
        ] {
            assert!(!is_plain_did(odd), "{odd:?}");
        }
    }

    #[test]
    fn requests_take_records_as_text_only() {
        let intent = announce("2026-12-23T11:59:00Z", 86_400);
        let as_object = check(json!({"intentCredential": intent}));
        assert!(as_object.get("error").is_some());
        let twice = r#"{"type": "x", "type": "y"}"#;
        assert!(check(json!({"intentCredential": twice}))
            .get("error")
            .is_some());
        let big = r#"{"n": 100000000000000000001}"#;
        assert!(check(json!({"executeCredential": big}))
            .get("error")
            .is_some());
        assert!(check(json!({"vetoes": [{}]})).get("error").is_some());
        assert!(check(json!({"vetoes": ["[]"]})).get("error").is_some());
        assert!(check(json!({"otherIntents": "{}"})).get("error").is_some());
    }

    #[test]
    fn an_unknown_member_is_refused() {
        assert!(check(json!({"seenAT": NOW})).get("error").is_some());
        assert!(check(json!({"ok": true})).get("error").is_some());
    }

    #[test]
    fn a_builder_error_never_repeats_what_it_was_given() {
        let long = "x".repeat(10_000);
        let error = commit_intent_json(&json!({
            "fn": "commitIntent", "signer": signer(AGENT, 1),
            "intent": {"action": "pay", "target": "x"}, "reversibilityClass": long,
            "opensAt": NOW,
        }))
        .unwrap_err()
        .to_string();
        assert!(error.len() < 200, "{error}");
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
        let expected = encode_multibase(&Sha256::digest(br#"{"action":"a","target":"b"}"#));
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
}
