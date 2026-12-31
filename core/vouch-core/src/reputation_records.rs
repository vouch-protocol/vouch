//! The signed records behind a score: receipts, disputes, proofs.
//!
//! A build rule returns an unsigned document. The host signs it with
//! `prepare` and `attach` of the proof rules, so the private key never comes
//! here. A signed record comes back in as its JSON text, so no number changes
//! on the way.
//!
//! A record counts only when its proof verifies under the key given, the
//! proof names a key of the record's issuer, and a `did:key` issuer is that
//! very key. With the issuer's ML-DSA key, the record carries an ML-DSA proof
//! too, and that must verify as well.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::rule_request::{
    credential_id, has_type, object, optional_text, present, protocol_time, record_text, refuse,
    refused, required, required_record, text_member,
};
use crate::signed_record::{
    method_names_party, pin_keys, signature_problem, Key, ProofProblem, SecondProof,
};
use crate::time::{epoch_seconds_to_iso, parse_protocol_time_ns, window_state_ns, WindowState};

pub(crate) const STATE_RECEIPT: &str = "StateReceipt";
pub(crate) const PENALTY_RECEIPT: &str = "PenaltyReceipt";
pub(crate) const OUTCOME_ATTESTATION: &str = "OutcomeAttestationCredential";
pub(crate) const REVIEW: &str = "ReviewCredential";
pub(crate) const SNAPSHOT: &str = "ReputationCredential";
const THRESHOLD_PROOF: &str = "ReputationThresholdProof";
const DISPUTE: &str = "DisputeCredential";
const RESOLUTION: &str = "DisputeResolution";

const CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
const CONTEXT_VOUCH: &str = "https://vouch-protocol.com/contexts/v1";

/// The clock difference allowed when a caller names none.
pub(crate) const DEFAULT_SKEW: i64 = 30;
const NS: i128 = 1_000_000_000;
const LAST_SECOND: i64 = 253_402_300_799;

pub(crate) const MALFORMED: &str = "reputation_record_malformed";
pub(crate) const KEY_MISSING: &str = "reputation_key_missing";
pub(crate) const KEY_UNUSABLE: &str = "reputation_key_unusable";
pub(crate) const PROOF_INVALID: &str = "reputation_proof_invalid";
/// The record carries the Ed25519 proof alone, and both are asked for.
pub(crate) const POST_QUANTUM_REQUIRED: &str = "reputation_post_quantum_required";
/// The record carries both proofs, and no ML-DSA key was given to check one.
pub(crate) const MLDSA_KEY_MISSING: &str = "reputation_mldsa_key_missing";
pub(crate) const ISSUER_MISMATCH: &str = "reputation_issuer_mismatch";
pub(crate) const WINDOW_UNREADABLE: &str = "reputation_window_unreadable";
pub(crate) const NOT_YET_VALID: &str = "reputation_not_yet_valid";
pub(crate) const EXPIRED: &str = "reputation_expired";
pub(crate) const SUBJECT_MISMATCH: &str = "reputation_subject_mismatch";
const AUDIENCE_MISMATCH: &str = "reputation_audience_mismatch";
const PREDICATE_UNMET: &str = "reputation_predicate_unmet";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    MALFORMED,
    KEY_MISSING,
    KEY_UNUSABLE,
    PROOF_INVALID,
    POST_QUANTUM_REQUIRED,
    MLDSA_KEY_MISSING,
    ISSUER_MISMATCH,
    WINDOW_UNREADABLE,
    NOT_YET_VALID,
    EXPIRED,
    SUBJECT_MISMATCH,
    AUDIENCE_MISMATCH,
    PREDICATE_UNMET,
];

// ---------------------------------------------------------------------------
// What every reader of a signed record shares
// ---------------------------------------------------------------------------

/// The DID a member names: text, or the `id` of an object.
pub(crate) fn named(party: Option<&Value>) -> Option<&str> {
    let party = match party {
        Some(Value::Object(o)) => o.get("id"),
        other => other,
    };
    party.and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// The agent a record is about.
pub(crate) fn subject_id(record: &Value) -> Option<&str> {
    record
        .get("credentialSubject")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The keys given for one issuer, as a request holds them: its Ed25519 key,
/// its ML-DSA key beside it (or both in one, as [`pin_keys`] reads them), and
/// what is asked of the ML-DSA proof.
#[derive(Clone, Copy)]
pub(crate) struct IssuerKeys<'a> {
    pub(crate) key: Option<&'a Value>,
    pub(crate) mldsa: Option<&'a Value>,
    pub(crate) second: SecondProof,
}

impl<'a> IssuerKeys<'a> {
    /// The members `publicKey`, `mldsaPublicKey` and `requirePostQuantum`.
    pub(crate) fn read(members: &'a Map<String, Value>) -> Result<IssuerKeys<'a>> {
        // A key that is not an ML-DSA key is the caller's mistake.
        crate::hybrid::mldsa_public_member(members.get("mldsaPublicKey"), "mldsaPublicKey")?;
        Ok(IssuerKeys {
            key: members.get("publicKey"),
            mldsa: members.get("mldsaPublicKey"),
            second: SecondProof::from_json(members.get("requirePostQuantum"))?,
        })
    }
}

/// Check the proofs of a record against the keys given for its issuer.
/// Returns the raw Ed25519 key that checked it, or the reason it does not
/// count.
pub(crate) fn signed_by_issuer(
    record: &Value,
    keys: IssuerKeys<'_>,
) -> core::result::Result<[u8; 32], &'static str> {
    let key = keys.key.filter(|k| !k.is_null()).ok_or(KEY_MISSING)?;
    let (key, pinned) = pin_keys(key).ok_or(KEY_UNUSABLE)?;
    let key = *Key::read(&key).raw().ok_or(KEY_UNUSABLE)?;
    let mldsa = crate::hybrid::mldsa_public_member(keys.mldsa, "mldsaPublicKey")
        .map_err(|_| KEY_UNUSABLE)?
        .or(pinned);
    let rule = keys.second.with_key(mldsa.as_deref());
    let issuer = named(record.get("issuer"));
    match signature_problem(record, issuer.unwrap_or_default(), &key, rule) {
        None => {}
        Some(ProofProblem::PostQuantumRequired) => return Err(POST_QUANTUM_REQUIRED),
        Some(ProofProblem::MldsaKeyMissing) => return Err(MLDSA_KEY_MISSING),
        Some(ProofProblem::NotByParty) => return Err(ISSUER_MISMATCH),
        Some(_) => return Err(PROOF_INVALID),
    }
    let issuer = issuer.ok_or(ISSUER_MISMATCH)?;
    if !method_names_party(record, issuer, &key) {
        return Err(ISSUER_MISMATCH);
    }
    Ok(key)
}

/// The `validFrom` and `validUntil` of a record, as nanoseconds. None when
/// there is no readable `validFrom`, when `validUntil` cannot be read, or
/// when the record ends before it starts. No `validUntil` is no end.
pub(crate) fn window(record: &Value) -> Option<(i128, Option<i128>)> {
    let time = |v: &Value| v.as_str().and_then(|s| parse_protocol_time_ns(s).ok());
    let from = time(record.get("validFrom")?)?;
    let until = match record.get("validUntil") {
        None | Some(Value::Null) => None,
        Some(v) => Some(time(v)?),
    };
    if until.is_some_and(|until| from > until) {
        return None;
    }
    Some((from, until))
}

/// The reason `at` is outside a record's dates, if it is.
pub(crate) fn window_reason(record: &Value, at: i128, skew: i128) -> Option<&'static str> {
    let Some((from, until)) = window(record) else {
        return Some(WINDOW_UNREADABLE);
    };
    match window_state_ns(at, Some(from), until, skew) {
        WindowState::Ok => None,
        WindowState::NotYetValid => Some(NOT_YET_VALID),
        WindowState::Expired => Some(EXPIRED),
        WindowState::Inverted => Some(WINDOW_UNREADABLE),
    }
}

/// A finite number, as a double. Text and true/false are not numbers.
pub(crate) fn finite(value: Option<&Value>) -> Option<f64> {
    value.and_then(Value::as_f64).filter(|n| n.is_finite())
}

// ---------------------------------------------------------------------------
// Building
// ---------------------------------------------------------------------------

/// The `now` of a build rule in whole seconds.
fn issued_second(request: &Map<String, Value>) -> Result<i64> {
    let (_, ns) = protocol_time(request, "now")?;
    Ok(ns.div_euclid(NS) as i64)
}

fn non_empty<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    let text = text_member(request, name)?;
    if text.is_empty() {
        return refuse(format!("{name} must not be empty"));
    }
    Ok(text)
}

/// The document every build rule starts from, with `validUntil` when
/// `validSeconds` was given.
fn document(request: &Map<String, Value>, kind: &str, subject: Value) -> Result<Value> {
    let from = issued_second(request)?;
    let mut credential = json!({
        "@context": [CONTEXT_V2, CONTEXT_VOUCH],
        "type": ["VerifiableCredential", kind],
        "id": credential_id(request)?,
        "issuer": non_empty(request, "issuer")?,
        "validFrom": epoch_seconds_to_iso(from),
        "credentialSubject": subject,
    });
    if let Some(seconds) = present(request, "validSeconds") {
        let until = seconds
            .as_i64()
            .filter(|s| *s > 0)
            .and_then(|s| from.checked_add(s))
            .filter(|u| *u <= LAST_SECOND)
            .ok_or_else(|| {
                refused("validSeconds must be a whole number of seconds greater than zero")
            })?;
        credential["validUntil"] = json!(epoch_seconds_to_iso(until));
    }
    Ok(json!({ "credential": credential }))
}

/// Copy an optional text member into `target` under `as_name`.
fn copy_text(
    request: &Map<String, Value>,
    name: &str,
    target: &mut Value,
    as_name: &str,
) -> Result<()> {
    if let Some(text) = optional_text(request, name)? {
        target[as_name] = json!(text);
    }
    Ok(())
}

/// An unsigned receipt.
///
/// `{"fn": "reputation.receipt", "kind": "state", "issuer", "agent",
/// "interactionId", "action", "result": "success" | "failure", "slaMet"?,
/// "now", "credentialId"?}`, or `"kind": "penalty"` with `"penaltyKind"`,
/// `"severity"?` (0 to 1, default 1) and `"dimension"?` (default
/// `compliance`) in place of action, result and slaMet. To `{"credential"}`.
pub(crate) fn receipt_json(request: &Value) -> Result<Value> {
    let penalty = match request.get("kind").and_then(Value::as_str) {
        Some("state") => false,
        Some("penalty") => true,
        _ => return refuse("kind must be \"state\" or \"penalty\""),
    };
    let mut names = vec![
        "fn",
        "kind",
        "issuer",
        "agent",
        "interactionId",
        "now",
        "credentialId",
    ];
    if penalty {
        names.extend(["penaltyKind", "severity", "dimension"]);
    } else {
        names.extend(["action", "result", "slaMet"]);
    }
    let members = object(request, &names)?;
    let mut subject = json!({
        "id": non_empty(members, "agent")?,
        "interactionId": text_member(members, "interactionId")?,
    });
    if penalty {
        let severity = match present(members, "severity") {
            None => 1.0,
            some => finite(some)
                .filter(|s| (0.0..=1.0).contains(s))
                .ok_or_else(|| refused("severity must be a number from 0 to 1"))?,
        };
        subject["kind"] = json!(text_member(members, "penaltyKind")?);
        subject["severity"] = json!(severity);
        subject["dimension"] = json!(optional_text(members, "dimension")?.unwrap_or("compliance"));
        return document(members, PENALTY_RECEIPT, subject);
    }
    let result = text_member(members, "result")?;
    if result != "success" && result != "failure" {
        return refuse("result must be 'success' or 'failure'");
    }
    subject["action"] = json!(text_member(members, "action")?);
    subject["result"] = json!(result);
    if let Some(met) = present(members, "slaMet") {
        if !met.is_boolean() {
            return refuse("slaMet must be true or false");
        }
        subject["slaMet"] = met.clone();
    }
    document(members, STATE_RECEIPT, subject)
}

/// An unsigned dispute of a receipt.
///
/// `{"fn": "reputation.dispute", "issuer", "receipt": text, "reason", "now",
/// "credentialId"?}` to `{"credential"}`. It names the receipt by its id and
/// content digest.
pub(crate) fn dispute_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "issuer", "receipt", "reason", "now", "credentialId"],
    )?;
    let receipt = required_record(members, "receipt")?;
    let id = named(receipt.get("id").filter(|v| v.is_string()))
        .ok_or_else(|| refused("the disputed receipt needs an id"))?;
    let subject = json!({
        "id": subject_id(&receipt),
        "receipt": {
            "id": id,
            "digest": crate::reputation::content_digest(&receipt)?,
            "claim": crate::reputation::claim(&receipt),
        },
        "challenger": non_empty(members, "issuer")?,
        "reason": text_member(members, "reason")?,
    });
    document(members, DISPUTE, subject)
}

/// An unsigned answer to a dispute.
///
/// `{"fn": "reputation.resolution", "issuer", "dispute": text, "upheld":
/// bool, "rationale"?, "now", "credentialId"?}` to `{"credential"}`.
pub(crate) fn resolution_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "issuer",
            "dispute",
            "upheld",
            "rationale",
            "now",
            "credentialId",
        ],
    )?;
    let dispute = required_record(members, "dispute")?;
    let upheld = required(members, "upheld")?
        .as_bool()
        .ok_or_else(|| refused("upheld must be true or false"))?;
    let of = |name: &str| dispute.get("credentialSubject").and_then(|s| s.get(name));
    let mut subject = json!({
        "id": of("id"),
        "dispute": dispute.get("id"),
        "receipt": of("receipt"),
        "upheld": upheld,
    });
    copy_text(members, "rationale", &mut subject, "rationale")?;
    document(members, RESOLUTION, subject)
}

/// The `score` of a request: `composite` and `dimensions`, all finite.
fn score_member(members: &Map<String, Value>) -> Result<(f64, &Map<String, Value>)> {
    let score = required(members, "score")?;
    let composite = finite(score.get("composite"))
        .ok_or_else(|| refused("score.composite must be a number"))?;
    let dimensions = score
        .get("dimensions")
        .and_then(Value::as_object)
        .filter(|d| d.values().all(|v| finite(Some(v)).is_some()))
        .ok_or_else(|| refused("score.dimensions must be an object of numbers"))?;
    Ok((composite, dimensions))
}

/// An unsigned score at one moment.
///
/// `{"fn": "reputation.snapshot", "issuer", "agent", "score": {"version",
/// "composite", "dimensions"}, "evidenceRoot"?, "receiptCount"?,
/// "validSeconds"?, "now", "credentialId"?}` to `{"credential"}`. Give the
/// `score`, `evidenceRoot` and `receiptCount` that `reputation.score`
/// answered.
pub(crate) fn snapshot_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "issuer",
            "agent",
            "score",
            "evidenceRoot",
            "receiptCount",
            "validSeconds",
            "now",
            "credentialId",
        ],
    )?;
    let (_, dimensions) = score_member(members)?;
    let score = required(members, "score")?;
    let version = score
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("score.version must be text"))?;
    let mut subject = json!({
        "id": non_empty(members, "agent")?,
        "score": {
            "version": version,
            "composite": score.get("composite"),
            "dimensions": dimensions,
        },
    });
    copy_text(members, "evidenceRoot", &mut subject, "evidenceRoot")?;
    if let Some(count) = present(members, "receiptCount") {
        let count = count
            .as_u64()
            .ok_or_else(|| refused("receiptCount must be a whole number"))?;
        subject["receiptCount"] = json!(count);
    }
    document(members, SNAPSHOT, subject)
}

/// A predicate of a proof: where to look, how to compare, and the number.
fn predicate(given: &Value) -> Option<(&str, &str, f64)> {
    let path = given.get("path")?.as_str()?;
    let op = given.get("op")?.as_str()?;
    Some((path, op, finite(given.get("value"))?))
}

/// An unsigned proof of a score that an agent can carry. It says whether each
/// predicate holds, and never the score.
///
/// `{"fn": "reputation.proof", "issuer", "agent", "score": {"composite",
/// "dimensions"}, "predicates": [{"path": "composite" | "dimensions.<name>",
/// "op": ">=" | ">" | "<=" | "<" | "==", "value": number}], "audience"?,
/// "evidenceRoot"?, "validSeconds"?, "now", "credentialId"?}` to
/// `{"credential"}`.
pub(crate) fn proof_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "issuer",
            "agent",
            "score",
            "predicates",
            "audience",
            "evidenceRoot",
            "validSeconds",
            "now",
            "credentialId",
        ],
    )?;
    let (composite, dimensions) = score_member(members)?;
    let predicates = required(members, "predicates")?
        .as_array()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| refused("at least one predicate is required"))?;
    let mut assertions = Vec::new();
    for given in predicates {
        let (path, op, value) = predicate(given)
            .ok_or_else(|| refused("a predicate is {\"path\", \"op\", \"value\": number}"))?;
        let held = if path == "composite" {
            Some(composite)
        } else {
            path.strip_prefix("dimensions.")
                .and_then(|name| finite(dimensions.get(name)))
        };
        let compare: fn(f64, f64) -> bool = match op {
            ">=" => |a, b| a >= b,
            ">" => |a, b| a > b,
            "<=" => |a, b| a <= b,
            "<" => |a, b| a < b,
            "==" => |a, b| a == b,
            _ => return refuse("unsupported op"),
        };
        assertions.push(json!({
            "path": path,
            "op": op,
            "value": given.get("value"),
            "satisfied": held.is_some_and(|held| compare(held, value)),
        }));
    }
    let mut subject = json!({"id": non_empty(members, "agent")?, "assertions": assertions});
    copy_text(members, "audience", &mut subject, "audience")?;
    copy_text(members, "evidenceRoot", &mut subject, "evidenceRoot")?;
    document(members, THRESHOLD_PROOF, subject)
}

/// Where an agent publishes its receipts, to put in a token before signing.
///
/// `{"fn": "reputation.pointer", "registry", "record"?, "subject"?,
/// "evidenceRoot"?}` to `{"pointer"}`.
pub(crate) fn pointer_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "registry", "record", "subject", "evidenceRoot"],
    )?;
    let mut pointer = json!({
        "type": "AccountabilityRecord",
        "kind": "reputation",
        "ledger": non_empty(members, "registry")?,
    });
    for name in ["record", "subject", "evidenceRoot"] {
        copy_text(members, name, &mut pointer, name)?;
    }
    Ok(json!({ "pointer": pointer }))
}

// ---------------------------------------------------------------------------
// Verifying
// ---------------------------------------------------------------------------

/// Whether one of these records is signed, in date and about this agent.
///
/// `{"fn": "reputation.verify", "type": "state" | "penalty" | "dispute" |
/// "resolution" | "snapshot" | "proof", "record": text, "publicKey",
/// "mldsaPublicKey"?, "requirePostQuantum"?, "subject"?: did}` to
/// `{"allowed", "reasons", "numbers": null, "subject": object | null}`. A `snapshot` or `proof` also needs `"at"` and takes
/// `"clockSkewSeconds"?` (0 to 120, default 30). A `proof` takes
/// `"require"?: [predicate]` and `"audience"?`, and its answer also holds
/// `"assertions"`.
///
/// A record with the Ed25519 proof alone is `reputation_post_quantum_required`
/// when `mldsaPublicKey` is given or `requirePostQuantum` is true.
pub(crate) fn verify_json(request: &Value) -> Result<Value> {
    let (kind, dated) = match request.get("type").and_then(Value::as_str) {
        Some("state") => (STATE_RECEIPT, false),
        Some("penalty") => (PENALTY_RECEIPT, false),
        Some("dispute") => (DISPUTE, false),
        Some("resolution") => (RESOLUTION, false),
        Some("snapshot") => (SNAPSHOT, true),
        Some("proof") => (THRESHOLD_PROOF, true),
        _ => return refuse("type must be state, penalty, dispute, resolution, snapshot or proof"),
    };
    let proof = kind == THRESHOLD_PROOF;
    let mut names = vec![
        "fn",
        "type",
        "record",
        "publicKey",
        "mldsaPublicKey",
        "requirePostQuantum",
        "subject",
    ];
    if dated {
        names.extend(["at", "clockSkewSeconds"]);
    }
    if proof {
        names.extend(["require", "audience"]);
    }
    let members = object(request, &names)?;
    let times = if dated {
        let (_, at) = protocol_time(members, "at")?;
        let skew = match present(members, "clockSkewSeconds") {
            None => DEFAULT_SKEW,
            Some(v) => crate::time::clock_skew_from_json(v)?,
        };
        Some((at, crate::time::seconds_to_ns(skew)))
    } else {
        None
    };
    let keys = IssuerKeys::read(members)?;
    let wanted = optional_text(members, "subject")?;
    let audience = optional_text(members, "audience")?;
    let require = match present(members, "require") {
        None => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|p| predicate(p).ok_or_else(|| refused("require holds predicates")))
            .collect::<Result<Vec<_>>>()?,
        Some(_) => return refuse("require must be a list of predicates"),
    };

    let answer = |reason: Option<&'static str>, subject: Value, assertions: Value| {
        let mut out = crate::limit_record::answer(reason.as_slice(), None);
        out["subject"] = subject;
        if proof {
            out["assertions"] = assertions;
        }
        out
    };
    let no = |reason| Ok(answer(Some(reason), Value::Null, Value::Null));
    let record = match record_text(members, "record") {
        Ok(Some(record)) => record,
        _ => return no(MALFORMED),
    };
    let Some(subject) = record.get("credentialSubject").filter(|s| s.is_object()) else {
        return no(MALFORMED);
    };
    if !has_type(&record, kind) {
        return no(MALFORMED);
    }
    if let Err(reason) = signed_by_issuer(&record, keys) {
        return no(reason);
    }
    if let Some((at, skew)) = times {
        if let Some(reason) = window_reason(&record, at, skew) {
            return no(reason);
        }
    }
    if wanted.is_some_and(|wanted| subject_id(&record) != Some(wanted)) {
        return no(SUBJECT_MISMATCH);
    }
    if !proof {
        return Ok(answer(None, subject.clone(), Value::Null));
    }
    if audience.is_some_and(|a| subject.get("audience").and_then(Value::as_str) != Some(a)) {
        return no(AUDIENCE_MISMATCH);
    }
    let assertions = match subject.get("assertions") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return no(MALFORMED),
    };
    // A predicate stated twice holds only when both statements say so.
    let holds = |(path, op, value): &(&str, &str, f64)| {
        let mut stated = assertions
            .iter()
            .filter(|a| predicate(a) == Some((*path, *op, *value)))
            .peekable();
        stated.peek().is_some() && stated.all(|a| a.get("satisfied") == Some(&Value::Bool(true)))
    };
    let reason = (!require.iter().all(holds)).then_some(PREDICATE_UNMET);
    Ok(answer(reason, subject.clone(), Value::Array(assertions)))
}
