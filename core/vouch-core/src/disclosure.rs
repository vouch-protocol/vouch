//! A comparison in which nobody has to disclose first.
//!
//! A signed round names the participants, what is measured, the comparison, and
//! two log indexes. Each participant logs a blinded commitment before the
//! first index. Once the log is past it, each opens its commitment, by the
//! second. A participant that never committed, never opened or committed twice
//! is named as such.
//!
//! This is the same as `vouch/profiles/pacing/disclosure.py`. Where Python
//! keeps a `RoundState`, a request carries the answer of `collectRound`. The
//! core makes the credentials without a proof; the host signs them.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::dissent::blinded_commitment;
use crate::error::Result;
use crate::grant_chain::{py_repr, truthy};
use crate::log_order::{self, unmb64, TrustedLog};
use crate::pace::{By, Proofs};
use crate::pace::{REASON_MLDSA_KEY_MISSING, REASON_POST_QUANTUM_REQUIRED};
use crate::robotics::mb64;
use crate::rule_request::{object, refuse, refused, unknown_rule};
use crate::rule_text::{py_int, py_str, whole_number};

const DESCRIPTOR_TYPE: &str = "VouchDisclosureRoundDescriptor";
const COMMITMENT_TYPE: &str = "VouchDisclosureCommitment";
const REVEAL_TYPE: &str = "VouchDisclosureReveal";
const CLOSURE_TYPE: &str = "VouchDisclosureClosureRecord";

const PREDICATE_MAXIMUM: &str = "maximum";
const PREDICATE_ORDERING: &str = "ordering";
const PREDICATE_THRESHOLD: &str = "threshold-crossing";
const PREDICATE_EQUALITY: &str = "equality";

const MODE_ABSOLUTE: &str = "absolute";
const MODE_ORDINAL: &str = "ordinal-difference";

const STATE_REVEALED: &str = "revealed";
const STATE_UNREVEALED: &str = "committed-unrevealed";
const STATE_NOT_COMMITTED: &str = "not-committed";
const STATE_DISQUALIFIED: &str = "disqualified";

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_NOT_A_PARTICIPANT: &str = "not_a_participant";
const REASON_ROUND_MISMATCH: &str = "round_mismatch";
const REASON_LATE_COMMITMENT: &str = "commitment_after_closing_index";
const REASON_REVEAL_MISMATCH: &str = "reveal_does_not_open_commitment";
const REASON_LATE_REVEAL: &str = "reveal_after_deadline";
const REASON_DUPLICATE_COMMITMENT: &str = "duplicate_commitment";
const REASON_COPIED_COMMITMENT: &str = "copied_commitment";
const REASON_UNKNOWN_PREDICATE: &str = "unknown_predicate";
const REASON_ROUND_NOT_CLOSED: &str = "round_not_closed";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_COPIED_COMMITMENT,
    REASON_DUPLICATE_COMMITMENT,
    REASON_INVALID_PROOF,
    REASON_MLDSA_KEY_MISSING,
    REASON_POST_QUANTUM_REQUIRED,
    REASON_LATE_COMMITMENT,
    REASON_LATE_REVEAL,
    REASON_NOT_A_PARTICIPANT,
    REASON_REVEAL_MISMATCH,
    REASON_ROUND_MISMATCH,
    REASON_ROUND_NOT_CLOSED,
    REASON_UNKNOWN_PREDICATE,
];

/// The rules of `pacing.disclosure`.
const RULES: &[&str] = &[
    "pacing.disclosure.openRound",
    "pacing.disclosure.descriptorDigest",
    "pacing.disclosure.commitmentPayload",
    "pacing.disclosure.commitMeasurement",
    "pacing.disclosure.revealMeasurement",
    "pacing.disclosure.isClosed",
    "pacing.disclosure.collectRound",
    "pacing.disclosure.closureRecord",
    "pacing.disclosure.evaluatePredicate",
    "pacing.disclosure.absoluteFromOrdinal",
];

/// The rules of `pacing.disclosure`, by the name after it.
pub(crate) fn disclosure_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "openRound" => open_round(request),
        "descriptorDigest" => {
            let members = object(request, &["fn", "descriptor"])?;
            let digest = descriptor_digest(member(members, "descriptor"))?;
            Ok(json!({ "digest": digest }))
        }
        "commitmentPayload" => {
            let members = object(
                request,
                &["fn", "round", "participant", "descriptor", "value"],
            )?;
            let payload = commitment_payload(
                member(members, "round"),
                member(members, "participant"),
                member(members, "descriptor"),
                py_float(member(members, "value"))?,
            );
            Ok(json!({ "payload": payload }))
        }
        "commitMeasurement" => measurement(request, true),
        "revealMeasurement" => measurement(request, false),
        "isClosed" => {
            let members = object(request, &["fn", "descriptor", "logSize"])?;
            let closed = is_closed(member(members, "descriptor"), member(members, "logSize"))?;
            Ok(json!({ "closed": closed }))
        }
        "collectRound" => collect_round(request),
        "closureRecord" => closure_record(request),
        "evaluatePredicate" => evaluate_predicate(request),
        "absoluteFromOrdinal" => {
            let members = object(request, &["fn", "descriptor", "difference"])?;
            let subject = subject_of(member(members, "descriptor"))?;
            let reference = subject
                .get("referenceValue")
                .filter(|value| !value.is_null())
                .ok_or_else(|| refused("descriptor carries no reference value"))?;
            let value = py_float(reference)? + py_float(member(members, "difference"))?;
            Ok(json!({ "value": finite(value)? }))
        }
        _ => unknown_rule(RULES),
    }
}

/// A member, null when it is left out.
fn member<'a>(members: &'a Map<String, Value>, name: &str) -> &'a Value {
    members.get(name).unwrap_or(&Value::Null)
}

/// A float that has a JSON form.
fn finite(value: f64) -> Result<f64> {
    if value.is_finite() {
        Ok(value)
    } else {
        refuse("a finite number was expected")
    }
}

/// Python's `float()` of a value read from JSON, when the result is finite.
fn py_float(value: &Value) -> Result<f64> {
    let read = crate::rule_text::py_float(value);
    finite(read.ok_or_else(|| refused("a number was expected"))?)
}

fn subject_of(credential: &Value) -> Result<&Map<String, Value>> {
    credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("credential has no credentialSubject object"))
}

/// The digest commitments bind to: the descriptor without its proof.
fn descriptor_digest(descriptor: &Value) -> Result<String> {
    if !descriptor.is_object() {
        return refuse("a content digest needs a JSON object");
    }
    log_order::content_key(descriptor).ok_or_else(|| refused("the record has no canonical form"))
}

/// What a blinded commitment covers.
fn commitment_payload(round: &Value, participant: &Value, descriptor: &Value, value: f64) -> Value {
    json!({
        "round": round,
        "participant": participant,
        "descriptor": descriptor,
        "value": value,
    })
}

fn is_closed(descriptor: &Value, log_size: &Value) -> Result<bool> {
    let closing = match subject_of(descriptor)?.get("closingIndex") {
        None => 0,
        Some(value) => py_int(value)?,
    };
    Ok(py_int(log_size)? > closing)
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

fn did_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .filter(|did| !did.is_empty())
        .ok_or_else(|| refused(format!("\"{name}\" is required and must be a string")))
}

fn credential(
    members: &Map<String, Value>,
    issuer: &str,
    kind: &str,
    subject: Map<String, Value>,
) -> Result<Value> {
    let credential = crate::pace::unsigned_credential(members, issuer, kind, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"convenor", "roundId", "participants", "schema", "closingIndex",
/// "revealIndex", "predicate", "mode"?, "referenceValue"?, "validFrom",
/// "id"?}` to `{"credential"}`: the round's descriptor.
fn open_round(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "convenor",
            "roundId",
            "participants",
            "schema",
            "closingIndex",
            "revealIndex",
            "predicate",
            "mode",
            "referenceValue",
            "validFrom",
            "id",
        ],
    )?;
    let convenor = did_member(members, "convenor")?;
    let mut participants = member(members, "participants")
        .as_array()
        .and_then(|names| names.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
        .ok_or_else(|| refused("\"participants\" must be a list of strings"))?;
    participants.sort_unstable();
    if participants.iter().collect::<BTreeSet<_>>().len() < 2 {
        return refuse("a round needs at least two distinct participants");
    }
    let predicate = member(members, "predicate");
    let known = [
        PREDICATE_MAXIMUM,
        PREDICATE_ORDERING,
        PREDICATE_THRESHOLD,
        PREDICATE_EQUALITY,
    ];
    if !predicate.as_str().is_some_and(|p| known.contains(&p)) {
        let shown = py_repr(Some(predicate));
        return refuse(format!("unknown predicate: {shown}"));
    }
    let mode = match members.get("mode") {
        None => MODE_ABSOLUTE,
        Some(given) => match given.as_str() {
            Some(mode) if mode == MODE_ABSOLUTE || mode == MODE_ORDINAL => mode,
            _ => {
                let shown = py_repr(Some(given));
                return refuse(format!("unknown mode: {shown}"));
            }
        },
    };
    let (closing, reveal) = (
        member(members, "closingIndex"),
        member(members, "revealIndex"),
    );
    // Compared as given, before either loses a fraction.
    let after = match (closing.as_i64(), reveal.as_i64()) {
        (Some(closing), Some(reveal)) => reveal > closing,
        _ => match (closing.as_f64(), reveal.as_f64()) {
            (Some(closing), Some(reveal)) => reveal > closing,
            _ => return refuse("a whole number was expected"),
        },
    };
    if !after {
        return refuse("reveal_index must be after closing_index");
    }
    let reference = member(members, "referenceValue");
    if mode == MODE_ORDINAL && reference.is_null() {
        return refuse("ordinal mode requires a reference_value in the descriptor");
    }
    let schema = member(members, "schema");
    if !schema.is_object() {
        return refuse("\"schema\" must be an object");
    }
    let mut subject = Map::new();
    subject.insert("id".into(), member(members, "roundId").clone());
    subject.insert("convenor".into(), convenor.into());
    subject.insert("participants".into(), participants.into());
    subject.insert("schema".into(), schema.clone());
    subject.insert("closingIndex".into(), whole_number(py_int(closing)?)?);
    subject.insert("revealIndex".into(), whole_number(py_int(reveal)?)?);
    subject.insert("predicate".into(), predicate.clone());
    subject.insert("mode".into(), mode.into());
    if !reference.is_null() {
        subject.insert("referenceValue".into(), py_float(reference)?.into());
    }
    credential(members, convenor, DESCRIPTOR_TYPE, subject)
}

/// `{"participant", "descriptor", "value", "blinding", "logIndex"?,
/// "validFrom", "id"?}` to `{"credential"}`: a commitment to a measurement, or
/// the reveal that opens it.
fn measurement(request: &Value, commit: bool) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "participant",
            "descriptor",
            "value",
            "blinding",
            "logIndex",
            "validFrom",
            "id",
        ],
    )?;
    let participant = did_member(members, "participant")?;
    let blinding = member(members, "blinding")
        .as_str()
        .and_then(unmb64)
        .map(Zeroizing::new)
        .ok_or_else(|| refused("malformed multibase value"))?;
    if commit && blinding.len() < 16 {
        return refuse("blinding must be at least 16 bytes");
    }
    let descriptor = member(members, "descriptor");
    let round = subject_of(descriptor)?.get("id");
    let digest = descriptor_digest(descriptor)?;
    let value = py_float(member(members, "value"))?;
    let round_value = round.unwrap_or(&Value::Null);
    let mut subject = Map::new();
    subject.insert(
        "id".into(),
        format!("{}#{participant}", py_str(round)).into(),
    );
    subject.insert("round".into(), round_value.clone());
    subject.insert("descriptor".into(), digest.clone().into());
    subject.insert("participant".into(), participant.into());
    if commit {
        let payload = commitment_payload(round_value, &participant.into(), &digest.into(), value);
        let commitment = blinded_commitment(&payload, &blinding, true)?;
        subject.insert("commitment".into(), commitment.into());
    } else {
        subject.insert("value".into(), value.into());
        subject.insert("blinding".into(), mb64(&blinding).into());
    }
    let index = member(members, "logIndex");
    if !index.is_null() {
        subject.insert("logIndex".into(), whole_number(py_int(index)?)?);
    }
    let kind = if commit { COMMITMENT_TYPE } else { REVEAL_TYPE };
    credential(members, participant, kind, subject)
}

// ---------------------------------------------------------------------------
// Collecting a round
// ---------------------------------------------------------------------------

/// What `collectRound` answers, Python's `RoundState`.
#[derive(Default)]
struct RoundState<'a> {
    round_id: String,
    committed: BTreeMap<&'a str, &'a Value>,
    revealed: BTreeMap<&'a str, f64>,
    states: BTreeMap<&'a str, &'static str>,
    reasons: Vec<&'static str>,
    ordering: Option<&'static str>,
}

impl RoundState<'_> {
    fn to_json(&self) -> Value {
        let named = |state: &str| named(self.states.iter().map(|(n, s)| (*n, *s)), state);
        json!({
            "roundId": self.round_id,
            "committed": self.committed,
            "revealed": self.revealed,
            "states": self.states,
            "reasons": self.reasons,
            "ordering": self.ordering,
            "nonCommitters": named(STATE_NOT_COMMITTED),
            "unrevealed": named(STATE_UNREVEALED),
            "disqualified": named(STATE_DISQUALIFIED),
        })
    }
}

/// The participants in one state, in name order.
fn named<'a>(states: impl Iterator<Item = (&'a str, &'a str)>, state: &str) -> Vec<&'a str> {
    states
        .filter(|(_, s)| *s == state)
        .map(|(name, _)| name)
        .collect()
}

/// The parts of a commitment or a reveal that both are checked for.
struct Entry<'a> {
    participant: &'a str,
    body: &'a Value,
}

/// The participant and body of a record, when it is an object with a subject.
fn entry_of<'a>(record: &'a Value) -> core::result::Result<Entry<'a>, &'static str> {
    let body = match record.get("credentialSubject") {
        _ if !record.is_object() => return Err(REASON_INVALID_PROOF),
        Some(body @ Value::Object(_)) => body,
        other if !truthy(other) => &Value::Null,
        _ => return Err(REASON_INVALID_PROOF),
    };
    let participant = body
        .get("participant")
        .and_then(Value::as_str)
        .ok_or(REASON_NOT_A_PARTICIPANT)?;
    Ok(Entry { participant, body })
}

/// What a round's records are checked against.
struct Round<'a> {
    digest: String,
    keys: &'a Map<String, Value>,
    proofs: Proofs,
    log: Option<TrustedLog<'a>>,
    evidence: &'a Value,
}

impl Round<'_> {
    /// Why a record of this round may not be counted, or its log index
    /// (`None` when it writes none and no log is trusted).
    fn check(
        &self,
        record: &Value,
        entry: &Entry<'_>,
        kind: &str,
    ) -> Result<core::result::Result<Option<u64>, &'static str>> {
        let signed = log_order::signed_form(record);
        let (by, key) = (
            By::Named(entry.participant),
            self.keys.get(entry.participant),
        );
        if let Some(why) = self.proofs.refusal(&signed, by, key, kind)? {
            return Ok(Err(why));
        }
        let issuer = record.get("issuer").and_then(Value::as_str);
        let digest = entry.body.get("descriptor").and_then(Value::as_str);
        if issuer != Some(entry.participant) || digest != Some(self.digest.as_str()) {
            return Ok(Err(REASON_ROUND_MISMATCH));
        }
        if kind == COMMITMENT_TYPE && !entry.body.get("commitment").is_some_and(Value::is_string) {
            return Ok(Err(REASON_ROUND_MISMATCH));
        }
        let Some(log) = &self.log else {
            return Ok(Ok(log_order::asserted_index(entry.body, "logIndex")));
        };
        let filed = log_order::evidence_for(self.evidence, record).unwrap_or(&Value::Null);
        let Some(position) = log.prove_position(record, filed) else {
            return Ok(Err(log_order::REASON_LOG_EVIDENCE_INVALID));
        };
        if log_order::claimed_index_conflicts(entry.body, position.index, "logIndex") {
            return Ok(Err(log_order::REASON_LOG_INDEX_MISMATCH));
        }
        Ok(Ok(Some(position.index)))
    }
}

/// The commitment string a committed record carries.
fn committed_value(record: &Value) -> String {
    py_str(
        record
            .get("credentialSubject")
            .and_then(|s| s.get("commitment")),
    )
}

/// `{"descriptor", "commitments", "reveals", "participantPublicKeys",
/// "convenorPublicKey", "logSize"?, "log"?, "evidence"?,
/// "allowAssertedOrdering"?, "mldsaKeys"?, "requirePostQuantum"?}` to the
/// round's state: `{"roundId", "committed",
/// "revealed", "states", "reasons", "ordering", "nonCommitters",
/// "unrevealed", "disqualified"}`.
fn collect_round(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "descriptor",
            "commitments",
            "reveals",
            "participantPublicKeys",
            "convenorPublicKey",
            "logSize",
            "log",
            "evidence",
            "allowAssertedOrdering",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let log = match member(members, "log") {
        Value::Null => None,
        value => Some(TrustedLog::from_json(value)?),
    };
    let list = |name: &str| {
        member(members, name)
            .as_array()
            .ok_or_else(|| refused(format!("\"{name}\" must be a list")))
    };
    let (commitments, reveals) = (list("commitments")?, list("reveals")?);
    let keys = member(members, "participantPublicKeys")
        .as_object()
        .ok_or_else(|| refused("\"participantPublicKeys\" must be an object"))?;
    let descriptor = member(members, "descriptor");
    let mut state = RoundState::default();
    let key = members.get("convenorPublicKey");
    let proofs = Proofs::of(members)?;
    if let Some(why) = proofs.refusal(descriptor, By::Issuer, key, DESCRIPTOR_TYPE)? {
        state.reasons.push(why);
        return Ok(state.to_json());
    }

    let subject = subject_of(descriptor)?;
    state.round_id = py_str(subject.get("id"));
    let round = Round {
        digest: descriptor_digest(descriptor)?,
        keys,
        proofs,
        log,
        evidence: member(members, "evidence"),
    };
    let index_in = |name: &str| subject.get(name).and_then(Value::as_u64);
    let listed = subject.get("participants");
    let participants: Vec<&str> = match listed {
        other if !truthy(other) => Vec::new(),
        Some(Value::Array(names)) => names
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()
            .ok_or_else(|| refused("a participant must be text"))?,
        Some(Value::Object(names)) => names.keys().map(String::as_str).collect(),
        // Python's `list()` of a string is its letters.
        Some(Value::String(letters)) => letters
            .char_indices()
            .map(|(at, letter)| &letters[at..at + letter.len_utf8()])
            .collect(),
        _ => return refuse("\"participants\" must be a list"),
    };
    let (Some(closing), Some(deadline)) = (index_in("closingIndex"), index_in("revealIndex"))
    else {
        state.reasons.push(REASON_ROUND_MISMATCH);
        return Ok(state.to_json());
    };
    if deadline <= closing {
        state.reasons.push(REASON_ROUND_MISMATCH);
        return Ok(state.to_json());
    }

    let size = if let Some(log) = &round.log {
        state.ordering = Some(log_order::ORDERING_PROVEN);
        if let Some(failure) = log.head_failure() {
            state.reasons.push(failure);
            return Ok(state.to_json());
        }
        log.current_size()
    } else if truthy(members.get("allowAssertedOrdering")) {
        state.ordering = Some(log_order::ORDERING_ASSERTED);
        // A negative size is never past the closing index.
        member(members, "logSize").as_u64()
    } else {
        state.reasons.push(log_order::REASON_ORDERING_UNPROVEN);
        return Ok(state.to_json());
    };
    if size.is_none_or(|size| size <= closing) {
        state.reasons.push(REASON_ROUND_NOT_CLOSED);
        return Ok(state.to_json());
    }

    // Each participant's in-round commitments by content, so one signed
    // commitment given twice, in any form, counts once.
    let mut order: Vec<&str> = Vec::new();
    let mut in_round: BTreeMap<&str, Vec<(String, &Value)>> = BTreeMap::new();
    for commitment in commitments {
        let entry = match entry_of(commitment) {
            Ok(entry) if participants.contains(&entry.participant) => entry,
            Ok(_) => {
                state.reasons.push(REASON_NOT_A_PARTICIPANT);
                continue;
            }
            Err(reason) => {
                state.reasons.push(reason);
                continue;
            }
        };
        match round.check(commitment, &entry, COMMITMENT_TYPE)? {
            Err(reason) => state.reasons.push(reason),
            Ok(Some(index)) if index < closing => {
                let key = log_order::content_key(commitment).unwrap_or_default();
                let found = in_round.entry(entry.participant).or_default();
                if found.is_empty() {
                    order.push(entry.participant);
                }
                match found.iter_mut().find(|(known, _)| *known == key) {
                    Some(known) => known.1 = commitment,
                    None => found.push((key, commitment)),
                }
            }
            Ok(_) => state.reasons.push(REASON_LATE_COMMITMENT),
        }
    }

    let disqualified: BTreeSet<&str> = in_round
        .iter()
        .filter(|(_, found)| found.len() > 1)
        .map(|(name, _)| *name)
        .collect();
    state
        .reasons
        .extend(disqualified.iter().map(|_| REASON_DUPLICATE_COMMITMENT));
    for name in order {
        if let Some([(_, commitment)]) = in_round.get(name).map(Vec::as_slice) {
            state.committed.insert(name, commitment);
        }
    }

    for reveal in reveals {
        let entry = match entry_of(reveal) {
            Ok(entry) => entry,
            Err(reason) => {
                state.reasons.push(reason);
                continue;
            }
        };
        let Some(commitment) = state.committed.get(entry.participant).copied() else {
            state.reasons.push(REASON_NOT_A_PARTICIPANT);
            continue;
        };
        match round.check(reveal, &entry, REVEAL_TYPE)? {
            Err(reason) => state.reasons.push(reason),
            Ok(Some(index)) if index > closing && index <= deadline => {
                let value = entry.body.get("value").filter(|v| v.is_number());
                let value = value.and_then(Value::as_f64);
                let opens = value.filter(|value| {
                    let payload = commitment_payload(
                        &state.round_id.as_str().into(),
                        &entry.participant.into(),
                        &round.digest.as_str().into(),
                        *value,
                    );
                    unmb64(&py_str(entry.body.get("blinding")))
                        .map(Zeroizing::new)
                        .and_then(|b| blinded_commitment(&payload, &b, false).ok())
                        .is_some_and(|made| made == committed_value(commitment))
                });
                match opens {
                    Some(value) => {
                        state.revealed.insert(entry.participant, value);
                    }
                    None => state.reasons.push(REASON_REVEAL_MISMATCH),
                }
            }
            Ok(_) => state.reasons.push(REASON_LATE_REVEAL),
        }
    }

    // A shared commitment value belongs to the participant that opened it.
    // Every other holder copied it, and a copy is no commitment at all.
    let opened: BTreeSet<String> = state
        .revealed
        .keys()
        .filter_map(|name| state.committed.get(name))
        .map(|record| committed_value(record))
        .collect();
    let copies: Vec<&str> = state
        .committed
        .iter()
        .filter(|(name, record)| {
            !state.revealed.contains_key(*name) && opened.contains(&committed_value(record))
        })
        .map(|(name, _)| *name)
        .collect();
    for name in copies {
        state.committed.remove(name);
        state.reasons.push(REASON_COPIED_COMMITMENT);
    }

    for name in participants {
        let found = if disqualified.contains(name) {
            STATE_DISQUALIFIED
        } else if state.revealed.contains_key(name) {
            STATE_REVEALED
        } else if state.committed.contains_key(name) {
            STATE_UNREVEALED
        } else {
            STATE_NOT_COMMITTED
        };
        state.states.insert(name, found);
    }
    Ok(state.to_json())
}

// ---------------------------------------------------------------------------
// After the round
// ---------------------------------------------------------------------------

/// The object `state.<name>`.
fn state_member<'a>(state: &'a Value, name: &str) -> Result<&'a Map<String, Value>> {
    state
        .get(name)
        .and_then(Value::as_object)
        .ok_or_else(|| refused(format!("\"state\" must hold an object \"{name}\"")))
}

/// `{"signer", "descriptor", "state", "logSize", "validFrom", "id"?}` to
/// `{"credential"}`: the signed closure, naming who did not commit.
fn closure_record(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "signer",
            "descriptor",
            "state",
            "logSize",
            "validFrom",
            "id",
        ],
    )?;
    let signer = did_member(members, "signer")?;
    let descriptor = member(members, "descriptor");
    let log_size = member(members, "logSize");
    if !is_closed(descriptor, log_size)? {
        return refuse("the round has not closed yet");
    }
    let state = member(members, "state");
    let mut committed: Vec<&String> = state_member(state, "committed")?.keys().collect();
    committed.sort_unstable();
    let mut states: Vec<(&str, &str)> = state_member(state, "states")?
        .iter()
        .map(|(name, found)| (name.as_str(), found.as_str().unwrap_or_default()))
        .collect();
    states.sort_unstable();
    let named = |wanted| named(states.iter().copied(), wanted);
    let mut subject = Map::new();
    subject.insert(
        "id".into(),
        state.get("roundId").cloned().unwrap_or_default(),
    );
    subject.insert("descriptor".into(), descriptor_digest(descriptor)?.into());
    subject.insert("logSize".into(), whole_number(py_int(log_size)?)?);
    subject.insert("committed".into(), json!(committed));
    subject.insert("nonCommitters".into(), named(STATE_NOT_COMMITTED).into());
    subject.insert("unrevealed".into(), named(STATE_UNREVEALED).into());
    let disqualified = named(STATE_DISQUALIFIED);
    if !disqualified.is_empty() {
        subject.insert("disqualified".into(), disqualified.into());
    }
    credential(members, signer, CLOSURE_TYPE, subject)
}

/// What two values share when they count as equal: the value to 12 decimal
/// places, as Python's `round(value, 12)` gives it.
fn place(value: f64) -> f64 {
    format!("{value:.12}").parse().unwrap_or(value)
}

/// `{"descriptor", "state", "threshold"?}` to `{"evaluation"}`: the comparison
/// the descriptor fixed, over the revealed values.
fn evaluate_predicate(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "descriptor", "state", "threshold"])?;
    let subject = subject_of(member(members, "descriptor"))?;
    let predicate = py_str(subject.get("predicate"));
    let revealed = state_member(member(members, "state"), "revealed")?;
    let values = revealed
        .iter()
        .map(|(name, value)| {
            value
                .as_f64()
                .map(|value| (name.as_str(), value))
                .ok_or_else(|| refused("a revealed value must be a number"))
        })
        .collect::<Result<BTreeMap<&str, f64>>>()?;
    let answer = |evaluation: Value| Ok(json!({ "evaluation": evaluation }));
    if values.is_empty() {
        return answer(json!({ "predicate": predicate, "result": null, "participants": [] }));
    }

    match predicate.as_str() {
        PREDICATE_MAXIMUM => {
            // As Python's max: the first of equal values, in the order given.
            let highest = revealed
                .iter()
                .filter_map(|(_, value)| value.as_f64())
                .fold(f64::NEG_INFINITY, |high, v| if v > high { v } else { high });
            let leaders: Vec<&str> = values
                .iter()
                .filter(|(_, value)| place(**value) == place(highest))
                .map(|(name, _)| *name)
                .collect();
            answer(match leaders.as_slice() {
                [leader] => json!({"predicate": predicate, "result": leader, "value": highest}),
                _ => json!({
                    "predicate": predicate, "result": null, "value": highest, "tied": leaders,
                }),
            })
        }
        PREDICATE_ORDERING => {
            let mut order: Vec<(&str, f64)> = values.iter().map(|(n, v)| (*n, *v)).collect();
            order.sort_by(|a, b| place(b.1).total_cmp(&place(a.1)).then(a.0.cmp(b.0)));
            let mut gaps = Vec::new();
            let mut places: Vec<Vec<&str>> = Vec::new();
            let mut last: Option<f64> = None;
            for (name, value) in &order {
                match last {
                    Some(upper) if place(upper) == place(*value) => {
                        gaps.push(0.0);
                        if let Some(tied) = places.last_mut() {
                            tied.push(name);
                        }
                    }
                    other => {
                        if let Some(upper) = other {
                            gaps.push(finite(upper - value)?);
                        }
                        places.push(vec![name]);
                    }
                }
                last = Some(*value);
            }
            let names: Vec<&str> = order.iter().map(|(name, _)| *name).collect();
            let mut evaluation = json!({"predicate": predicate, "result": names, "gaps": gaps});
            places.retain(|names| names.len() > 1);
            if !places.is_empty() {
                evaluation["tied"] = json!(places);
            }
            answer(evaluation)
        }
        PREDICATE_THRESHOLD => {
            let threshold = member(members, "threshold");
            if threshold.is_null() {
                return refuse("threshold-crossing requires a threshold");
            }
            let threshold = py_float(threshold)?;
            let crossed: Vec<&str> = values
                .iter()
                .filter(|(_, value)| place(**value) >= place(threshold))
                .map(|(name, _)| *name)
                .collect();
            answer(json!({"predicate": predicate, "result": crossed, "threshold": threshold}))
        }
        PREDICATE_EQUALITY => {
            // -0.0 and 0.0 are equal.
            let mut found = values.values().map(|value| place(*value));
            let first = found.next();
            let same = found.all(|value| Some(value) == first);
            answer(json!({ "predicate": predicate, "result": same }))
        }
        _ => {
            let shown = py_repr(Some(&Value::String(predicate)));
            refuse(format!("unknown predicate: {shown}"))
        }
    }
}
