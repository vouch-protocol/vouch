//! Which record came first, shown by a public log.
//!
//! A `log` is `{"publicKey", "logId", "head"?}`: the log you trust, and your
//! own current signed tree head of it. Give it `"mldsaPublicKey"`, the log's
//! ML-DSA key as a "u" Multikey, and its heads need both signatures.
//! `"requirePostQuantum"` is read as [`super::PostQuantumCheck`] reads it. Both
//! are new in 5.1.0.
//!
//! The rules are those of `vouch.profiles.pacing.ordering` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use serde_json::{json, Value};

use super::{ask, given, list, object_of, optional, optional_text, optional_uint, whole, yes};
use crate::error::Result;

/// Why your own tree head pins no history, or `None`.
pub fn log_head_failure(log: &Value) -> Result<Option<String>> {
    let params = json!({
        "log": log,
    });
    optional_text(ask("ordering.headFailure", params, "reason")?)
}

/// The log size your own tree head proves.
pub fn log_current_size(log: &Value) -> Result<Option<u64>> {
    let params = json!({
        "log": log,
    });
    optional_uint(ask("ordering.currentSize", params, "size")?)
}

/// A tree head's subject, when this log signed it.
pub fn verified_log_head(log: &Value, tree_head: &Value) -> Result<Option<Value>> {
    let params = json!({
        "log": log,
        "treeHead": tree_head,
    });
    Ok(optional(ask("ordering.verifiedHead", params, "subject")?))
}

/// Whether `tree_head` describes a prefix of your own head.
pub fn consistent_with_log_head(log: &Value, tree_head: &Value, proof: &Value) -> Result<bool> {
    let params = json!({
        "log": log,
        "treeHead": tree_head,
        "proof": proof,
    });
    yes(ask("ordering.consistentWithHead", params, "consistent")?)
}

/// The evidence that places one entry of a log, from the log's entry digests.
pub fn log_evidence(
    log_digests: &[&str],
    index: impl Into<Value>,
    tree_head: &Value,
    trusted_head: Option<&Value>,
    entry: Option<&Value>,
) -> Result<Value> {
    let params = json!({
        "logDigests": log_digests,
        "index": index.into(),
        "treeHead": tree_head,
        "trustedHead": trusted_head,
        "entry": entry,
    });
    object_of(ask("ordering.logEvidence", given(params), "evidence")?)
}

/// Evidence for every entry, filed under its position key. An entry held only by
/// its digest is given as null.
pub fn scan_evidence(
    log_digests: &[&str],
    entries: &[Value],
    tree_head: &Value,
    trusted_head: Option<&Value>,
    every_index: Option<bool>,
) -> Result<Value> {
    let params = json!({
        "logDigests": log_digests,
        "entries": entries,
        "treeHead": tree_head,
        "trustedHead": trusted_head,
        "everyIndex": every_index,
    });
    object_of(ask("ordering.scanEvidence", given(params), "evidence")?)
}

/// The record a log entry holds, or `None`.
pub fn record_from_entry(entry: &Value) -> Result<Option<Value>> {
    let params = json!({
        "entry": entry,
    });
    Ok(optional(ask("ordering.asRecord", params, "record")?))
}

/// Whether a log entry is one that could be anything.
pub fn is_opaque_entry(entry: &Value) -> Result<bool> {
    let params = json!({
        "entry": entry,
    });
    yes(ask("ordering.isOpaque", params, "opaque")?)
}

/// The form of a record that its place in a log is keyed by.
pub fn signed_form(record: &Value) -> Result<Value> {
    let params = json!({
        "record": record,
    });
    ask("ordering.signedForm", params, "record")
}

/// The key a record's place and evidence are filed under.
pub fn position_key(record: &Value) -> Result<Option<String>> {
    let params = json!({
        "record": record,
    });
    optional_text(ask("ordering.positionKey", params, "key")?)
}

/// A record's identity: the digest of its content without the proof.
pub fn content_key(record: &Value) -> Result<Option<String>> {
    let params = json!({
        "record": record,
    });
    optional_text(ask("ordering.contentKey", params, "key")?)
}

/// Every index at which `entry` is proven to sit.
pub fn proven_positions(log: &Value, entry: &Value, evidence: &Value) -> Result<Vec<Value>> {
    let params = json!({
        "log": log,
        "entry": entry,
        "evidence": evidence,
    });
    list(ask("ordering.provenPositions", params, "positions")?)
}

/// The first place the evidence proves for `record`, or `None`.
pub fn prove_position(log: &Value, record: &Value, evidence: &Value) -> Result<Option<Value>> {
    let params = json!({
        "log": log,
        "record": record,
        "evidence": evidence,
    });
    Ok(optional(ask("ordering.provePosition", params, "position")?))
}

/// Your own read of a whole log: `{"reason", "index", "size", "loggedBy",
/// "opaque", "firstIndexes"}`. With a `reason` nothing was read.
pub fn read_log(
    log: &Value,
    entries: Option<&Value>,
    digest_entries: Option<&Value>,
) -> Result<Value> {
    let params = json!({
        "log": log,
        "entries": entries,
        "digestEntries": digest_entries,
    });
    whole(
        "ordering.readLog",
        given(params),
        &[
            "reason",
            "index",
            "size",
            "loggedBy",
            "opaque",
            "firstIndexes",
        ],
    )
}

/// A log index the signer wrote, when it is a well formed one.
pub fn asserted_index(subject: &Value, field: Option<&str>) -> Result<Option<u64>> {
    let params = json!({
        "subject": subject,
        "field": field,
    });
    optional_uint(ask("ordering.assertedIndex", given(params), "index")?)
}

/// Whether a record names a log index that is not the proven one.
pub fn claimed_index_conflicts(
    subject: &Value,
    proven: impl Into<Value>,
    field: Option<&str>,
) -> Result<bool> {
    let params = json!({
        "subject": subject,
        "proven": proven.into(),
        "field": field,
    });
    yes(ask(
        "ordering.claimedIndexConflicts",
        given(params),
        "conflicts",
    )?)
}

/// The evidence filed for `record`, or `None`.
pub fn evidence_for(evidence: &Value, record: &Value) -> Result<Option<Value>> {
    let params = json!({
        "evidence": evidence,
        "record": record,
    });
    Ok(optional(ask("ordering.evidenceFor", params, "evidence")?))
}
