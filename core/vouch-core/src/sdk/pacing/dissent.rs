//! A concern written down before it can be released, sealed, and registered so
//! nobody can say later that it was not there.
//!
//! The rules are those of `vouch.profiles.pacing.dissent` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in the next release.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, ask_secret, given, object_of, text, texts, time_text, uint, whole, whole_secret, yes,
};
use crate::error::Result;

/// What [`concern_object`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct ConcernObjectOptions<'a> {
    pub evidence_anchors: Option<&'a Value>,
    pub release_conditions: Option<&'a Value>,
    pub time_lock: Option<SystemTime>,
    pub corroboration_threshold: Option<Value>,
    pub max_gap_seconds: Option<Value>,
}

/// A concern and the conditions under which it may be opened. The author alone
/// releases it when no condition is named.
pub fn concern_object(
    subject_descriptor: &str,
    statement: &str,
    options: &ConcernObjectOptions<'_>,
) -> Result<Value> {
    let params = json!({
        "subjectDescriptor": subject_descriptor,
        "statement": statement,
        "evidenceAnchors": options.evidence_anchors,
        "releaseConditions": options.release_conditions,
        "timeLock": options.time_lock.map(|t| time_text(Some(t))).transpose()?,
        "corroborationThreshold": options.corroboration_threshold.clone(),
        "maxGapSeconds": options.max_gap_seconds.clone(),
    });
    object_of(ask_secret(
        "dissent.concernObject",
        given(params),
        "concern",
    )?)
}

/// The tag that says two concerns are about the same subject.
pub fn subject_tag(subject_descriptor: &str, registry_salt: &str) -> Result<String> {
    let params = json!({
        "subjectDescriptor": subject_descriptor,
        "registrySalt": registry_salt,
    });
    text(ask_secret("dissent.subjectTag", params, "subjectTag")?)
}

/// A concern sealed to the escrow key.
pub fn seal_concern(concern: &Value, escrow_public_key: &str) -> Result<Value> {
    let params = json!({
        "concern": concern,
        "escrowPublicKey": escrow_public_key,
    });
    object_of(ask_secret("dissent.sealConcern", params, "sealed")?)
}

/// The concern inside a sealed one.
pub fn unseal_concern(sealed: &Value, escrow_private_key: &str) -> Result<Value> {
    let params = json!({
        "sealed": sealed,
        "escrowPrivateKey": escrow_private_key,
    });
    object_of(ask_secret("dissent.unsealConcern", params, "concern")?)
}

/// A new escrow key pair: `{"privateKey", "publicKey"}`.
pub fn escrow_keypair() -> Result<Value> {
    whole_secret(
        "dissent.escrowKeypair",
        json!({}),
        &["privateKey", "publicKey"],
    )
}

/// What goes into the registry for a concern: `{"commitment", "sealed",
/// "subjectTag", "blinding", "entryDigest"}`. Keep the `blinding` secret. A fresh
/// one is drawn when none is given.
pub fn register_concern(
    concern: &Value,
    escrow_public_key: &str,
    registry_salt: &str,
    blinding: Option<&str>,
) -> Result<Value> {
    let params = json!({
        "concern": concern,
        "escrowPublicKey": escrow_public_key,
        "registrySalt": registry_salt,
        "blinding": blinding,
    });
    whole_secret(
        "dissent.registerConcern",
        given(params),
        &[
            "commitment",
            "sealed",
            "subjectTag",
            "blinding",
            "entryDigest",
        ],
    )
}

/// How many separate registrations carry this subject tag.
pub fn corroboration_count(entries: &[Value], tag: &str, authors: Option<&Value>) -> Result<u64> {
    let params = json!({
        "entries": entries,
        "tag": tag,
        "authors": authors,
    });
    uint(ask("dissent.corroborationCount", given(params), "count")?)
}

/// A saved chain of signs of life, checked, or a new one. `now` is the clock it
/// is checked by.
pub fn liveness_chain(
    commitment: Option<&str>,
    last_seen: Option<SystemTime>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({
        "commitment": commitment,
        "lastSeen": last_seen.map(|t| time_text(Some(t))).transpose()?,
        "now": time_text(now)?,
    });
    object_of(ask("dissent.livenessChain", given(params), "chain")?)
}

/// One sign of life: `{"ok", "chain"}`. `ok` is false, and the chain is as it
/// was, when `secret` does not open the last commitment.
pub fn pulse_liveness_chain(
    chain: &Value,
    secret: &str,
    next_secret: &str,
    at_time: Option<SystemTime>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({
        "chain": chain,
        "secret": secret,
        "nextSecret": next_secret,
        "atTime": at_time.map(|t| time_text(Some(t))).transpose()?,
        "now": time_text(now)?,
    });
    whole_secret("dissent.pulse", given(params), &["ok", "chain"])
}

/// Whether the signs of life have stopped for too long.
pub fn liveness_lapsed(
    chain: &Value,
    max_gap_seconds: impl Into<Value>,
    at_time: SystemTime,
) -> Result<bool> {
    let params = json!({
        "chain": chain,
        "maxGapSeconds": max_gap_seconds.into(),
        "atTime": time_text(Some(at_time))?,
    });
    yes(ask("dissent.lapsed", params, "lapsed")?)
}

/// What [`evaluate_concern_release`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct EvaluateConcernReleaseOptions<'a> {
    pub author_released: Option<bool>,
    pub escrow_quorum_released: Option<bool>,
    pub registry_entries: Option<&'a [Value]>,
    pub tag: Option<&'a str>,
    pub liveness: Option<&'a Value>,
    pub max_gap_seconds: Option<Value>,
    pub registry_authors: Option<&'a Value>,
}

/// Whether a concern may be opened now: `{"released", "conditionsMet"}`.
pub fn evaluate_concern_release(
    concern: &Value,
    at_time: SystemTime,
    options: &EvaluateConcernReleaseOptions<'_>,
) -> Result<Value> {
    let params = json!({
        "concern": concern,
        "atTime": time_text(Some(at_time))?,
        "authorReleased": options.author_released,
        "escrowQuorumReleased": options.escrow_quorum_released,
        "registryEntries": options.registry_entries,
        "tag": options.tag,
        "liveness": options.liveness,
        "maxGapSeconds": options.max_gap_seconds.clone(),
        "registryAuthors": options.registry_authors,
    });
    whole(
        "dissent.evaluateRelease",
        given(params),
        &["released", "conditionsMet"],
    )
}

/// Why a revealed concern is not the one registered. Empty: it is.
pub fn verify_concern_release(
    revealed_concern: &Value,
    blinding: &str,
    registration_entry: &Value,
) -> Result<Vec<String>> {
    let params = json!({
        "revealedConcern": revealed_concern,
        "blinding": blinding,
        "registrationEntry": registration_entry,
    });
    texts(&ask_secret("dissent.verifyRelease", params, "reasons")?)
}
