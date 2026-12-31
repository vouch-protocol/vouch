//! Limits committed to before anything is measured, without showing them.
//!
//! The rules are those of `vouch.profiles.pacing.redline` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, ask_secret, given, object_of, protocol_time, texts, whole, whole_secret, with_proofs, yes,
    PostQuantumCheck, RecordSigner,
};
use crate::error::Result;

/// A threshold checked and written in full.
pub fn redline_threshold(threshold: &Value) -> Result<Value> {
    let params = json!({
        "threshold": threshold,
    });
    object_of(ask("redline.threshold", params, "threshold")?)
}

/// A threshold read from the object a reveal carries.
pub fn redline_threshold_from_value(value: &Value) -> Result<Value> {
    let params = json!({
        "value": value,
    });
    object_of(ask("redline.thresholdFromDict", params, "threshold")?)
}

/// Whether a measured value crosses a threshold.
pub fn threshold_crossed(threshold: &Value, measured: impl Into<Value>) -> Result<bool> {
    let params = json!({
        "threshold": threshold,
        "measured": measured.into(),
    });
    yes(ask("redline.crossed", params, "crossed")?)
}

/// A policy of thresholds, with a fresh secret blinding for each one that has
/// none. Keep it private.
pub fn commit_redline_policy(thresholds: &[Value], blindings: Option<&Value>) -> Result<Value> {
    let params = json!({
        "thresholds": thresholds,
        "blindings": blindings,
    });
    object_of(ask_secret("redline.commitPolicy", given(params), "policy")?)
}

/// What a policy commits to: `{"names", "leaves", "root", "cardinality"}`.
pub fn redline_policy_root(policy: &Value) -> Result<Value> {
    let params = json!({
        "policy": policy,
    });
    whole_secret(
        "redline.policyRoot",
        params,
        &["names", "leaves", "root", "cardinality"],
    )
}

/// One threshold of a private policy, opened.
pub fn open_threshold(policy: &Value, name: &str) -> Result<Value> {
    let params = json!({
        "policy": policy,
        "name": name,
    });
    object_of(ask_secret("redline.openThreshold", params, "reveal")?)
}

/// Why an opened threshold is not one the policy committed to. Empty: it is.
/// `policy` is the published commitment.
pub fn verify_opened_threshold(
    reveal: &Value,
    policy: &Value,
    operator_public_key: &Value,
) -> Result<Vec<String>> {
    PostQuantumCheck::default().verify_opened_threshold(reveal, policy, operator_public_key)
}

impl PostQuantumCheck<'_> {
    /// [`verify_opened_threshold`] under this rule.
    pub fn verify_opened_threshold(
        &self,
        reveal: &Value,
        policy: &Value,
        operator_public_key: &Value,
    ) -> Result<Vec<String>> {
        let params = json!({
            "reveal": reveal,
            "policy": policy,
            "operatorPublicKey": operator_public_key,
        });
        texts(&ask_secret(
            "redline.verifyOpen",
            self.on(params),
            "reasons",
        )?)
    }
}

/// What [`publish_redline_policy`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct PublishRedlinePolicyOptions<'a> {
    pub log_index: Option<Value>,
    pub supersedes: Option<&'a str>,
    pub supersedes_index: Option<Value>,
    pub id: Option<&'a str>,
}

/// The operator's signed commitment to a policy. It shows no threshold.
pub fn publish_redline_policy(
    signer: &dyn RecordSigner,
    policy: &Value,
    options: &PublishRedlinePolicyOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "operator": signer.did(),
        "validFrom": protocol_time(now),
        "policy": policy,
        "logIndex": options.log_index.clone(),
        "supersedes": options.supersedes,
        "supersedesIndex": options.supersedes_index.clone(),
        "id": options.id,
    });
    let unsigned = ask_secret("redline.publishPolicy", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// An evaluator's signed measurement.
pub fn measurement_record(
    signer: &dyn RecordSigner,
    measurement: &str,
    value: impl Into<Value>,
    subject_of_measurement: &str,
    log_index: Option<Value>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "evaluator": signer.did(),
        "validFrom": protocol_time(now),
        "measurement": measurement,
        "value": value.into(),
        "subjectOfMeasurement": subject_of_measurement,
        "logIndex": log_index,
        "id": id,
    });
    let unsigned = ask("redline.measurementRecord", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// What [`check_redline_ordering`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct CheckRedlineOrderingOptions<'a> {
    pub operator_public_key: Option<&'a Value>,
    pub operator_public_keys: Option<&'a Value>,
    pub operator_did: Option<Value>,
    pub log: Option<&'a Value>,
    pub log_entries: Option<&'a Value>,
    pub digest_entries: Option<&'a Value>,
    pub policy_history: Option<&'a Value>,
    pub allow_asserted_ordering: Option<bool>,
}

/// Whether the limit was committed before the measurement: `{"reasons",
/// "ordering"}`.
pub fn check_redline_ordering(
    policy: &Value,
    measurement: &Value,
    evaluator_public_key: &Value,
    options: &CheckRedlineOrderingOptions<'_>,
) -> Result<Value> {
    PostQuantumCheck::default().check_redline_ordering(
        policy,
        measurement,
        evaluator_public_key,
        options,
    )
}

impl PostQuantumCheck<'_> {
    /// [`check_redline_ordering`] under this rule.
    pub fn check_redline_ordering(
        &self,
        policy: &Value,
        measurement: &Value,
        evaluator_public_key: &Value,
        options: &CheckRedlineOrderingOptions<'_>,
    ) -> Result<Value> {
        let params = json!({
            "policy": policy,
            "measurement": measurement,
            "evaluatorPublicKey": evaluator_public_key,
            "operatorPublicKey": options.operator_public_key,
            "operatorPublicKeys": options.operator_public_keys,
            "operatorDid": options.operator_did.clone(),
            "log": options.log,
            "logEntries": options.log_entries,
            "digestEntries": options.digest_entries,
            "policyHistory": options.policy_history,
            "allowAssertedOrdering": options.allow_asserted_ordering,
        });
        whole(
            "redline.checkOrdering",
            self.on(given(params)),
            &["reasons", "ordering"],
        )
    }
}

/// What [`verify_policy_amendments`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct VerifyPolicyAmendmentsOptions<'a> {
    pub log: Option<&'a Value>,
    pub evidence: Option<&'a Value>,
    pub allow_asserted_ordering: Option<bool>,
}

/// Check the versions of a policy, oldest first: `{"reasons", "ordering"}`.
pub fn verify_policy_amendments(
    credentials: &[Value],
    operator_public_key: &Value,
    options: &VerifyPolicyAmendmentsOptions<'_>,
) -> Result<Value> {
    PostQuantumCheck::default().verify_policy_amendments(credentials, operator_public_key, options)
}

impl PostQuantumCheck<'_> {
    /// [`verify_policy_amendments`] under this rule.
    pub fn verify_policy_amendments(
        &self,
        credentials: &[Value],
        operator_public_key: &Value,
        options: &VerifyPolicyAmendmentsOptions<'_>,
    ) -> Result<Value> {
        let params = json!({
            "credentials": credentials,
            "operatorPublicKey": operator_public_key,
            "log": options.log,
            "evidence": options.evidence,
            "allowAssertedOrdering": options.allow_asserted_ordering,
        });
        whole(
            "redline.verifyAmendmentChain",
            self.on(given(params)),
            &["reasons", "ordering"],
        )
    }
}
