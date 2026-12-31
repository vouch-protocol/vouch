//! A step that cannot go ahead before real time has passed: a long chain of
//! hashes, seeded from a public log.
//!
//! The rules are those of `vouch.profiles.pacing.fuse` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, given, object_of, protocol_time, text, texts, uint, with_proofs, yes, PostQuantumCheck,
    RecordSigner,
};
use crate::error::Result;

/// How many delay steps an increase in capability needs.
pub fn required_delay_steps(
    increment: impl Into<Value>,
    parameters: Option<&Value>,
) -> Result<u64> {
    let params = json!({
        "increment": increment.into(),
        "parameters": parameters,
    });
    uint(ask("fuse.requiredSteps", given(params), "steps")?)
}

/// The seed of a delay, in multibase.
pub fn derive_delay_seed(log_root: &str, registration_digest: &str) -> Result<String> {
    let params = json!({
        "logRoot": log_root,
        "registrationDigest": registration_digest,
    });
    text(ask("fuse.deriveSeed", params, "seed")?)
}

/// Run the delay. This takes as long as the delay is.
pub fn evaluate_delay(
    seed: &str,
    steps: impl Into<Value>,
    checkpoint_interval: Option<Value>,
) -> Result<Value> {
    let params = json!({
        "seed": seed,
        "steps": steps.into(),
        "checkpointInterval": checkpoint_interval,
    });
    object_of(ask("fuse.evaluate", given(params), "proof")?)
}

/// Whether a delay proof holds.
pub fn verify_delay(seed: &str, steps: impl Into<Value>, proof: &Value) -> Result<bool> {
    let params = json!({
        "seed": seed,
        "steps": steps.into(),
        "proof": proof,
    });
    yes(ask("fuse.verify", params, "valid")?)
}

/// What [`advancement_credential`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct AdvancementCredentialOptions<'a> {
    pub parameters: Option<&'a Value>,
    pub checkpoint_interval: Option<Value>,
    pub deployment_class: Option<&'a str>,
    pub id: Option<&'a str>,
}

/// Run the delay and sign the record of the step it allows.
#[allow(clippy::too_many_arguments)]
pub fn advancement_credential(
    signer: &dyn RecordSigner,
    step_id: &str,
    increment: impl Into<Value>,
    reference_point: &Value,
    measurement: &Value,
    log_root: &str,
    registration_digest: &str,
    options: &AdvancementCredentialOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "operator": signer.did(),
        "validFrom": protocol_time(now),
        "stepId": step_id,
        "increment": increment.into(),
        "referencePoint": reference_point,
        "measurement": measurement,
        "logRoot": log_root,
        "registrationDigest": registration_digest,
        "parameters": options.parameters,
        "checkpointInterval": options.checkpoint_interval.clone(),
        "deploymentClass": options.deployment_class,
        "id": options.id,
    });
    let unsigned = ask("fuse.advancementCredential", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// What [`check_advancement`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct CheckAdvancementOptions<'a> {
    pub parameters: Option<&'a Value>,
    pub expected_increment: Option<Value>,
    pub max_checkpoint_interval: Option<Value>,
}

/// Why a step may not go ahead. Empty: it may.
pub fn check_advancement(
    credential: &Value,
    operator_public_key: &Value,
    log_root: &str,
    registration_digest: &str,
    options: &CheckAdvancementOptions<'_>,
) -> Result<Vec<String>> {
    PostQuantumCheck::default().check_advancement(
        credential,
        operator_public_key,
        log_root,
        registration_digest,
        options,
    )
}

impl PostQuantumCheck<'_> {
    /// [`check_advancement`] under this rule.
    pub fn check_advancement(
        &self,
        credential: &Value,
        operator_public_key: &Value,
        log_root: &str,
        registration_digest: &str,
        options: &CheckAdvancementOptions<'_>,
    ) -> Result<Vec<String>> {
        let params = json!({
            "credential": credential,
            "operatorPublicKey": operator_public_key,
            "logRoot": log_root,
            "registrationDigest": registration_digest,
            "parameters": options.parameters,
            "expectedIncrement": options.expected_increment.clone(),
            "maxCheckpointInterval": options.max_checkpoint_interval.clone(),
        });
        texts(&ask(
            "fuse.checkAdvancement",
            self.on(given(params)),
            "reasons",
        )?)
    }
}

/// The classes of action unlocked after this many delay steps.
pub fn stage_unlock(cumulative_steps: impl Into<Value>, stages: &Value) -> Result<Vec<String>> {
    let params = json!({
        "cumulativeSteps": cumulative_steps.into(),
        "stages": stages,
    });
    texts(&ask("fuse.stageUnlock", params, "unlocked")?)
}
