//! What a step is meant to do and how it will be judged, fixed before it runs,
//! with a window for objections.
//!
//! The rules are those of `vouch.profiles.pacing.prereg` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, given, list, optional_text, protocol_time, text, time_text, whole, with_proofs,
    PostQuantumCheck, RecordSigner,
};
use crate::error::Result;

/// The digest of a step's configuration.
pub fn configuration_digest(configuration: &Value) -> Result<String> {
    let params = json!({
        "configuration": configuration,
    });
    text(ask("prereg.configurationDigest", params, "digest")?)
}

/// The digest of an evaluation plan.
pub fn evaluation_plan_digest(evaluation_plan: &Value) -> Result<String> {
    let params = json!({
        "evaluationPlan": evaluation_plan,
    });
    text(ask("prereg.evaluationPlanDigest", params, "digest")?)
}

/// The digest of a signed registration.
pub fn step_registration_digest(registration: &Value) -> Result<String> {
    let params = json!({
        "registration": registration,
    });
    text(ask("prereg.registrationDigest", params, "digest")?)
}

/// What [`register_step`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct RegisterStepOptions<'a> {
    pub supersedes: Option<&'a str>,
    pub log_reference: Option<&'a Value>,
    pub id: Option<&'a str>,
}

/// The operator's signed registration of a step. The objection window opens at
/// `opens_at` (now unless given), or at the signing time when that is later.
#[allow(clippy::too_many_arguments)]
pub fn register_step(
    signer: &dyn RecordSigner,
    step_id: &str,
    configuration: &Value,
    evaluation_plan: &Value,
    min_seconds: impl Into<Value>,
    objection_authorities: &[&str],
    options: &RegisterStepOptions<'_>,
    opens_at: Option<SystemTime>,
) -> Result<Value> {
    let opens_at = opens_at.unwrap_or_else(SystemTime::now);
    let params = json!({
        "operator": signer.did(),
        "opensAt": protocol_time(opens_at),
        "stepId": step_id,
        "configuration": configuration,
        "evaluationPlan": evaluation_plan,
        "minSeconds": min_seconds.into(),
        "objectionAuthorities": objection_authorities,
        "supersedes": options.supersedes,
        "logReference": options.log_reference,
        "id": options.id,
    });
    let unsigned = ask("prereg.registerStep", given(params), "credential")?;
    // Signed now, as Python signs it: the objection window starts at the later
    // of `opens_at` and the signing time, so a past `opens_at` never shortens it.
    with_proofs(signer, unsigned, None)
}

/// A signed objection to a registered step.
pub fn object_to_step(
    signer: &dyn RecordSigner,
    registration: &Value,
    reason_code: &str,
    statement: Option<&str>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "objector": signer.did(),
        "validFrom": protocol_time(now),
        "registration": registration,
        "reasonCode": reason_code,
        "statement": statement,
        "id": id,
    });
    let unsigned = ask("prereg.objectToStep", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// What [`issue_execution`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct IssueExecutionOptions<'a> {
    pub log_index: Option<Value>,
    pub log_tree_size: Option<Value>,
    pub inclusion_proof: Option<&'a Value>,
    pub id: Option<&'a str>,
}

/// The operator's signed credential to run a registered step.
pub fn issue_execution(
    signer: &dyn RecordSigner,
    registration: &Value,
    options: &IssueExecutionOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "operator": signer.did(),
        "validFrom": protocol_time(now),
        "registration": registration,
        "logIndex": options.log_index.clone(),
        "logTreeSize": options.log_tree_size.clone(),
        "inclusionProof": options.inclusion_proof,
        "id": options.id,
    });
    let unsigned = ask("prereg.issueExecution", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// When the objection window closes by the registration's own dates.
pub fn objection_window_closes_at(registration: &Value) -> Result<Option<String>> {
    let params = json!({
        "registration": registration,
    });
    optional_text(ask("prereg.windowClosesAt", params, "closesAt")?)
}

/// What [`decide_step_admission`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct DecideStepAdmissionOptions<'a> {
    pub objections: Option<&'a [Value]>,
    pub objection_public_keys: Option<&'a Value>,
    pub superseded_by: Option<&'a str>,
    pub log: Option<&'a Value>,
    pub registration_evidence: Option<&'a Value>,
    pub first_seen: Option<SystemTime>,
    pub min_window_seconds: Option<Value>,
    pub allow_asserted_ordering: Option<bool>,
}

/// Whether a scheduler may run a step: `{"admitted", "reason", "ordering",
/// "windowOpensAt", "windowClosesAt"}`.
pub fn decide_step_admission(
    execution: &Value,
    registration: &Value,
    submitted_configuration: &Value,
    operator_public_key: &Value,
    now: SystemTime,
    options: &DecideStepAdmissionOptions<'_>,
) -> Result<Value> {
    PostQuantumCheck::default().decide_step_admission(
        execution,
        registration,
        submitted_configuration,
        operator_public_key,
        now,
        options,
    )
}

impl PostQuantumCheck<'_> {
    /// [`decide_step_admission`] under this rule.
    pub fn decide_step_admission(
        &self,
        execution: &Value,
        registration: &Value,
        submitted_configuration: &Value,
        operator_public_key: &Value,
        now: SystemTime,
        options: &DecideStepAdmissionOptions<'_>,
    ) -> Result<Value> {
        let params = json!({
            "execution": execution,
            "registration": registration,
            "submittedConfiguration": submitted_configuration,
            "operatorPublicKey": operator_public_key,
            "now": time_text(Some(now))?,
            "objections": options.objections,
            "objectionPublicKeys": options.objection_public_keys,
            "supersededBy": options.superseded_by,
            "log": options.log,
            "registrationEvidence": options.registration_evidence,
            "firstSeen": options.first_seen.map(|t| time_text(Some(t))).transpose()?,
            "minWindowSeconds": options.min_window_seconds.clone(),
            "allowAssertedOrdering": options.allow_asserted_ordering,
        });
        whole(
            "prereg.decideAdmission",
            self.on(given(params)),
            &[
                "admitted",
                "reason",
                "ordering",
                "windowOpensAt",
                "windowClosesAt",
            ],
        )
    }
}

/// The operator's signed results of a step.
pub fn publish_step_results(
    signer: &dyn RecordSigner,
    registration: &Value,
    results: &Value,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "operator": signer.did(),
        "validFrom": protocol_time(now),
        "registration": registration,
        "results": results,
        "id": id,
    });
    let unsigned = ask("prereg.publishResults", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// Where the results differ from what was registered. `results` is the results
/// credential.
pub fn check_step_results(
    results: &Value,
    registration: &Value,
    operator_public_key: &Value,
) -> Result<Vec<Value>> {
    PostQuantumCheck::default().check_step_results(results, registration, operator_public_key)
}

impl PostQuantumCheck<'_> {
    /// [`check_step_results`] under this rule.
    pub fn check_step_results(
        &self,
        results: &Value,
        registration: &Value,
        operator_public_key: &Value,
    ) -> Result<Vec<Value>> {
        let params = json!({
            "results": results,
            "registration": registration,
            "operatorPublicKey": operator_public_key,
        });
        list(ask("prereg.checkResults", self.on(params), "divergences")?)
    }
}
