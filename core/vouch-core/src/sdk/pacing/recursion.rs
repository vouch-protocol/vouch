//! How many autonomous steps sit between an artifact and the nearest human
//! decision, and the bound on it.
//!
//! A `graph` holds the signed authorship and review records.
//!
//! The rules are those of `vouch.profiles.pacing.recursion` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{ask, given, protocol_time, texts, whole, with_proofs, PostQuantumCheck, RecordSigner};
use crate::error::Result;

/// What [`authorship_credential`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct AuthorshipCredentialOptions<'a> {
    pub custody_class: Option<&'a str>,
    pub authorized_by: Option<&'a str>,
    pub derived_from: Option<&'a Value>,
    pub artifact_class: Option<&'a str>,
    pub id: Option<&'a str>,
}

/// A signed record of who wrote an artifact.
pub fn authorship_credential(
    signer: &dyn RecordSigner,
    artifact_digest: &str,
    author_class: &str,
    options: &AuthorshipCredentialOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "author": signer.did(),
        "validFrom": protocol_time(now),
        "artifactDigest": artifact_digest,
        "authorClass": author_class,
        "custodyClass": options.custody_class,
        "authorizedBy": options.authorized_by,
        "derivedFrom": options.derived_from,
        "artifactClass": options.artifact_class,
        "id": options.id,
    });
    let unsigned = ask(
        "recursion.authorshipCredential",
        given(params),
        "credential",
    )?;
    with_proofs(signer, unsigned, Some(now))
}

/// What [`human_review`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct HumanReviewOptions<'a> {
    pub custody_class: Option<&'a str>,
    pub statement: Option<&'a str>,
    pub id: Option<&'a str>,
}

/// A person's signed review of an artifact.
pub fn human_review(
    signer: &dyn RecordSigner,
    artifact_digest: &str,
    options: &HumanReviewOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "reviewer": signer.did(),
        "validFrom": protocol_time(now),
        "artifactDigest": artifact_digest,
        "custodyClass": options.custody_class,
        "statement": options.statement,
        "id": options.id,
    });
    let unsigned = ask("recursion.humanReview", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// How far each artifact is from a person: `{"admitted", "reasons",
/// "distances", "reviewed", "maxHumanDistance"}`. A distance with no path to a
/// person is null.
pub fn human_distances(graph: &Value, artifacts: &[&str]) -> Result<Value> {
    PostQuantumCheck::default().human_distances(graph, artifacts)
}

impl PostQuantumCheck<'_> {
    /// [`human_distances`] under this rule.
    pub fn human_distances(&self, graph: &Value, artifacts: &[&str]) -> Result<Value> {
        let params = json!({
            "graph": graph,
            "artifacts": artifacts,
        });
        whole(
            "recursion.distances",
            self.on(params),
            &[
                "admitted",
                "reasons",
                "distances",
                "reviewed",
                "maxHumanDistance",
            ],
        )
    }
}

/// What [`pipeline_step_credential`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct PipelineStepCredentialOptions<'a> {
    pub class_bounds: Option<&'a Value>,
    pub policy_reference: Option<&'a Value>,
    pub id: Option<&'a str>,
}

/// The operator's signed record of a pipeline step, with the distances measured
/// from the graph.
pub fn pipeline_step_credential(
    signer: &dyn RecordSigner,
    step_id: &str,
    inputs: &[&str],
    graph: &Value,
    bound: impl Into<Value>,
    options: &PipelineStepCredentialOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    PostQuantumCheck::default()
        .pipeline_step_credential(signer, step_id, inputs, graph, bound, options, now)
}

impl PostQuantumCheck<'_> {
    /// [`pipeline_step_credential`] under this rule.
    pub fn pipeline_step_credential(
        &self,
        signer: &dyn RecordSigner,
        step_id: &str,
        inputs: &[&str],
        graph: &Value,
        bound: impl Into<Value>,
        options: &PipelineStepCredentialOptions<'_>,
        now: Option<SystemTime>,
    ) -> Result<Value> {
        let now = now.unwrap_or_else(SystemTime::now);
        let params = json!({
            "operator": signer.did(),
            "validFrom": protocol_time(now),
            "stepId": step_id,
            "inputs": inputs,
            "graph": graph,
            "bound": bound.into(),
            "classBounds": options.class_bounds,
            "policyReference": options.policy_reference,
            "id": options.id,
        });
        let unsigned = ask(
            "recursion.stepCredential",
            self.on(given(params)),
            "credential",
        )?;
        with_proofs(signer, unsigned, Some(now))
    }
}

/// Why a pipeline step may not run. Empty: it may.
pub fn check_pipeline_step(
    step: &Value,
    operator_public_key: &Value,
    graph: &Value,
    bound: Option<Value>,
    class_bounds: Option<&Value>,
) -> Result<Vec<String>> {
    PostQuantumCheck::default().check_pipeline_step(
        step,
        operator_public_key,
        graph,
        bound,
        class_bounds,
    )
}

impl PostQuantumCheck<'_> {
    /// [`check_pipeline_step`] under this rule.
    pub fn check_pipeline_step(
        &self,
        step: &Value,
        operator_public_key: &Value,
        graph: &Value,
        bound: Option<Value>,
        class_bounds: Option<&Value>,
    ) -> Result<Vec<String>> {
        let params = json!({
            "step": step,
            "operatorPublicKey": operator_public_key,
            "graph": graph,
            "bound": bound,
            "classBounds": class_bounds,
        });
        texts(&ask(
            "recursion.checkStep",
            self.on(given(params)),
            "reasons",
        )?)
    }
}
