//! Outcomes: say what you expect first, settle it later.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A signed commitment to a claim, and the secret that opens it.
pub(crate) fn commit_outcome_json(_request: &Value) -> Result<Value> {
    not_built("commitOutcome")
}

/// Whether a commitment is signed by the one who made it. The answer says
/// whether anything outside shows when it was made.
pub(crate) fn verify_commitment_json(_request: &Value) -> Result<Value> {
    not_built("verifyCommitment")
}

/// The settler's signed record of what happened.
pub(crate) fn attest_outcome_json(_request: &Value) -> Result<Value> {
    not_built("attestOutcome")
}

/// Whether a settled outcome is signed, and fits its commitment.
pub(crate) fn verify_attestation_json(_request: &Value) -> Result<Value> {
    not_built("verifyAttestation")
}

/// The digest to hand to an outside time stamp.
pub(crate) fn timestamp_anchor_json(_request: &Value) -> Result<Value> {
    not_built("timestampAnchor")
}

/// Where an agent publishes its record.
pub(crate) fn accountability_pointer_json(_request: &Value) -> Result<Value> {
    not_built("accountabilityPointer")
}
