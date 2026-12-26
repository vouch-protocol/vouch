//! The signed records behind a score: receipts, disputes, proofs.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// An unsigned receipt.
pub(crate) fn receipt_json(_request: &Value) -> Result<Value> {
    not_built("reputation.receipt")
}

/// An unsigned dispute of a receipt.
pub(crate) fn dispute_json(_request: &Value) -> Result<Value> {
    not_built("reputation.dispute")
}

/// An unsigned answer to a dispute.
pub(crate) fn resolution_json(_request: &Value) -> Result<Value> {
    not_built("reputation.resolution")
}

/// An unsigned score at one moment.
pub(crate) fn snapshot_json(_request: &Value) -> Result<Value> {
    not_built("reputation.snapshot")
}

/// An unsigned proof of a score that an agent can carry.
pub(crate) fn proof_json(_request: &Value) -> Result<Value> {
    not_built("reputation.proof")
}

/// Where an agent publishes its receipts.
pub(crate) fn pointer_json(_request: &Value) -> Result<Value> {
    not_built("reputation.pointer")
}

/// Whether one of these records is signed, in date and about this agent.
pub(crate) fn verify_json(_request: &Value) -> Result<Value> {
    not_built("reputation.verify")
}
