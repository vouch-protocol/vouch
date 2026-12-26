//! An agent's score, worked out from signed receipts.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// Whether a receipt may count.
pub(crate) fn admit_json(_request: &Value) -> Result<Value> {
    not_built("reputation.admit")
}

/// The score of a set of receipts.
pub(crate) fn score_json(_request: &Value) -> Result<Value> {
    not_built("reputation.score")
}

/// Whether a score is good enough for a call.
pub(crate) fn evaluate_json(_request: &Value) -> Result<Value> {
    not_built("reputation.evaluate")
}
