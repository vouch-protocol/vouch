//! The signed record of a decision about a task.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The unsigned record.
pub(crate) fn record_json(_request: &Value) -> Result<Value> {
    not_built("governor.record")
}

/// Whether a record is signed and whole.
pub(crate) fn verify_record_json(_request: &Value) -> Result<Value> {
    not_built("governor.verifyRecord")
}
