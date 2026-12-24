//! A call made for a task, and the check at the tool.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The call to sign.
pub(crate) fn prepare_call_json(_request: &Value) -> Result<Value> {
    not_built("governor.prepareCall")
}

/// Whether a call fits its task. The answer gives the keys to mark as used.
pub(crate) fn task_json(_request: &Value) -> Result<Value> {
    not_built("governor.task")
}

/// Start, stop or read a worker's epoch.
pub(crate) fn epoch_json(_request: &Value) -> Result<Value> {
    not_built("governor.epoch")
}
