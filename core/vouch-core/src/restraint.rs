//! Showing that the work done stayed under a ceiling.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.restraint`, by the name after it.
pub(crate) fn restraint_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.restraint.*")
}
