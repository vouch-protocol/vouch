//! How far a piece of work is from the last person who looked at it.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.recursion`, by the name after it.
pub(crate) fn recursion_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.recursion.*")
}
