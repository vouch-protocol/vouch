//! Saying what a training run will be before it starts, and what came of it.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.prereg`, by the name after it.
pub(crate) fn prereg_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.prereg.*")
}
