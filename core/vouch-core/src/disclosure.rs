//! Rounds in which several labs show a number at the same time.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.disclosure`, by the name after it.
pub(crate) fn disclosure_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.disclosure.*")
}
