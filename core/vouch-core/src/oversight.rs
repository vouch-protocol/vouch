//! How many hours of human review stand behind the hours of machine work.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.oversight`, by the name after it.
pub(crate) fn oversight_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.oversight.*")
}
