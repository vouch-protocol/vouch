//! The list of devices, and who joined or left it.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.census`, by the name after it.
pub(crate) fn census_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.census.*")
}
