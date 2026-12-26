//! Safety lines that are set before anyone measures.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.redline`, by the name after it.
pub(crate) fn redline_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.redline.*")
}
