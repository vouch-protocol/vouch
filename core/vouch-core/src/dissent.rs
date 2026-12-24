//! Sealed concerns that open only when enough people agree or nobody
//! answers.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.dissent`, by the name after it.
pub(crate) fn dissent_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.dissent.*")
}
