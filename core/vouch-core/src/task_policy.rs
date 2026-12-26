//! The policy of one task: which tools, which values, how many calls, for
//! how long.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// A task's policy to the grants it needs.
pub(crate) fn compile_json(_request: &Value) -> Result<Value> {
    not_built("governor.compile")
}
