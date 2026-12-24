//! The pace: signed epochs that say how fast permission fades, and
//! permission to load a model.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.pace`, by the name after it.
pub(crate) fn pace_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.pace.*")
}

/// The rules of `pacing.loadAuth`, by the name after it.
pub(crate) fn load_auth_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.loadAuth.*")
}
