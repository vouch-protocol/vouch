//! How far each text an agent reads may be trusted.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The unsigned pieces of an owner's request.
pub(crate) fn request_json(_request: &Value) -> Result<Value> {
    not_built("governor.request")
}

/// The level of each input. The answer names the next envelope the host must
/// check.
pub(crate) fn levels_json(_request: &Value) -> Result<Value> {
    not_built("governor.levels")
}
