//! The simple kept score: it goes up with success and down with failure.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// One change to the kept score, or a reading of it.
pub(crate) fn standing_json(_request: &Value) -> Result<Value> {
    not_built("reputation.standing")
}
