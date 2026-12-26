//! The A to F grade of a domain.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// One round. The answer names the addresses to fetch, or gives the grade.
pub(crate) fn step_json(_request: &Value) -> Result<Value> {
    not_built("grade.step")
}

/// The grade as a small picture.
pub(crate) fn badge_json(_request: &Value) -> Result<Value> {
    not_built("grade.badge")
}
