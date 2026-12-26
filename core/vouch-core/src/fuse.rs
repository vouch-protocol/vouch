//! Waiting times that can be checked by working them out again.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.fuse`, by the name after it.
pub(crate) fn fuse_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.fuse.*")
}
