//! The provider's count of the compute it handed out.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// The rules of `pacing.custody`, by the name after it.
pub(crate) fn custody_rule(_name: &str, _request: &Value) -> Result<Value> {
    not_built("pacing.custody.*")
}
