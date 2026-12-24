//! The rule set for the Linux kernel that follows from a grant.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A grant to its rules and their digest.
pub(crate) fn kernel_rules_json(_request: &Value) -> Result<Value> {
    not_built("kernelRules")
}

/// Whether one rule set allows no more than another.
pub(crate) fn kernel_narrower_json(_request: &Value) -> Result<Value> {
    not_built("kernelNarrower")
}
