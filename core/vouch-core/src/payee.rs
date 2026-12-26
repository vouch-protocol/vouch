//! One key for each payee, however its name is spelled.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// `{"counterparty"}` to its key, or a refusal when the name cannot be read.
pub(crate) fn payee_key_json(_request: &Value) -> Result<Value> {
    not_built("budget.payeeKey")
}
