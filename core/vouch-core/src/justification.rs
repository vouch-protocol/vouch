//! Whether the reasons given for an action hold up.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"justification", "credential", "publicKey", "artifacts"}` to the
/// reasons, or to `{"ask"}` when the host has to fetch something first.
pub(crate) fn verify_justification_json(_request: &Value) -> Result<Value> {
    not_built("verifyJustification")
}
