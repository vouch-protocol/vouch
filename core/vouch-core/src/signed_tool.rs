//! A tool's description, signed by its publisher.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The signed description.
pub(crate) fn tool_sign_json(_request: &Value) -> Result<Value> {
    not_built("toolSign")
}

/// `{"tool", "publishers", "requireSigned", "approved"}` to `{"allowed",
/// "reasons", "digest"}`.
pub(crate) fn tool_check_json(_request: &Value) -> Result<Value> {
    not_built("toolCheck")
}

/// The digest of a description.
pub(crate) fn tool_digest_json(_request: &Value) -> Result<Value> {
    not_built("toolDigest")
}
