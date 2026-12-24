//! What the owner of a file allows others to do with it.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A covenant from one of the ready-made ones, or from its parts.
pub(crate) fn covenant_json(_request: &Value) -> Result<Value> {
    not_built("covenant")
}

/// `{"covenant", "covenantReason", "verified", "operation", "whenNone"}` to
/// `{"allowed", "reason"}`. A covenant that cannot be read is a no.
pub(crate) fn covenant_check_json(_request: &Value) -> Result<Value> {
    not_built("covenantCheck")
}
