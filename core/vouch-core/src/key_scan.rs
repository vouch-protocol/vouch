//! Finds a private key in a text. The answer never holds a letter of the
//! key.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// What was found, and where.
pub(crate) fn scan_text_json(_request: &Value) -> Result<Value> {
    not_built("scanText")
}
