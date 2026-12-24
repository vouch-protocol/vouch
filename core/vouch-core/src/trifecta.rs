//! Whether a set of tools can read private data, take in strange text and
//! send things out.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The three parts, and which tool brings each.
pub(crate) fn trifecta_json(_request: &Value) -> Result<Value> {
    not_built("trifecta")
}
