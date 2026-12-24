//! What an MCP server publishes about its tools, and what to sign for a call
//! to one.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"seen", "tools", "last"}` to `{"seen"}`. The first entry for a tool
/// stays.
pub(crate) fn read_listing_json(_request: &Value) -> Result<Value> {
    not_built("readListing")
}

/// `{"seen", "tool", "arguments", "target", "parentCredential"?}` to
/// `{"sign", "arguments"}` or `{"refusal"}`.
pub(crate) fn tool_call_json(_request: &Value) -> Result<Value> {
    not_built("toolCall")
}

/// What to sign for a call to a plain function.
pub(crate) fn function_call_json(_request: &Value) -> Result<Value> {
    not_built("functionCall")
}
