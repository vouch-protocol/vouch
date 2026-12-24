//! What a call is, in words: the resource made from a template or from all
//! the arguments, and the reading of an MCP `tools/call`.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"fn": "toolCall", "params": {...}, "resource": "reports/{path}" | null,
/// "amount": "cost" | null, "schemaDefaults": {...}}` to `{"credential",
/// "call", "arguments"}`. `arguments` is what the handler gets: the ones that
/// were checked, without the credential.
pub(crate) fn tool_call_json(_request: &Value) -> Result<Value> {
    not_built("toolCall")
}
