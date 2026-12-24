//! A strict reader for one HTTP/1.1 answer.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"kind", "bytesB64", "ended"}` to `{"more"}`, `{"status", "text"}` or
/// `{"refusal"}`.
pub(crate) fn http_answer_json(_request: &Value) -> Result<Value> {
    not_built("httpAnswer")
}
