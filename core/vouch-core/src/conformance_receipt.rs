//! A receipt that an agent's heartbeats were in order.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Make a receipt, or check one.
pub(crate) fn receipt_json(_request: &Value) -> Result<Value> {
    not_built("receipt")
}
