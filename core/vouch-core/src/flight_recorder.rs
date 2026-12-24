//! The flight recorder's plain line. It has no signature and no chain.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The line for one event.
pub(crate) fn recorder_line_json(_request: &Value) -> Result<Value> {
    not_built("recorderLine")
}
