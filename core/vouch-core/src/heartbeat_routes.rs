//! The vitals service's web routes: method, path, headers and body in, status and
//! body out.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// What a request asks for, or the answer to give at once.
pub(crate) fn route_json(_request: &Value) -> Result<Value> {
    not_built("route")
}
