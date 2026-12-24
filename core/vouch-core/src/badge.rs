//! The short link of a signed file, and where to draw its code.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The link and the place on the picture.
pub(crate) fn badge_json(_request: &Value) -> Result<Value> {
    not_built("badge")
}
