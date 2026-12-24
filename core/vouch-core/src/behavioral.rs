//! The digest of what an agent did between two heartbeats.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The digest of one interval's activity.
pub(crate) fn digest_json(_request: &Value) -> Result<Value> {
    not_built("digest")
}
