//! Several validators in one process, of which some number must agree.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Which vouchers agree, and whether there are enough.
pub(crate) fn quorum_json(_request: &Value) -> Result<Value> {
    not_built("quorum")
}
