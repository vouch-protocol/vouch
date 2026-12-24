//! Whether a Git commit is signed by the DID it names.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A raw commit in, and who signed it out.
pub(crate) fn commit_check_json(_request: &Value) -> Result<Value> {
    not_built("commitCheck")
}
