//! Who wrote which line: the person or the AI.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Take in a file as it stands before an edit.
pub(crate) fn attribution_observe_json(_request: &Value) -> Result<Value> {
    not_built("attributionObserve")
}

/// The AI's signed note of an edit.
pub(crate) fn attribution_record_json(_request: &Value) -> Result<Value> {
    not_built("attributionRecord")
}

/// The person's signed list for a commit.
pub(crate) fn attribution_finalize_json(_request: &Value) -> Result<Value> {
    not_built("attributionFinalize")
}

/// Whether such a list is signed and sound.
pub(crate) fn attribution_verify_json(_request: &Value) -> Result<Value> {
    not_built("attributionVerify")
}

/// The writer of each line.
pub(crate) fn attribution_blame_json(_request: &Value) -> Result<Value> {
    not_built("attributionBlame")
}
