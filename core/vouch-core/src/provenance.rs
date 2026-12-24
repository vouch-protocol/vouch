//! Which model and which context made an output.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A signed statement of model, context and output.
pub(crate) fn provenance_sign_json(_request: &Value) -> Result<Value> {
    not_built("provenanceSign")
}

/// Whether such a statement is signed and fits the output.
pub(crate) fn provenance_verify_json(_request: &Value) -> Result<Value> {
    not_built("provenanceVerify")
}

/// One digest over every piece of context.
pub(crate) fn context_root_json(_request: &Value) -> Result<Value> {
    not_built("contextRoot")
}

/// The digest of an output.
pub(crate) fn output_digest_json(_request: &Value) -> Result<Value> {
    not_built("outputDigest")
}

/// Whether an output fits a statement again later.
pub(crate) fn replay_check_json(_request: &Value) -> Result<Value> {
    not_built("replayCheck")
}
