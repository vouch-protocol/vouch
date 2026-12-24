//! Proof that a service has the SDK built in.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A fresh question.
pub(crate) fn integration_challenge_json(_request: &Value) -> Result<Value> {
    not_built("integrationChallenge")
}

/// The signed answer.
pub(crate) fn integration_answer_json(_request: &Value) -> Result<Value> {
    not_built("integrationAnswer")
}

/// Whether the answer fits the question.
pub(crate) fn integration_verify_json(_request: &Value) -> Result<Value> {
    not_built("integrationVerify")
}

/// The text a service publishes about itself.
pub(crate) fn integration_block_json(_request: &Value) -> Result<Value> {
    not_built("integrationBlock")
}
