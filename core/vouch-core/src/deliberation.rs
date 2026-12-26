//! Proof of deliberation: announce a risky action, wait, then act.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The signed announcement of an action and its waiting time.
pub(crate) fn commit_intent_json(_request: &Value) -> Result<Value> {
    not_built("commitIntent")
}

/// Whether an announcement is signed by the agent it names.
pub(crate) fn verify_intent_json(_request: &Value) -> Result<Value> {
    not_built("verifyIntent")
}

/// A signed no from someone who may stop the action.
pub(crate) fn veto_intent_json(_request: &Value) -> Result<Value> {
    not_built("vetoIntent")
}

/// The signed record that the action was done.
pub(crate) fn execute_json(_request: &Value) -> Result<Value> {
    not_built("execute")
}

/// Whether the waiting time was kept and nobody stopped the action.
pub(crate) fn check_execution_json(_request: &Value) -> Result<Value> {
    not_built("checkExecution")
}
