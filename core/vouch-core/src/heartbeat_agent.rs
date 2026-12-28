//! The agent's side: what to send next, and what an answer means.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The start of a session, to `{"agent"}`: a text the host keeps and hands
/// back. It holds no secret.
pub(crate) fn agent_start_json(_request: &Value) -> Result<Value> {
    not_built("agentStart")
}

/// One event of the session. The host keeps the new `agent` only after
/// signing and saving have worked.
pub(crate) fn agent_step_json(_request: &Value) -> Result<Value> {
    not_built("agentStep")
}
