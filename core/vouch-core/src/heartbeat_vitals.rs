//! The vitals service's side: one heartbeat in, one answer out.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A vitals service's settings, checked, to `{"settings"}` or `{"errors"}`.
pub(crate) fn vitals_start_json(_request: &Value) -> Result<Value> {
    not_built("vitalsStart")
}

/// One round. The answer's `next` is `read`, `save`, `sign` or `done`. The
/// live pass leaves only after the state is saved and the revocation is asked
/// again.
pub(crate) fn vitals_step_json(_request: &Value) -> Result<Value> {
    not_built("vitalsStep")
}
