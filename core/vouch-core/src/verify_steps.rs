//! Verifying a credential in steps. The host fetches what it is asked for
//! and asks again, as it does for the guard.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// One round. The answer's `next` is `fetch`, `mark` or `done`.
pub(crate) fn verify_step_json(_request: &Value) -> Result<Value> {
    not_built("verifyStep")
}
