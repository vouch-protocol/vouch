//! A sealed envelope for sending a credential from one agent to another.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"to", "from", "payload", "attestations", "provenance", "now"}` to
/// `{"wire"}`.
pub(crate) fn envelope_seal_json(_request: &Value) -> Result<Value> {
    not_built("envelopeSeal")
}

/// `{"wire"}` to what is in it, and whether the seal is whole.
pub(crate) fn envelope_open_json(_request: &Value) -> Result<Value> {
    not_built("envelopeOpen")
}
