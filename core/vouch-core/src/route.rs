//! Signed records of where an agent can be reached.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A signed record, with a number above the last one.
pub(crate) fn route_build_json(_request: &Value) -> Result<Value> {
    not_built("routeBuild")
}

/// Put a signature made elsewhere on a record, once it verifies.
pub(crate) fn route_finish_json(_request: &Value) -> Result<Value> {
    not_built("routeFinish")
}

/// Whether a record is signed by the agent it names.
pub(crate) fn route_verify_json(_request: &Value) -> Result<Value> {
    not_built("routeVerify")
}

/// Whether to use a record: signed, for this agent, in date, and not older
/// than one already seen.
pub(crate) fn route_accept_json(_request: &Value) -> Result<Value> {
    not_built("routeAccept")
}

/// Whether a lookup service may keep a record.
pub(crate) fn route_announce_json(_request: &Value) -> Result<Value> {
    not_built("routeAnnounce")
}

/// The lowest number a lookup service still takes for an agent.
pub(crate) fn route_floor_json(_request: &Value) -> Result<Value> {
    not_built("routeFloor")
}

/// The name a record is looked up by.
pub(crate) fn fingerprint_json(_request: &Value) -> Result<Value> {
    not_built("fingerprint")
}

/// An agent's `udna://` address.
pub(crate) fn address_json(_request: &Value) -> Result<Value> {
    not_built("address")
}

/// The address of an agent's inbox.
pub(crate) fn inbox_json(_request: &Value) -> Result<Value> {
    not_built("inbox")
}
