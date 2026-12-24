//! What may be fetched, from which address, and how much of it. The host
//! makes the connection.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"kind", "did" | "url", "hosts"?}` to `{"url", "host", "port",
/// "request", "accept", "maxBytes"}`.
pub(crate) fn fetch_url_json(_request: &Value) -> Result<Value> {
    not_built("fetchUrl")
}

/// `{"ips"}` to `{"allowed"}` or `{"refusal"}`. One bad address refuses all
/// of them.
pub(crate) fn addresses_json(_request: &Value) -> Result<Value> {
    not_built("addresses")
}

/// `{"kind", "bodyB64"}` to `{"text"}` or `{"refusal"}`, for a language with
/// its own HTTP client.
pub(crate) fn fetched_json(_request: &Value) -> Result<Value> {
    not_built("fetched")
}

/// The bytes to send to the signing sidecar, and where. A token goes only to
/// this machine, or over https.
pub(crate) fn sidecar_request_json(_request: &Value) -> Result<Value> {
    not_built("sidecarRequest")
}
