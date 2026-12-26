//! The transport rules as one JSON entry: sealed envelopes and signed route
//! records.
//!
//! Nothing here connects to anything.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::{rule_name, unknown_rule, with_secrets};
use crate::{envelope, route};

const RULES: &[&str] = &[
    "envelopeSeal",
    "envelopeOpen",
    "routeBuild",
    "routeFinish",
    "routeVerify",
    "routeAccept",
    "routeAnnounce",
    "routeFloor",
    "fingerprint",
    "address",
    "inbox",
];

/// Every rule of this area as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "envelopeSeal" => envelope::envelope_seal_json(request),
        "envelopeOpen" => envelope::envelope_open_json(request),
        "routeBuild" => route::route_build_json(request),
        "routeFinish" => route::route_finish_json(request),
        "routeVerify" => route::route_verify_json(request),
        "routeAccept" => route::route_accept_json(request),
        "routeAnnounce" => route::route_announce_json(request),
        "routeFloor" => route::route_floor_json(request),
        "fingerprint" => route::fingerprint_json(request),
        "address" => route::address_json(request),
        "inbox" => route::inbox_json(request),
        _ => unknown_rule(RULES),
    }
}

/// [`rules_json`] on a request text that may hold a secret. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}
