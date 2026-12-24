//! The heartbeat rules as one JSON entry: the agent's side, the validator's
//! side, and the small parts they share.
//!
//! Nothing here reads a file, the clock or the network, and no secret comes
//! through here.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::{rule_name, unknown_rule};
use crate::{
    behavioral, canary, conformance_receipt, heartbeat_agent, heartbeat_lineage, heartbeat_quorum,
    heartbeat_routes, heartbeat_validator,
};

const RULES: &[&str] = &[
    "agentStart",
    "agentStep",
    "validatorStart",
    "validatorStep",
    "route",
    "journal",
    "quorum",
    "canary",
    "digest",
    "receipt",
];

/// Every rule of this area as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "agentStart" => heartbeat_agent::agent_start_json(request),
        "agentStep" => heartbeat_agent::agent_step_json(request),
        "validatorStart" => heartbeat_validator::validator_start_json(request),
        "validatorStep" => heartbeat_validator::validator_step_json(request),
        "route" => heartbeat_routes::route_json(request),
        "journal" => heartbeat_lineage::journal_json(request),
        "quorum" => heartbeat_quorum::quorum_json(request),
        "canary" => canary::canary_json(request),
        "digest" => behavioral::digest_json(request),
        "receipt" => conformance_receipt::receipt_json(request),
        _ => unknown_rule(RULES),
    }
}
