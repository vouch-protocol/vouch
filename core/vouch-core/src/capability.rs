//! Capabilities with caveats: a permission that carries its own limits.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A signed permission with its caveats.
pub(crate) fn build_capability_json(_request: &Value) -> Result<Value> {
    not_built("buildCapability")
}

/// Whether a chain of permissions covers a call. It asks for keys only once
/// the chain starts at someone trusted.
pub(crate) fn verify_capability_json(_request: &Value) -> Result<Value> {
    not_built("verifyCapability")
}

/// Whether one caveat holds. A kind it does not know does not.
pub(crate) fn evaluate_caveat_json(_request: &Value) -> Result<Value> {
    not_built("evaluateCaveat")
}

/// Every caveat of a chain.
pub(crate) fn chain_caveats_json(_request: &Value) -> Result<Value> {
    not_built("chainCaveats")
}
