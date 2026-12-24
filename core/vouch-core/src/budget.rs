//! Budgets: a signed limit on what an agent may spend per payment, day,
//! month and payee.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// An unsigned budget, for the host to sign.
pub(crate) fn build_json(_request: &Value) -> Result<Value> {
    not_built("budget.build")
}

/// One payment against the limits alone. Nothing is counted.
pub(crate) fn mandate_json(_request: &Value) -> Result<Value> {
    not_built("budget.mandate")
}

/// Check a payment and count it, in one step.
pub(crate) fn spend_json(_request: &Value) -> Result<Value> {
    not_built("budget.spend")
}

/// Check a payment and count nothing.
pub(crate) fn check_json(_request: &Value) -> Result<Value> {
    not_built("budget.check")
}

/// Count a payment that was already made.
pub(crate) fn record_json(_request: &Value) -> Result<Value> {
    not_built("budget.record")
}
