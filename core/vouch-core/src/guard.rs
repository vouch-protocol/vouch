//! The guard: may this call run?
//!
//! It reads no file, clock or network. The host asks with `step` until the
//! answer is `done`, and hands over what `fetch` asked for on the way. The
//! order of the checks is kept here, so no language can get it wrong.

use serde_json::Value;

use crate::call_text::tool_call_json;
use crate::error::Result;
use crate::rule_request::{not_built, rule_name, unknown_rule};

/// The most rounds of `step` one call may take. One more is a refusal.
pub const MAX_ROUNDS: usize = 5;

const RULES: &[&str] = &["start", "reasons", "toolCall", "step"];

/// Every guard rule as one JSON request: `{"fn": "start" | "reasons" |
/// "toolCall" | "step", ...}`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "start" => start_json(request),
        "reasons" => reasons_json(request),
        "toolCall" => tool_call_json(request),
        "step" => step_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"fn": "start", "policy": text, "revokedList": text | null}` to
/// `{"errors": []}`. Run once, when a guard is made.
fn start_json(_request: &Value) -> Result<Value> {
    not_built("start")
}

/// `{"fn": "reasons"}` to `{"reasons": [...], "details": [...]}`.
fn reasons_json(_request: &Value) -> Result<Value> {
    not_built("reasons")
}

/// One round of a decision. The answer's `next` is `fetch`, `mark` or `done`.
fn step_json(_request: &Value) -> Result<Value> {
    not_built("step")
}
