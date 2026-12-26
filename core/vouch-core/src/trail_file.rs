//! The one part of the audit trail that opens a file. Native builds only,
//! behind the `trail-file` feature.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::{not_built, rule_name, unknown_rule};

const RULES: &[&str] = &["open", "append", "read", "truncateTornTail"];

/// Every rule that opens a trail file, as one JSON request: `{"fn": "open" |
/// "append" | "read" | "truncateTornTail", ...}`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "open" => open_json(request),
        "append" => append_json(request),
        "read" => read_json(request),
        "truncateTornTail" => truncate_torn_tail_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"path", "signedHead"?, "publicKey"?}` to `{"file", "state",
/// "provenCount"}`.
fn open_json(_request: &Value) -> Result<Value> {
    not_built("open")
}

/// `{"file", "entry"}` to `{"file", "line", "entryHash", "state"}`. It locks
/// the file, checks it, writes one line and syncs before it says yes.
fn append_json(_request: &Value) -> Result<Value> {
    not_built("append")
}

/// `{"path", "signedHead"?, "publicKey"?}` to the answer of `trailRead` and
/// the text.
fn read_json(_request: &Value) -> Result<Value> {
    not_built("read")
}

/// Remove a last line that was cut off by a crash. Only a person asks for
/// this.
fn truncate_torn_tail_json(_request: &Value) -> Result<Value> {
    not_built("truncateTornTail")
}
