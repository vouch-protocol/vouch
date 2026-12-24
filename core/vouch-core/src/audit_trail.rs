//! The audit trail: a file where each line is chained to the one before.
//!
//! Nothing here opens a file. The host, or `trail_file.rs`, does that.

use serde_json::{Map, Value};

use crate::error::Result;
use crate::rule_request::not_built;

/// Where a chain stands: how many entries it has, and the hash of the last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    pub count: u64,
    pub head: String,
}

/// What the caller says about one new entry.
#[derive(Debug, Clone, Default)]
pub struct NewEntry {
    pub timestamp: String,
    pub action: String,
    pub actor: Option<String>,
    pub resource: Option<String>,
    pub decision: Option<String>,
    pub metadata: Option<Map<String, Value>>,
}

/// Why a line does not continue a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineProblem {
    /// It is not a line this trail would write.
    Malformed,
    /// It is a line, and it does not follow the one before.
    Broken,
}

/// The line for a new entry, with no newline, and where the chain stands
/// after it.
pub fn append(_state: &ChainState, _entry: NewEntry) -> Result<(String, ChainState)> {
    not_built("trailAppend")
}

/// Read the next line of a trail. The answer is where the chain stands after
/// it.
pub fn read_line(
    _state: &ChainState,
    _line: &str,
) -> core::result::Result<ChainState, LineProblem> {
    Err(LineProblem::Malformed)
}

/// Where a signed head says the chain stood, once its signature verifies
/// under `key`. Else the reasons.
pub fn check_head(_document: &str, _key: &[u8]) -> core::result::Result<ChainState, Vec<String>> {
    Err(vec!["not in this build of the library".into()])
}

/// `{"state": C | null, "entry": E}` to `{"line", "entryHash", "state"}`.
pub(crate) fn trail_append_json(_request: &Value) -> Result<Value> {
    not_built("trailAppend")
}

/// `{"text", "after", "mustHold", "signedHead", "publicKey"}` to `{"ok",
/// "reasons", "brokenAt", "state", "provenCount"}`.
pub(crate) fn trail_read_json(_request: &Value) -> Result<Value> {
    not_built("trailRead")
}

/// A signed statement of where a chain stands.
pub(crate) fn signed_head_json(_request: &Value) -> Result<Value> {
    not_built("signedHead")
}

/// A whole trail as one signed document.
pub(crate) fn signed_export_json(_request: &Value) -> Result<Value> {
    not_built("signedExport")
}

/// Whether a signed export is whole and signed by this key.
pub(crate) fn verify_export_json(_request: &Value) -> Result<Value> {
    not_built("verifyExport")
}

/// A signed record that a person looked at something.
pub(crate) fn build_oversight_json(_request: &Value) -> Result<Value> {
    not_built("buildOversight")
}

/// Whether such a record is signed by this key.
pub(crate) fn verify_oversight_json(_request: &Value) -> Result<Value> {
    not_built("verifyOversight")
}
