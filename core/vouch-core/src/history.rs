//! One agent's history, from several sources, in one list.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"did", "sources", "keys", "headSigners", "logPublicKey",
/// "mldsa44Keys"}` to the records and the counts. A record that fails is
/// shown, never dropped.
pub(crate) fn history_json(_request: &Value) -> Result<Value> {
    not_built("history")
}

/// The history as plain text in columns.
pub(crate) fn history_table_json(_request: &Value) -> Result<Value> {
    not_built("historyTable")
}
