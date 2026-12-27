//! Which session of an agent follows which, and the text of the vitals service's
//! journal.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The records a journal holds. A damaged line is an error, and only a torn
/// last line is cut off.
pub(crate) fn journal_json(_request: &Value) -> Result<Value> {
    not_built("journal")
}
