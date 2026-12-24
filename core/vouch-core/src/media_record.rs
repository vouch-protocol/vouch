//! The signed record that goes beside a file: who signed it, what they
//! claim, and the chain of shares.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// A signed record of a file, or the bytes to sign for a key held elsewhere.
pub(crate) fn record_sign_json(_request: &Value) -> Result<Value> {
    not_built("recordSign")
}

/// Put a signature made elsewhere on a record, once it verifies.
pub(crate) fn record_finish_json(_request: &Value) -> Result<Value> {
    not_built("recordFinish")
}

/// One round of checking a record. The answer's `next` is `need` or `done`.
/// A name in the record is only `claimed` until the key is tied to it.
pub(crate) fn record_step_json(_request: &Value) -> Result<Value> {
    not_built("recordStep")
}

/// What a file's camera facts allow its signer to claim.
pub(crate) fn suggest_claim_json(_request: &Value) -> Result<Value> {
    not_built("suggestClaim")
}

/// The chain of shares a record belongs to.
pub(crate) fn chain_json(_request: &Value) -> Result<Value> {
    not_built("chain")
}
