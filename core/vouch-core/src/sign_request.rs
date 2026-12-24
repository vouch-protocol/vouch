//! Signing with an identity: the options, the bytes a key held elsewhere
//! signs, and the grant an operator hands over. The rules themselves are in
//! `issuance.rs`.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"keys", "now", "sign", "postQuantum"}` to `{"credential"}`.
pub(crate) fn sign_json(_request: &Value) -> Result<Value> {
    not_built("sign")
}

/// `{"did", "publicKey", "now", "sign"}` to `{"prepared", "signingInput"}`,
/// for a key held elsewhere.
pub(crate) fn prepare_json(_request: &Value) -> Result<Value> {
    not_built("prepare")
}

/// `{"prepared", "publicKey", "signature"}` to `{"credential"}`, only when
/// the signature verifies.
pub(crate) fn attach_json(_request: &Value) -> Result<Value> {
    not_built("attach")
}

/// `{"textB64", "did"}` to `{"parentCredential"}` or `{"refusal"}`.
pub(crate) fn operator_grant_json(_request: &Value) -> Result<Value> {
    not_built("operatorGrant")
}
