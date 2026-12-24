//! An identity inside a C2PA manifest: how it is tied to the file, and how
//! it is checked.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// What an identity signs, so that it fits one file and one manifest.
pub(crate) fn identity_bind_json(_request: &Value) -> Result<Value> {
    not_built("identityBind")
}

/// The manifest definition for a C2PA builder.
pub(crate) fn manifest_json(_request: &Value) -> Result<Value> {
    not_built("manifest")
}

/// Whether a file that was just signed reads back as it should.
pub(crate) fn self_check_json(_request: &Value) -> Result<Value> {
    not_built("selfCheck")
}

/// One round of checking a file. The answer's `next` is `need` or `done`.
pub(crate) fn c2pa_step_json(_request: &Value) -> Result<Value> {
    not_built("c2paStep")
}
