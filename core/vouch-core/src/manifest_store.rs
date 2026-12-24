//! Finds the C2PA store in the bytes of a PNG, JPEG, WAV or WebP file, and
//! reads it.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The store in a file, exactly one of it.
pub(crate) fn manifest_store_bytes(_request: &Value, _data: &[u8]) -> Result<Value> {
    not_built("manifestStore")
}
