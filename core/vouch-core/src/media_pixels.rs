//! The digest of a file, and of the pixels of a picture the host has opened.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The labelled SHA-256 of the file's bytes.
pub(crate) fn file_digest_bytes(_request: &Value, _data: &[u8]) -> Result<Value> {
    not_built("fileDigest")
}

/// The digest of a picture's pixels, with the way they are laid out.
pub(crate) fn pixel_digest_bytes(_request: &Value, _data: &[u8]) -> Result<Value> {
    not_built("pixelDigest")
}
