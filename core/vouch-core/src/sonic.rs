//! A mark in a sound that people do not hear.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The samples with the mark in them. As many bytes as went in.
pub(crate) fn watermark_embed_bytes(_request: &Value, _data: &[u8]) -> Result<(Value, Vec<u8>)> {
    not_built("watermarkEmbed")
}

/// Whether a mark is there, and its id. A mark never names a signer.
pub(crate) fn watermark_detect_bytes(_request: &Value, _data: &[u8]) -> Result<Value> {
    not_built("watermarkDetect")
}
