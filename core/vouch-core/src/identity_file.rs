//! The text of a saved identity and of a key file. Reading a file is the
//! host's job.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// `{"did"}` to `{"name"}`, such as `did-web-agent.example.json`.
pub(crate) fn file_name_json(_request: &Value) -> Result<Value> {
    not_built("fileName")
}

/// `{"textB64", "did", "passphrase"}` to `{"keys", "locked"}`, or to
/// `{"problem": {"kind", "text"}}`. A file that names another DID is
/// refused.
pub(crate) fn open_file_json(_request: &Value) -> Result<Value> {
    not_built("openFile")
}

/// `{"keys", "passphrase"}` to `{"text"}`. The salt and the nonces are made
/// here, and no caller can give one.
pub(crate) fn seal_file_json(_request: &Value) -> Result<Value> {
    not_built("sealFile")
}

/// `{"text"}` to `{"keys"}`.
pub(crate) fn read_key_file_json(_request: &Value) -> Result<Value> {
    not_built("readKeyFile")
}

/// `{"keys"}` to `{"text"}`.
pub(crate) fn write_key_file_json(_request: &Value) -> Result<Value> {
    not_built("writeKeyFile")
}
