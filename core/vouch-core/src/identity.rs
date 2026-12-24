//! An agent's identity: its keys, its saved file, signing, verifying, and
//! what to sign for a call.
//!
//! Nothing here reads a file, the clock or the network. A request and an
//! answer may hold keys, so every copy made here is wiped.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::{not_built, rule_name, unknown_rule, with_secrets};
use crate::{fetch_rules, http_answer, identity_file, mcp_listing, sign_request, verify_steps};

const RULES: &[&str] = &[
    "create",
    "load",
    "addKey",
    "publicKey",
    "fileName",
    "openFile",
    "sealFile",
    "readKeyFile",
    "writeKeyFile",
    "sign",
    "prepare",
    "attach",
    "operatorGrant",
    "verifyStep",
    "readListing",
    "toolCall",
    "functionCall",
    "fetchUrl",
    "addresses",
    "httpAnswer",
    "fetched",
    "sidecarRequest",
];

/// Every rule of this area as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "create" => create_json(request),
        "load" => load_json(request),
        "addKey" => add_key_json(request),
        "publicKey" => public_key_json(request),
        "fileName" => identity_file::file_name_json(request),
        "openFile" => identity_file::open_file_json(request),
        "sealFile" => identity_file::seal_file_json(request),
        "readKeyFile" => identity_file::read_key_file_json(request),
        "writeKeyFile" => identity_file::write_key_file_json(request),
        "sign" => sign_request::sign_json(request),
        "prepare" => sign_request::prepare_json(request),
        "attach" => sign_request::attach_json(request),
        "operatorGrant" => sign_request::operator_grant_json(request),
        "verifyStep" => verify_steps::verify_step_json(request),
        "readListing" => mcp_listing::read_listing_json(request),
        "toolCall" => mcp_listing::tool_call_json(request),
        "functionCall" => mcp_listing::function_call_json(request),
        "fetchUrl" => fetch_rules::fetch_url_json(request),
        "addresses" => fetch_rules::addresses_json(request),
        "httpAnswer" => http_answer::http_answer_json(request),
        "fetched" => fetch_rules::fetched_json(request),
        "sidecarRequest" => fetch_rules::sidecar_request_json(request),
        _ => unknown_rule(RULES),
    }
}

/// [`rules_json`] on a request text that may hold a secret. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

/// `{"domain", "postQuantumSuites"}` to `{"keys"}`: a new identity.
fn create_json(_request: &Value) -> Result<Value> {
    not_built("create")
}

/// `{"keys"}` to `{"keys"}`. Every public half is worked out again and
/// compared.
fn load_json(_request: &Value) -> Result<Value> {
    not_built("load")
}

/// `{"keys", "suite"}` to `{"keys"}`. It never replaces a key.
fn add_key_json(_request: &Value) -> Result<Value> {
    not_built("addKey")
}

/// `{"text" | "derB64"}` to `{"publicKey"}`: what a cloud key service hands
/// out.
fn public_key_json(_request: &Value) -> Result<Value> {
    not_built("publicKey")
}
