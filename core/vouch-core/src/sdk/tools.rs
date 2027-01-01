//! Signed tools, checks for a set of tools, and the key scan.
//!
//! Every function takes the request's members as a JSON object, with the same
//! names in every Vouch Protocol SDK.

use serde_json::{json, Value};

use super::media::request;
use super::second_signature::note_checked;
use crate::error::Result;
use crate::tool_rules::rules_json;

fn run(name: &str, members: Value, needs_now: bool) -> Result<Value> {
    rules_json(&request(name, members, needs_now)?)
}

/// Sign a tool's name, description and input schema (`seedB64`, `did`, `tool`
/// as JSON text).
pub fn sign_tool(members: Value) -> Result<Value> {
    run("toolSign", members, true)
}

/// Whether to call a tool (`tool`, `publishers`, and as you like
/// `requireSigned` and `approved`, the digests you approved by name).
pub fn check_tool(members: Value) -> Result<Value> {
    checked(members)
}

/// The answer of `toolCheck`, after the log says what the check of the tool's
/// signatures left open.
fn checked(members: Value) -> Result<Value> {
    let answer = run("toolCheck", members.clone(), false)?;
    let tool = members["tool"].as_str().and_then(|text| {
        let tool = crate::authority_state::parse_json_no_duplicates(text).ok()?;
        tool.get("proof").is_some().then_some(tool)
    });
    if let Some(tool) = tool {
        let publisher = tool["publisher"].as_str().unwrap_or_default();
        let pinned = members["publishers"]
            .get(publisher)
            .and_then(crate::record_proof::pin_keys);
        // A signed tool that this caller does not check says nothing here.
        if let Some((_, mldsa)) = pinned {
            let asked = members["requirePostQuantum"].as_bool();
            note_checked(&tool, answer["allowed"] == true, mldsa.is_some(), asked);
        }
    }
    Ok(answer)
}

/// Check a tool a person is approving. When it is allowed, keep its `digest`
/// under its `name`.
pub fn approve_tool(members: Value) -> Result<Value> {
    let mut members = members;
    if let Some(object) = members.as_object_mut() {
        object.insert("approve".into(), json!(true));
    }
    checked(members)
}

/// The digest of the parts of a tool that are signed (`tool`).
pub fn tool_digest(members: Value) -> Result<Value> {
    run("toolDigest", members, false)
}

/// Whether a set of tools can read private data, take in strange text and
/// send things out (`capabilities`, or a `credential`: the JSON text of a
/// credential, a grant or a grant chain). An error when the credential cannot
/// be read in full, or names nothing.
pub fn analyze_trifecta(members: Value) -> Result<Value> {
    run("trifecta", members, false)
}

/// Find private keys in a text. The answer never holds a letter of a key.
pub fn scan_text(text: &str) -> Result<Value> {
    run("scanText", json!({"text": text}), false)
}
