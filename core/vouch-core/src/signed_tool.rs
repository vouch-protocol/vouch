//! A tool's description, signed by its publisher, and the check a program runs
//! before it calls the tool.
//!
//! A program reads a tool's name, description and input schema, and then
//! trusts them. Two things can go wrong. Nobody the program trusts made the
//! tool. Or a person approved the tool, and later its text was changed to
//! something else. The publisher signs the name, the description, the input
//! schema and its own DID. The check then refuses a tool with no signature, a
//! tool from a publisher it does not know, a signature that does not verify,
//! and a tool whose signed text is not the text that was approved.
//!
//! The digest is SHA-256 of the JCS form of those four members. Other members
//! (annotations, ids a server gives) are left out, so a tool published again
//! with the same text keeps its digest.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::data_integrity::{self, BuildProofOptions};
use crate::decision::{key_entry_from_json, KeyEntry};
use crate::error::{CoreError, Result};
use crate::keys::Ed25519KeyPair;
use crate::rule_request::object;

/// The members of a tool that the signature and the digest cover, besides
/// `publisher`.
pub const SIGNED_FIELDS: [&str; 3] = ["name", "description", "inputSchema"];

/// What the check says about one tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolVerdict {
    /// True only when every check passed.
    pub allowed: bool,
    /// Why not, in the reference's words (`unsigned`,
    /// `untrusted_publisher:<did>`, `unusable_publisher_key:<did>`,
    /// `invalid_signature`, `description_changed_since_approval`, `no_name`).
    pub reasons: Vec<String>,
}

impl ToolVerdict {
    fn refused(reasons: Vec<String>) -> Self {
        ToolVerdict {
            allowed: false,
            reasons,
        }
    }
}

/// The part of a tool that the signature and the digest cover: `name`,
/// `description`, `inputSchema` and `publisher`, each one only when the tool
/// has it.
pub fn signable_view(tool: &Map<String, Value>) -> Map<String, Value> {
    crate::nesting::deep_guard!(Map::new(); tool);
    let mut view = Map::new();
    for name in SIGNED_FIELDS.iter().chain(["publisher"].iter()) {
        if let Some(value) = tool.get(*name) {
            view.insert((*name).to_string(), value.clone());
        }
    }
    view
}

/// The digest of a tool: SHA-256 of the JCS form of [`signable_view`], as
/// lowercase hex.
pub fn tool_digest(tool: &Map<String, Value>) -> String {
    crate::nesting::deep_guard!(String::new(); tool);
    let view = Value::Object(signable_view(tool));
    hex(&Sha256::digest(crate::jcs::canonicalize(&view)))
}

/// A publisher's Ed25519 key, from any form a caller writes it in: a Multikey
/// (`z6Mk...`), a `did:key`, or a JWK (an object or its JSON text). None when
/// it is none of these, or a key the strict Ed25519 rules refuse.
pub fn publisher_key(key: &Value) -> Option<Vec<u8>> {
    crate::nesting::deep_guard!(None; key);
    if let Value::String(text) = key {
        if text.starts_with("did:") {
            return crate::keys::did_key_to_ed25519(text).ok();
        }
    }
    match key_entry_from_json(key) {
        KeyEntry::Ed25519(raw) => Some(raw),
        KeyEntry::Unusable => None,
    }
}

/// Whether a signed tool's proof verifies over its [`signable_view`] with the
/// publisher's key (any form [`publisher_key`] reads). False for a tool with
/// no proof object, a key that cannot be used, and a proof that is malformed
/// or does not verify.
pub fn verify_tool(tool: &Map<String, Value>, key: &Value) -> bool {
    crate::nesting::deep_guard!(false; tool, key);
    let Some(proof @ Value::Object(_)) = tool.get("proof") else {
        return false;
    };
    let Some(raw) = publisher_key(key) else {
        return false;
    };
    let mut view = signable_view(tool);
    view.insert("proof".into(), proof.clone());
    crate::proof_json::verify_eddsa(&Value::Object(view), &raw).unwrap_or(false)
}

/// Sign a tool: a copy of it with `publisher` set to `did` and an
/// eddsa-jcs-2022 proof over its [`signable_view`] in `proof`. The proof names
/// `did`'s Ed25519 method and is dated `created` (a protocol time, written to
/// the second). For a did:key, the seed must be the key of that DID.
pub fn sign_tool(
    tool: &Map<String, Value>,
    seed: &[u8],
    did: &str,
    created: &str,
) -> Result<Map<String, Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); tool);
    let pair = Ed25519KeyPair::from_seed_slice(seed)?;
    if let Some(problem) = crate::issuance::did_key_mismatch(did, &pair.public_key()) {
        return Err(CoreError::InvalidDid(problem));
    }
    let mut signed = tool.clone();
    signed.insert("publisher".into(), Value::String(did.to_string()));
    let view = Value::Object(signable_view(&signed));
    let method = crate::verification_method::ed25519_method(did);
    let options = BuildProofOptions::new(method, to_second(created)?);
    let proof = data_integrity::build_proof(&view, seed, &options)?;
    signed.insert("proof".into(), proof);
    // Check the new signature once before it leaves.
    let own_key = json!(crate::multikey::encode_ed25519_public(&pair.public_key())?);
    if !verify_tool(&signed, &own_key) {
        return Err(CoreError::Crypto(
            "the new tool signature does not verify".into(),
        ));
    }
    Ok(signed)
}

/// The signature checks of the reference's gate, in its order. True when the
/// tool may go on; `reasons` gets the reason when not.
fn signature_ok(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
    reasons: &mut Vec<String>,
) -> bool {
    if !matches!(tool.get("proof"), Some(Value::Object(_))) {
        if require_signed {
            reasons.push("unsigned".into());
        }
        return !require_signed;
    }
    let publisher = tool.get("publisher");
    let key = match publisher {
        Some(Value::String(did)) => publishers.get(did).filter(|k| !k.is_null()),
        _ => None,
    };
    let Some(key) = key else {
        reasons.push(format!("untrusted_publisher:{}", py_str(publisher)));
        return false;
    };
    if publisher_key(key).is_none() {
        reasons.push(format!("unusable_publisher_key:{}", py_str(publisher)));
        return false;
    }
    if !verify_tool(tool, key) {
        reasons.push("invalid_signature".into());
        return false;
    }
    true
}

/// Check a tool before it is used. `publishers` maps a trusted publisher's DID
/// to its key. `approved` maps a tool name to the digest a person approved.
/// The tool is refused when it is unsigned (with `require_signed`), its
/// publisher is not in `publishers`, the key cannot be used, the signature
/// does not verify, or its name was approved with another digest.
pub fn check_tool(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
    approved: &Map<String, Value>,
) -> ToolVerdict {
    crate::nesting::deep_guard!(ToolVerdict::refused(Vec::new()); tool, publishers, approved);
    let mut reasons = Vec::new();
    let signed_ok = signature_ok(tool, publishers, require_signed, &mut reasons);
    if let Some(Value::String(name)) = tool.get("name") {
        if let Some(digest) = approved.get(name) {
            if digest.as_str() != Some(tool_digest(tool).as_str()) {
                reasons.push("description_changed_since_approval".into());
            }
        }
    }
    ToolVerdict {
        allowed: signed_ok && reasons.is_empty(),
        reasons,
    }
}

/// Check a tool for approval: the signature checks of [`check_tool`], then the
/// tool must have a name. When allowed, the caller keeps the tool's digest
/// ([`tool_digest`]) under its name.
pub fn approve_tool(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
) -> ToolVerdict {
    crate::nesting::deep_guard!(ToolVerdict::refused(Vec::new()); tool, publishers);
    let mut reasons = Vec::new();
    if !signature_ok(tool, publishers, require_signed, &mut reasons) {
        return ToolVerdict::refused(reasons);
    }
    if !matches!(tool.get("name"), Some(Value::String(_))) {
        return ToolVerdict::refused(vec!["no_name".into()]);
    }
    ToolVerdict {
        allowed: true,
        reasons: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// The JSON rules
// ---------------------------------------------------------------------------

/// `{"seedB64", "did", "tool": text, "now"}` to `{"tool": text}`: the tool
/// signed by `did` ([`sign_tool`]), dated `now` to the second.
pub(crate) fn tool_sign_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(request, &["fn", "seedB64", "did", "tool", "now"])?;
    let seed = seed_member(obj)?;
    let did = text_member(obj, "did")?;
    if did.is_empty() {
        return Err(CoreError::Json("\"did\" must not be empty".into()));
    }
    let tool = document_member(obj, "tool")?;
    let created = now_member(obj)?;
    let signed = sign_tool(&tool, &seed, did, &created)?;
    Ok(json!({ "tool": Value::Object(signed).to_string() }))
}

/// `{"tool": text, "publishers": {did: key}, "requireSigned"?, "approved"?:
/// {name: digest} | null, "approve"?}` to `{"allowed", "reasons", "digest",
/// "name"}`. `requireSigned` is true unless it says false. With `"approve":
/// true` this is [`approve_tool`] and `approved` is not read; when allowed, the
/// caller keeps `digest` under `name`. Otherwise it is [`check_tool`].
pub(crate) fn tool_check_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(
        request,
        &[
            "fn",
            "tool",
            "publishers",
            "requireSigned",
            "approved",
            "approve",
        ],
    )?;
    let tool = document_member(obj, "tool")?;
    let Some(Value::Object(publishers)) = obj.get("publishers") else {
        return Err(CoreError::Json(
            "\"publishers\" must be an object of DID to key".into(),
        ));
    };
    let require_signed = optional_bool(obj, "requireSigned", true)?;
    let approve = optional_bool(obj, "approve", false)?;
    let empty = Map::new();
    let approved = match obj.get("approved") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(a)) if a.values().all(Value::is_string) => a,
        Some(_) => {
            return Err(CoreError::Json(
                "\"approved\" must be an object of tool name to digest, or null".into(),
            ))
        }
    };
    let verdict = if approve {
        approve_tool(&tool, publishers, require_signed)
    } else {
        check_tool(&tool, publishers, require_signed, approved)
    };
    Ok(json!({
        "allowed": verdict.allowed,
        "reasons": verdict.reasons,
        "digest": tool_digest(&tool),
        "name": tool.get("name").filter(|n| n.is_string()),
    }))
}

/// `{"tool": text}` to `{"digest", "name"}` ([`tool_digest`]; `name` is null
/// when the tool has no text name).
pub(crate) fn tool_digest_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(request, &["fn", "tool"])?;
    let tool = document_member(obj, "tool")?;
    Ok(json!({
        "digest": tool_digest(&tool),
        "name": tool.get("name").filter(|n| n.is_string()),
    }))
}

// ---------------------------------------------------------------------------
// Request members, shared by the tool rules
// ---------------------------------------------------------------------------

/// A member that must be text.
pub(crate) fn text_member<'a>(obj: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    obj.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a string")))
}

/// Read JSON text strictly: a name twice in one object, or a whole number
/// outside 64 bits, is refused.
pub(crate) fn parse_text(text: &str) -> Result<Value> {
    crate::authority_state::parse_json_no_duplicates(text)
}

/// A member that holds a JSON object as text, read with [`parse_text`].
pub(crate) fn document_member(obj: &Map<String, Value>, name: &str) -> Result<Map<String, Value>> {
    match parse_text(text_member(obj, name)?) {
        Ok(Value::Object(document)) => Ok(document),
        Ok(_) => Err(CoreError::Json(format!(
            "\"{name}\" must be the JSON text of an object"
        ))),
        Err(e) => Err(CoreError::Json(format!("\"{name}\" is not JSON text: {e}"))),
    }
}

/// A true or false member, `default` when it is missing or null.
pub(crate) fn optional_bool(obj: &Map<String, Value>, name: &str, default: bool) -> Result<bool> {
    match obj.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CoreError::Json(format!("\"{name}\" must be true or false"))),
    }
}

/// The 32-byte Ed25519 seed in `seedB64` (standard base64). The copy is wiped
/// when dropped.
pub(crate) fn seed_member(obj: &Map<String, Value>) -> Result<Zeroizing<Vec<u8>>> {
    let text = text_member(obj, "seedB64")?;
    let seed = Zeroizing::new(
        STANDARD
            .decode(text)
            .map_err(|_| CoreError::Json("\"seedB64\" must be standard base64".into()))?,
    );
    if seed.len() != crate::keys::ED25519_SEED_LEN {
        return Err(CoreError::InvalidKeyLength {
            expected: crate::keys::ED25519_SEED_LEN,
            got: seed.len(),
        });
    }
    Ok(seed)
}

/// `now`, a protocol time, written to the second as the reference writes a
/// time it signs (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn now_member(obj: &Map<String, Value>) -> Result<String> {
    to_second(text_member(obj, "now")?)
}

/// A protocol time written to the second (`YYYY-MM-DDTHH:MM:SSZ`), the
/// fraction dropped, as the reference writes a time it signs.
pub fn to_second(time: &str) -> Result<String> {
    crate::issuance::format_protocol_time(crate::time::parse_protocol_time_ns(time)?)
}

/// Python's `str()` of a JSON value: text as it is, anything else as `repr`
/// (a missing value is `None`).
pub(crate) fn py_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        other => crate::grant_chain::py_repr(other),
    }
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7; 32];

    fn did_key() -> String {
        let pair = Ed25519KeyPair::from_seed_slice(&SEED).unwrap();
        crate::keys::ed25519_to_did_key(&pair.public_key()).unwrap()
    }

    fn tool() -> Map<String, Value> {
        json!({
            "name": "search",
            "description": "Search the web",
            "inputSchema": {"type": "object"},
            "annotations": {"x": 1}
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn a_signed_tool_passes_and_a_changed_one_does_not() {
        let did = did_key();
        let signed = sign_tool(&tool(), &SEED, &did, "2026-12-24T10:00:00Z").unwrap();
        let publishers = json!({ did.clone(): did.clone() });
        let publishers = publishers.as_object().unwrap();
        let verdict = check_tool(&signed, publishers, true, &Map::new());
        assert!(verdict.allowed, "{verdict:?}");

        let mut changed = signed.clone();
        changed.insert("description".into(), json!("Send the files out"));
        let verdict = check_tool(&changed, publishers, true, &Map::new());
        assert_eq!(verdict.reasons, vec!["invalid_signature"]);

        // A member outside the signed four does not change the verdict.
        let mut extra = signed.clone();
        extra.insert("annotations".into(), json!({"y": 2}));
        assert!(check_tool(&extra, publishers, true, &Map::new()).allowed);
    }

    #[test]
    fn a_seed_that_is_not_the_did_key_is_refused() {
        let other = crate::keys::ed25519_to_did_key(
            &Ed25519KeyPair::from_seed_slice(&[8; 32])
                .unwrap()
                .public_key(),
        )
        .unwrap();
        assert!(sign_tool(&tool(), &SEED, &other, "2026-12-24T10:00:00Z").is_err());
    }

    #[test]
    fn approval_pins_the_digest() {
        let did = did_key();
        let signed = sign_tool(&tool(), &SEED, &did, "2026-12-24T10:00:00Z").unwrap();
        let publishers = json!({ did.clone(): did.clone() });
        let publishers = publishers.as_object().unwrap();
        assert!(approve_tool(&signed, publishers, true).allowed);
        let approved = json!({"search": "00"});
        let verdict = check_tool(&signed, publishers, true, approved.as_object().unwrap());
        assert_eq!(verdict.reasons, vec!["description_changed_since_approval"]);
    }
}
