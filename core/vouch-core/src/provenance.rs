//! Which model and which context made an output.
//!
//! An agent signs a statement (an `InferenceProvenanceCredential`) that ties
//! its output to a fingerprint of the model's weights and to one digest over
//! the context it read. A checker can later hash the same context again, or
//! run the model again, and see whether it still fits. The reference is
//! `vouch/profiles/media/provenance.py`.
//!
//! Requests:
//!
//! ```text
//! outputDigest     {"output": text | object} or {"outputB64"}                    -> {"digest"}
//! contextRoot      {"chunks": [text | object]} or {"chunksB64": [...]}           -> {"root"}
//! provenanceSign   {"seedB64", "did"?, "output" | "outputB64", "includeOutput"?,
//!                   "modelWeightsHash"?, "chunks"? | "chunksB64"? | "contextRoot"?,
//!                   "sampler"?, "runtimeAttestation"?, "id"?, "validFrom"?, "now"} -> {"credential": text}
//! provenanceVerify {"credential": text, "publicKey", "chunks"? | "chunksB64"?}    -> {"valid", "reason", "subject"}
//! replayCheck      {"credential": text, "publicKey", "output"? | "outputB64"?,
//!                   "modelWeightsHash"?}                                          -> {"valid", "reason", "subject"}
//! ```
//!
//! A text output is its UTF-8 bytes, an object its JCS form, and bytes are
//! given in base64. `publicKey` is a did:key, a Multikey or a JWK (object or
//! text). The two checks look at the signature first: `subject` is there only
//! when the statement is signed by the key given and that key is the issuer's.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::keys::Ed25519KeyPair;
use crate::rule_request::object;

const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";
const PROVENANCE_TYPE: &str = "InferenceProvenanceCredential";
const DIGEST_ALGORITHM: &str = "sha-256-jcs";

/// The reasons a check gives, the reference's words.
const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_MISSING_BINDING: &str = "missing_binding";
const REASON_CONTEXT_ROOT_MISMATCH: &str = "context_root_mismatch";
const REASON_OUTPUT_MISMATCH: &str = "output_mismatch";
const REASON_WEIGHTS_MISMATCH: &str = "weights_mismatch";

// ---------------------------------------------------------------------------
// Small readers, shared with the attribution rules
// ---------------------------------------------------------------------------

pub(crate) fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(CoreError::Json(message.into()))
}

/// A member that must be text.
pub(crate) fn text<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    match request.get(name) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => refuse(format!("\"{name}\" must be text")),
        None => refuse(format!("\"{name}\" is missing")),
    }
}

/// A member that may be left out or null; else it must be text.
pub(crate) fn optional_text<'a>(
    request: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => refuse(format!("\"{name}\" must be text or null")),
    }
}

/// A member that may be left out or null; else it must be true or false.
pub(crate) fn optional_bool(request: &Map<String, Value>, name: &str) -> Result<Option<bool>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => refuse(format!("\"{name}\" must be true or false")),
    }
}

/// `now`, a whole second in UTC written `YYYY-MM-DDTHH:MM:SSZ`, the form the
/// reference writes its times in.
pub(crate) fn whole_second(request: &Map<String, Value>, name: &str) -> Result<String> {
    let given = text(request, name)?;
    let back = crate::time::iso_to_epoch_seconds(given)
        .ok()
        .map(crate::time::epoch_seconds_to_iso);
    if back.as_deref() != Some(given) {
        return refuse(format!(
            "\"{name}\" must be a whole second in UTC, such as 2026-12-24T10:00:00Z"
        ));
    }
    Ok(given.to_string())
}

/// The key pair from a 32-byte seed in standard base64. The decoded seed is
/// wiped when it is no longer needed.
pub(crate) fn key_pair(request: &Map<String, Value>, name: &str) -> Result<Ed25519KeyPair> {
    let seed = Zeroizing::new(
        STANDARD
            .decode(text(request, name)?)
            .map_err(|_| CoreError::Json(format!("\"{name}\" must be standard base64")))?,
    );
    if seed.len() != crate::keys::ED25519_SEED_LEN {
        return refuse(format!("\"{name}\" must be a 32-byte Ed25519 seed"));
    }
    Ed25519KeyPair::from_seed_slice(&seed)
}

/// A strict Ed25519 public key from a did:key, a Multikey, or a JWK as an
/// object or its JSON text. None for anything else, a weak key included.
pub(crate) fn public_key(given: &Value) -> Option<[u8; 32]> {
    crate::nesting::deep_guard!(None; given);
    let raw = match given {
        Value::String(s) if s.starts_with("did:key:") => {
            let value = s["did:key:".len()..].split('#').next().unwrap_or("");
            let decoded = crate::multikey::decode(value).ok()?;
            (decoded.algorithm == "Ed25519").then_some(decoded.raw_key)?
        }
        other => match crate::decision::key_entry_from_json(other) {
            crate::decision::KeyEntry::Ed25519(raw) => raw,
            _ => return None,
        },
    };
    if crate::proof_json::ed25519_public_key_problem(&raw).is_some() {
        return None;
    }
    raw.try_into().ok()
}

/// A signed document handed over as JSON text, read strictly (a name twice
/// in one object is refused).
pub(crate) fn document(text: &str) -> Result<Value> {
    crate::authority_state::parse_json_no_duplicates(text)
}

/// A document as the text that crosses back to the host.
pub(crate) fn document_text(value: &Value) -> Result<String> {
    serde_json::to_string(value).map_err(|e| CoreError::Json(e.to_string()))
}

/// Multibase base64url (no padding), the form the reference writes digests in.
fn multibase(bytes: &[u8]) -> String {
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

// ---------------------------------------------------------------------------
// Outputs and context
// ---------------------------------------------------------------------------

/// The bytes a value is hashed as: text as UTF-8, an object as JCS. Bytes
/// come as base64 in the `B64` member. Anything else is refused, as the
/// reference refuses it.
fn value_bytes(value: &Value, what: &str) -> Result<Vec<u8>> {
    match value {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        Value::Object(_) => Ok(crate::jcs::canonicalize(value)),
        _ => refuse(format!("{what} must be text or an object")),
    }
}

fn b64_bytes(value: &Value, what: &str) -> Result<Vec<u8>> {
    value
        .as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| CoreError::Json(format!("{what} must be standard base64")))
}

/// The output of a request: `output` (text or object) or `outputB64`, never
/// both. None when neither is there. The flag says whether it came as bytes.
fn output_bytes(request: &Map<String, Value>) -> Result<Option<(Vec<u8>, bool)>> {
    let plain = request.get("output").filter(|v| !v.is_null());
    let raw = request.get("outputB64").filter(|v| !v.is_null());
    match (plain, raw) {
        (Some(_), Some(_)) => refuse("give \"output\" or \"outputB64\", not both"),
        (Some(v), None) => Ok(Some((value_bytes(v, "\"output\"")?, false))),
        (None, Some(v)) => Ok(Some((b64_bytes(v, "\"outputB64\"")?, true))),
        (None, None) => Ok(None),
    }
}

/// The context of a request: `chunks` (text or objects) or `chunksB64`,
/// never both. None when neither is there.
fn chunk_bytes(request: &Map<String, Value>) -> Result<Option<Vec<Vec<u8>>>> {
    let plain = request.get("chunks").filter(|v| !v.is_null());
    let raw = request.get("chunksB64").filter(|v| !v.is_null());
    let (list, bytes) = match (plain, raw) {
        (Some(_), Some(_)) => return refuse("give \"chunks\" or \"chunksB64\", not both"),
        (Some(v), None) => (v, false),
        (None, Some(v)) => (v, true),
        (None, None) => return Ok(None),
    };
    let Value::Array(items) = list else {
        return refuse("the context chunks must be a list");
    };
    items
        .iter()
        .map(|item| {
            if bytes {
                b64_bytes(item, "each of \"chunksB64\"")
            } else {
                value_bytes(item, "each context chunk")
            }
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

/// The multibase SHA-256 of an output.
fn output_digest(bytes: &[u8]) -> String {
    multibase(&Sha256::digest(bytes))
}

/// The multibase root of the hash tree over the context chunks, in order.
/// At least one chunk is needed.
fn context_root(chunks: &[Vec<u8>]) -> Result<String> {
    if chunks.is_empty() {
        return refuse("the context root needs at least one chunk");
    }
    let _ = crate::merkle::hash_leaf;
    crate::rule_request::not_built("contextRoot")
}

/// The digest of an output (also of model weights).
pub(crate) fn output_digest_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(request, &["fn", "output", "outputB64"])?;
    let (bytes, _) = output_bytes(request)?
        .ok_or_else(|| CoreError::Json("give \"output\" or \"outputB64\"".into()))?;
    Ok(json!({ "digest": output_digest(&bytes) }))
}

/// One digest over every piece of context.
pub(crate) fn context_root_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(request, &["fn", "chunks", "chunksB64"])?;
    let chunks = chunk_bytes(request)?
        .ok_or_else(|| CoreError::Json("give \"chunks\" or \"chunksB64\"".into()))?;
    Ok(json!({ "root": context_root(&chunks)? }))
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// A non-empty text member, when it is there.
fn optional_binding<'a>(request: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match optional_text(request, name)? {
        Some("") => refuse(format!("\"{name}\" must not be empty")),
        other => Ok(other),
    }
}

/// An object member, when it is there. An empty object counts as left out,
/// as in the reference.
fn optional_object<'a>(
    request: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(o)) if o.is_empty() => Ok(None),
        Some(Value::Object(o)) => Ok(Some(o)),
        Some(_) => refuse(format!("\"{name}\" must be an object")),
    }
}

/// A signed statement of model, context and output.
pub(crate) fn provenance_sign_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "seedB64",
            "did",
            "output",
            "outputB64",
            "includeOutput",
            "modelWeightsHash",
            "chunks",
            "chunksB64",
            "contextRoot",
            "sampler",
            "runtimeAttestation",
            "id",
            "validFrom",
            "now",
        ],
    )?;
    let now = whole_second(request, "now")?;
    let valid_from = match request.get("validFrom") {
        None | Some(Value::Null) => now.clone(),
        Some(_) => whole_second(request, "validFrom")?,
    };
    let pair = key_pair(request, "seedB64")?;
    let own = pair.did_key();
    let did = match optional_text(request, "did")? {
        None => own,
        Some(d) if d.starts_with("did:key:") => {
            if d != own {
                return refuse("\"did\" is a did:key of another key than the seed's");
            }
            own
        }
        Some(d) if d.starts_with("did:") && d.len() > 4 && !d.contains('#') => d.to_string(),
        Some(_) => return refuse("\"did\" must be a DID"),
    };
    let (output, as_bytes) = output_bytes(request)?
        .ok_or_else(|| CoreError::Json("give \"output\" or \"outputB64\"".into()))?;
    let include_output = optional_bool(request, "includeOutput")?.unwrap_or(true);
    if include_output && as_bytes {
        return refuse(
            "an output given as bytes cannot go inside the credential: set \"includeOutput\" to false",
        );
    }

    let given_root = optional_binding(request, "contextRoot")?;
    let chunks = chunk_bytes(request)?;
    let root = match (chunks, given_root) {
        (Some(_), Some(_)) => {
            return refuse("give the context as chunks or as \"contextRoot\", not both")
        }
        (Some(chunks), None) => Some(context_root(&chunks)?),
        (None, given) => given.map(str::to_string),
    };
    let weights = optional_binding(request, "modelWeightsHash")?;
    if weights.is_none() && root.is_none() {
        return refuse("give \"modelWeightsHash\", the context, or both");
    }

    let mut provenance = Map::new();
    if let Some(w) = weights {
        provenance.insert("modelWeightsHash".into(), json!(w));
    }
    if let Some(r) = root {
        provenance.insert(
            "contextRoot".into(),
            json!({"algorithm": "merkle-sha-256", "root": r}),
        );
    }
    if let Some(s) = optional_object(request, "sampler")? {
        provenance.insert("sampler".into(), Value::Object(s.clone()));
    }
    if let Some(r) = optional_object(request, "runtimeAttestation")? {
        provenance.insert("runtimeAttestation".into(), Value::Object(r.clone()));
    }

    let mut subject = Map::new();
    subject.insert(
        "outputDigest".into(),
        json!({"algorithm": DIGEST_ALGORITHM, "digest": output_digest(&output)}),
    );
    subject.insert("provenance".into(), Value::Object(provenance));
    if include_output {
        subject.insert("output".into(), request["output"].clone());
    }

    let id = match optional_text(request, "id")? {
        Some("") => return refuse("\"id\" must not be empty"),
        Some(id) => id.to_string(),
        None => crate::issuance::new_credential_id()?,
    };
    let mut credential = Map::new();
    credential.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    credential.insert(
        "type".into(),
        json!(["VerifiableCredential", PROVENANCE_TYPE]),
    );
    credential.insert("id".into(), json!(id));
    credential.insert("issuer".into(), json!(did));
    credential.insert("validFrom".into(), json!(valid_from));
    credential.insert("credentialSubject".into(), Value::Object(subject));
    let credential = Value::Object(credential);

    let options = crate::data_integrity::BuildProofOptions::new(
        crate::verification_method::ed25519_method(&did),
        now,
    );
    let signed = crate::data_integrity::sign(&credential, &pair.seed()[..], &options)?;
    Ok(json!({ "credential": document_text(&signed)? }))
}

// ---------------------------------------------------------------------------
// Checking
// ---------------------------------------------------------------------------

/// Non-empty text, else None.
fn non_empty(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// The subject of a statement that is signed by `key`, names a key of its
/// issuer, and has the shape the reference asks for. None for anything else.
fn verified_subject(credential: &Value, key: &[u8; 32]) -> Option<Map<String, Value>> {
    let credential_map = credential.as_object()?;
    let named = match credential_map.get("type") {
        Some(Value::String(t)) => t == PROVENANCE_TYPE,
        Some(Value::Array(types)) => types.iter().any(|t| t == PROVENANCE_TYPE),
        _ => false,
    };
    if !named {
        return None;
    }
    let issuer = match credential_map.get("issuer") {
        Some(Value::Object(o)) => o.get("id"),
        other => other,
    }
    .and_then(Value::as_str)
    .filter(|i| i.starts_with("did:") && i.len() > 4)?;
    let proof = credential_map.get("proof").and_then(Value::as_object)?;
    if !crate::verification_method::proof_method_names(proof, issuer) {
        return None;
    }
    if issuer.starts_with("did:key:") {
        let embedded = crate::keys::did_key_to_ed25519(issuer).ok()?;
        if embedded[..] != key[..] {
            return None;
        }
    }
    if !crate::proof_json::verify_eddsa(credential, key).unwrap_or(false) {
        return None;
    }

    let subject = match credential_map.get("credentialSubject") {
        Some(Value::Object(o)) => o.clone(),
        _ => Map::new(),
    };
    non_empty(subject.get("outputDigest").and_then(|d| d.get("digest")))?;
    let provenance = subject.get("provenance").and_then(Value::as_object);
    let mut bindings = 0;
    if let Some(weights) = provenance.and_then(|p| p.get("modelWeightsHash")) {
        if !weights.is_null() {
            non_empty(Some(weights))?;
            bindings += 1;
        }
    }
    if let Some(root) = provenance.and_then(|p| p.get("contextRoot")) {
        if !root.is_null() {
            non_empty(root.get("root"))?;
            bindings += 1;
        }
    }
    (bindings > 0).then_some(subject)
}

/// The statement and the key of a check request, and the subject when the
/// statement verifies.
fn checked(request: &Map<String, Value>) -> Result<Option<Map<String, Value>>> {
    let credential = text(request, "credential")?;
    let key = request
        .get("publicKey")
        .ok_or_else(|| CoreError::Json("\"publicKey\" is missing".into()))?;
    let Some(key) = public_key(key) else {
        return Ok(None);
    };
    let Ok(credential) = document(credential) else {
        return Ok(None);
    };
    Ok(verified_subject(&credential, &key))
}

fn answer(subject: Option<Map<String, Value>>, reason: Option<&str>) -> Value {
    match subject {
        None => json!({"valid": false, "reason": REASON_INVALID_PROOF, "subject": null}),
        Some(s) => json!({"valid": reason.is_none(), "reason": reason, "subject": s}),
    }
}

/// Whether a statement is signed, and, when context is given, whether it
/// hashes to the root the statement holds.
pub(crate) fn provenance_verify_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &["fn", "credential", "publicKey", "chunks", "chunksB64"],
    )?;
    let chunks = chunk_bytes(request)?;
    let Some(subject) = checked(request)? else {
        return Ok(answer(None, None));
    };
    let mut reason = None;
    if let Some(chunks) = chunks {
        let committed = non_empty(
            subject
                .get("provenance")
                .and_then(|p| p.get("contextRoot"))
                .and_then(|r| r.get("root")),
        );
        reason = match committed {
            None => Some(REASON_MISSING_BINDING),
            // No context at all cannot fit a root.
            Some(_) if chunks.is_empty() => Some(REASON_CONTEXT_ROOT_MISMATCH),
            Some(committed) if context_root(&chunks)? != committed => {
                Some(REASON_CONTEXT_ROOT_MISMATCH)
            }
            Some(_) => None,
        };
    }
    Ok(answer(Some(subject), reason))
}

/// Whether a run made again fits a signed statement: the output it gave, the
/// weights it used, or both.
pub(crate) fn replay_check_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "credential",
            "publicKey",
            "output",
            "outputB64",
            "modelWeightsHash",
        ],
    )?;
    let output = output_bytes(request)?;
    let weights = optional_text(request, "modelWeightsHash")?;
    if output.is_none() && weights.is_none() {
        return refuse("give the output made again, \"modelWeightsHash\", or both");
    }
    let Some(subject) = checked(request)? else {
        return Ok(answer(None, None));
    };
    let mut reason = None;
    if let Some((bytes, _)) = output {
        let committed = subject.get("outputDigest").and_then(|d| d.get("digest"));
        if committed.and_then(Value::as_str) != Some(output_digest(&bytes).as_str()) {
            reason = Some(REASON_OUTPUT_MISMATCH);
        }
    }
    if reason.is_none() {
        if let Some(weights) = weights {
            let committed = subject
                .get("provenance")
                .and_then(|p| p.get("modelWeightsHash"));
            if committed.and_then(Value::as_str) != Some(weights) {
                reason = Some(REASON_WEIGHTS_MISMATCH);
            }
        }
    }
    Ok(answer(Some(subject), reason))
}
