//! Who wrote which line: the person or the AI.
//!
//! When an AI assistant and a person both edit a file, git gives every line
//! to the person who commits. Here each edit the AI assistant makes is signed
//! with the AI assistant's own session key, and the person signs the list of who
//! wrote which lines when they commit. The reference is
//! `vouch/profiles/media/attribution.py`.
//!
//! Requests:
//!
//! ```text
//! attributionObserve  {"seedB64", "state": text | null, "path", "content", "now"}  -> {"changed", "state": text}
//! attributionRecord   {"seedB64", "state": text | null, "path", "before"?, "after",
//!                      "model"?, "now"}                                            -> {"attestation": text, "state": text}
//! attributionFinalize {"state": text | null, "aiKey", "files": {path: text}, "commit"?,
//!                      "humanDid"?, "humanSeedB64", "model"?, "now"}             -> {"manifest": text}
//! attributionVerify   {"manifest": text, "humanKey", "aiKey"?, "files": {path: text} | null,
//!                      "trustManifestAiKey"?}                    -> {"valid", "reasons", "filesCompared"}
//! attributionBlame    the same as attributionVerify, and "path"?  -> {"valid", "reasons", "filesCompared", "lines", "summary"}
//! ```
//!
//! `seedB64` is the AI session's seed. Only the edit hook holds it: the
//! person's `attributionFinalize` never asks for it. It asks for the AI
//! session's public key, `aiKey`, which the host reads from its key store
//! outside the repository, even when the state is null. `files` must always
//! be given to a check: the files to compare, or null to check the
//! signatures and the shape only. The state is text the
//! host keeps and hands back. It is signed with the AI session's key and
//! checked every time, so a state changed by hand is refused. Keys to check
//! with (`humanKey`, `aiKey`) are a did:key, a Multikey or a JWK.
//!
//! What a manifest cannot show: the person signs it, so the person can leave
//! the AI's attestation out and call every line their own. Compare it with
//! the hook's own record of the attestations it signed.

use serde_json::{json, Map, Value};
use std::collections::HashMap;

use crate::error::{CoreError, Result};
use crate::keys::Ed25519KeyPair;
use crate::line_diff::{opcodes, Op};
use crate::pq::MlDsaKeyPair;
use crate::provenance::{
    document, document_text, key_pair, optional_bool, optional_text, refuse, whole_second,
};
use crate::rule_request::object;
use crate::rule_text::{public_key, public_key_member, text_member};
use crate::signed_record::{signature_problem, ProofProblem, ProofRule, SecondProof};

const CONTEXT: &str = "https://vouch-protocol.com/attribution/v1";
const MANIFEST_TYPE: &str = "VouchAttributionManifest";
const ATTESTATION_TYPE: &str = "VouchAuthorshipAttestation";
const STATE_TYPE: &str = "VouchAttributionState";

const SOURCE_AI: &str = "ai-assistant";
const SOURCE_HUMAN: &str = "human";
const SOURCE_PREEXISTING: &str = "preexisting";
/// The most lines a manifest may give one file, as in the reference.
const MAX_LINES: u64 = 1_000_000;
/// `MAX_LINES` as the reference writes it in its reasons.
const MAX_LINES_SHOWN: &str = "1,000,000";

// ---------------------------------------------------------------------------
// Lines and tags
// ---------------------------------------------------------------------------

/// Who wrote a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Ai,
    Human,
    Preexisting,
}

impl Source {
    fn word(self) -> &'static str {
        match self {
            Source::Ai => SOURCE_AI,
            Source::Human => SOURCE_HUMAN,
            Source::Preexisting => SOURCE_PREEXISTING,
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        match word {
            SOURCE_AI => Some(Source::Ai),
            SOURCE_HUMAN => Some(Source::Human),
            SOURCE_PREEXISTING => Some(Source::Preexisting),
            _ => None,
        }
    }
}

/// The writer of one line, and the model when the AI wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tag {
    source: Source,
    model: Option<String>,
}

impl Tag {
    fn of(source: Source) -> Self {
        Tag {
            source,
            model: None,
        }
    }

    fn to_value(&self) -> Value {
        json!({"source": self.source.word(), "model": self.model})
    }

    fn from_value(value: &Value) -> Option<Self> {
        let tag = value.as_object()?;
        if tag.keys().any(|k| k != "source" && k != "model") {
            return None;
        }
        let source = Source::from_word(tag.get("source")?.as_str()?)?;
        let model = model_of(tag.get("model"))?;
        Some(Tag { source, model })
    }
}

/// A model name: text, or none at all. Anything else is None (refused).
fn model_of(value: Option<&Value>) -> Option<Option<String>> {
    match value {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some(Some(s.clone())),
        Some(_) => None,
    }
}

/// The lines of a text: split at each newline, and one empty last piece
/// dropped, so a file that ends in a newline has no extra blank line.
fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    lines
}

fn sha256_hex(text: &str) -> String {
    crate::rule_text::sha256_hex(text.as_bytes())
}

fn line_digests(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| sha256_hex(line)).collect()
}

/// The writers of `after`, line by line. Lines that are the same as in
/// `before` keep their writer from `prior`. New and changed lines get
/// `new_tag`, or the person's tag when there is none. When `prior` does not
/// fit `before`, every line of `before` counts as there from the start.
fn retag(before: &str, after: &str, prior: &[Tag], new_tag: Option<&Tag>) -> Vec<Tag> {
    let before_lines = split_lines(before);
    let after_lines = split_lines(after);
    let fresh;
    let prior = if prior.len() == before_lines.len() {
        prior
    } else {
        fresh = vec![Tag::of(Source::Preexisting); before_lines.len()];
        &fresh[..]
    };
    let human = Tag::of(Source::Human);
    let changed = new_tag.unwrap_or(&human);
    let mut result = Vec::with_capacity(after_lines.len());
    for step in opcodes(&before_lines, &after_lines) {
        match step.op {
            Op::Equal => result.extend_from_slice(&prior[step.i1..step.i2]),
            Op::Insert | Op::Replace => {
                result.extend((step.j1..step.j2).map(|_| changed.clone()));
            }
            Op::Delete => {}
        }
    }
    result
}

/// The 1-based, inclusive line ranges whose writer is `source`.
fn ranges_for(tags: &[Tag], source: Source) -> Vec<[usize; 2]> {
    let mut ranges = Vec::new();
    let mut start = None;
    for (index, tag) in tags.iter().enumerate() {
        let line = index + 1;
        if tag.source == source {
            start.get_or_insert(line);
        } else if let Some(s) = start.take() {
            ranges.push([s, line - 1]);
        }
    }
    if let Some(s) = start {
        ranges.push([s, tags.len()]);
    }
    ranges
}

// ---------------------------------------------------------------------------
// The state the hook keeps
// ---------------------------------------------------------------------------

/// What the hook knows about one file: its text at the last look, the writer
/// of each line, and the attestation of the AI's last edit.
#[derive(Debug, Clone)]
struct FileState {
    snapshot: String,
    authorship: Vec<Tag>,
    attestation: Option<Value>,
}

impl FileState {
    fn to_value(&self) -> Value {
        json!({
            "snapshot": self.snapshot,
            "authorship": self.authorship.iter().map(Tag::to_value).collect::<Vec<_>>(),
            "attestation": self.attestation,
        })
    }
}

/// The state, file by file, in the order the files were first seen.
type Files = Vec<(String, FileState)>;

fn file_mut<'a>(files: &'a mut Files, path: &str) -> Option<&'a mut FileState> {
    files.iter_mut().find(|(p, _)| p == path).map(|(_, f)| f)
}

const STATE_UNSIGNED: &str = "the state is not signed (it is from an older version, or was \
                              written by hand). Start a new session";
const STATE_CHANGED: &str = "the state was changed outside the AI assistant's edit channel: its \
                             AI-session signature does not verify";

/// Read a state text, check that `key` signed it for `session`, and take
/// out its files.
fn read_state(text: &str, key: &[u8; 32], session: &str) -> Result<Files> {
    let state = document(text).map_err(|_| CoreError::Json(STATE_UNSIGNED.into()))?;
    if state.get("type").and_then(Value::as_str) != Some(STATE_TYPE) {
        return refuse(STATE_UNSIGNED);
    }
    let signed = crate::proof_json::verify_eddsa(&state, key).unwrap_or(false);
    if !signed || state.get("session").and_then(Value::as_str) != Some(session) {
        return refuse(STATE_CHANGED);
    }
    let files = match state.get("files") {
        None => return Ok(Vec::new()),
        Some(Value::Object(files)) => files,
        Some(_) => return refuse("the state's files are not an object"),
    };
    let mut out = Vec::with_capacity(files.len());
    for (path, entry) in files {
        let broken = || CoreError::Json(format!("the state of {path} cannot be read"));
        let entry = entry.as_object().ok_or_else(broken)?;
        let snapshot = entry
            .get("snapshot")
            .and_then(Value::as_str)
            .ok_or_else(broken)?;
        let authorship = entry
            .get("authorship")
            .and_then(Value::as_array)
            .ok_or_else(broken)?
            .iter()
            .map(Tag::from_value)
            .collect::<Option<Vec<_>>>()
            .ok_or_else(broken)?;
        let attestation = match entry.get("attestation") {
            None | Some(Value::Null) => None,
            Some(a @ Value::Object(_)) => Some(a.clone()),
            Some(_) => return Err(broken()),
        };
        out.push((
            path.clone(),
            FileState {
                snapshot: snapshot.to_string(),
                authorship,
                attestation,
            },
        ));
    }
    Ok(out)
}

/// The signed state text for `files`.
fn write_state(files: &Files, pair: &Ed25519KeyPair, session: &str, now: &str) -> Result<String> {
    let files: Map<String, Value> = files
        .iter()
        .map(|(path, file)| (path.clone(), file.to_value()))
        .collect();
    let state = json!({
        "@context": CONTEXT,
        "type": STATE_TYPE,
        "session": session,
        "files": files,
    });
    // The state is this machine's own notes, read back with the same key, so
    // it carries one signature.
    document_text(&sign_as(
        &state,
        pair,
        None,
        &format!("{session}#attribution"),
        now,
    )?)
}

/// `document` signed with the pair's key, and with `mldsa` beside it. A
/// document with both proofs names the signer's keys as every record with
/// two proofs does. One with the Ed25519 proof alone names `method`.
fn sign_as(
    document: &Value,
    pair: &Ed25519KeyPair,
    mldsa: Option<&MlDsaKeyPair>,
    method: &str,
    now: &str,
) -> Result<Value> {
    // The copy of the seed is wiped when it goes.
    let seed = zeroize::Zeroizing::new(pair.seed());
    let both =
        crate::verification_method::ed25519_method(crate::verification_method::method_did(method));
    let method = if mldsa.is_some() { &both } else { method };
    crate::hybrid::sign_record(document, &seed[..], method, mldsa, now)
}

/// The AI session's key, its DID, and its state, from a request that holds
/// the session's seed.
fn hook_session(request: &Map<String, Value>) -> Result<(Ed25519KeyPair, String, Files)> {
    let pair = key_pair(request, "seedB64")?;
    let session = pair.did_key();
    let files = match optional_text(request, "state")? {
        Some(state) => read_state(state, &pair.public_key(), &session)?,
        None => Vec::new(),
    };
    Ok((pair, session, files))
}

fn file_path<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    match text_member(request, name)? {
        "" => refuse(format!("\"{name}\" must not be empty")),
        path => Ok(path),
    }
}

/// Take in a file as it stands, before the AI assistant runs a command. Lines
/// that changed since the last look are the person's. A file seen for the
/// first time counts as there from the start.
pub(crate) fn attribution_observe_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &["fn", "seedB64", "state", "path", "content", "now"],
    )?;
    let now = whole_second(request, "now")?;
    let path = file_path(request, "path")?;
    let content = text_member(request, "content")?;
    let (pair, session, mut files) = hook_session(request)?;
    match file_mut(&mut files, path) {
        None => files.push((
            path.to_string(),
            FileState {
                snapshot: content.to_string(),
                authorship: vec![Tag::of(Source::Preexisting); split_lines(content).len()],
                attestation: None,
            },
        )),
        Some(file) if file.snapshot == content => {
            return Ok(json!({"changed": false, "state": request["state"].clone()}));
        }
        Some(file) => {
            file.authorship = retag(&file.snapshot, content, &file.authorship, None);
            file.snapshot = content.to_string();
        }
    }
    let state = write_state(&files, &pair, &session, &now)?;
    Ok(json!({"changed": true, "state": state}))
}

/// The AI's signed note of an edit: which lines of the new text it wrote,
/// with the SHA-256 of each, so a list made later without the AI's key can
/// only give the AI lines it wrote. The note carries an Ed25519 proof made
/// with the session's seed. With its `mldsaSecretKey` and `mldsaPublicKey` it
/// carries an ML-DSA proof too.
pub(crate) fn attribution_record_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let given = request;
    let request = object(
        request,
        &[
            "fn",
            "seedB64",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
            "state",
            "path",
            "before",
            "after",
            "model",
            "now",
        ],
    )?;
    let mldsa = crate::hybrid::optional_record_signer(given, true)?;
    let now = whole_second(request, "now")?;
    let path = file_path(request, "path")?;
    let after = text_member(request, "after")?;
    let before = optional_text(request, "before")?;
    let model = optional_text(request, "model")?
        .filter(|m| !m.is_empty())
        .map(str::to_string);
    let (pair, session, mut files) = hook_session(request)?;

    let prior = file_mut(&mut files, path).map(|f| (f.snapshot.clone(), f.authorship.clone()));
    let before = match (before, &prior) {
        (Some(b), _) => b.to_string(),
        (None, Some((snapshot, _))) => snapshot.clone(),
        (None, None) => String::new(),
    };
    // Lines that changed since the last look, and not through the AI assistant,
    // are the person's.
    let interim = match prior {
        Some((snapshot, tags)) if snapshot != before => retag(&snapshot, &before, &tags, None),
        Some((_, tags)) => tags,
        None => vec![Tag::of(Source::Preexisting); split_lines(&before).len()],
    };
    let ai = Tag {
        source: Source::Ai,
        model: model.clone(),
    };
    let authorship = retag(&before, after, &interim, Some(&ai));

    let after_lines = split_lines(after);
    let ai_lines: Vec<&str> = after_lines
        .iter()
        .zip(&authorship)
        .filter(|(_, tag)| tag.source == Source::Ai)
        .map(|(line, _)| *line)
        .collect();
    let attestation = json!({
        "@context": CONTEXT,
        "type": ATTESTATION_TYPE,
        "session": session,
        "path": path,
        "model": model,
        "sha256": sha256_hex(after),
        "aiLines": ranges_for(&authorship, Source::Ai),
        "aiLineDigests": line_digests(&ai_lines),
        "recordedAt": now,
    });
    let attestation = sign_as(
        &attestation,
        &pair,
        mldsa.as_ref(),
        &format!("{session}#attribution"),
        &now,
    )?;
    let file = FileState {
        snapshot: after.to_string(),
        authorship,
        attestation: Some(attestation.clone()),
    };
    match file_mut(&mut files, path) {
        Some(slot) => *slot = file,
        None => files.push((path.to_string(), file)),
    }
    let state = write_state(&files, &pair, &session, &now)?;
    Ok(json!({"attestation": document_text(&attestation)?, "state": state}))
}

// ---------------------------------------------------------------------------
// The person's manifest
// ---------------------------------------------------------------------------

/// The public key of a did:key, as a JWK.
fn jwk_of(key: &[u8; 32]) -> Value {
    use base64::Engine;
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
    })
}

fn did_key_of(key: &[u8; 32]) -> Result<String> {
    crate::keys::ed25519_to_did_key(key)
}

/// One line range of a manifest, with the writer's DID.
fn regions(tags: &[Tag], human_did: &str, ai_did: &str) -> Vec<Map<String, Value>> {
    let mut out: Vec<Map<String, Value>> = Vec::new();
    let mut last: Option<&Tag> = None;
    for (index, tag) in tags.iter().enumerate() {
        let line = index + 1;
        if last == Some(tag) {
            if let Some(region) = out.last_mut() {
                region.insert("endLine".into(), json!(line));
            }
            continue;
        }
        let author = match tag.source {
            Source::Ai => Some(ai_did),
            Source::Human => Some(human_did),
            Source::Preexisting => None,
        };
        let mut region = Map::new();
        region.insert("startLine".into(), json!(line));
        region.insert("endLine".into(), json!(line));
        region.insert("source".into(), json!(tag.source.word()));
        region.insert("author".into(), json!(author));
        region.insert("model".into(), json!(tag.model));
        out.push(region);
        last = Some(tag);
    }
    out
}

/// A line range `[start, end]` of an attestation, 1-based and in order.
fn span(value: &Value) -> Option<(u64, u64)> {
    let pair = value.as_array().filter(|p| p.len() == 2)?;
    let (start, end) = (line_number(&pair[0])?, line_number(&pair[1])?);
    (start <= end).then_some((start, end))
}

/// The person's signed list of who wrote which lines, for a commit. The AI
/// session's private key is never asked for: the list carries the
/// attestations the hook signed.
///
/// It carries an Ed25519 proof made with `humanSeedB64`. With
/// `humanMldsaSecretKey` and `humanMldsaPublicKey` it carries an ML-DSA proof
/// too. `aiMldsaKey` is the AI session's ML-DSA key, which the list then names
/// beside its Ed25519 key.
pub(crate) fn attribution_finalize_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let given = request;
    let request = object(
        request,
        &[
            "fn",
            "state",
            "aiKey",
            "aiMldsaKey",
            "files",
            "commit",
            "humanDid",
            "humanSeedB64",
            "humanMldsaSecretKey",
            "humanMldsaPublicKey",
            "postQuantum",
            "model",
            "now",
        ],
    )?;
    let now = whole_second(request, "now")?;
    let commit = optional_text(request, "commit")?.unwrap_or("working-tree");
    let session_model = optional_text(request, "model")?;
    let human = key_pair(request, "humanSeedB64")?;
    let human_mldsa = crate::hybrid::optional_signer_keys(
        given,
        ["humanMldsaSecretKey", "humanMldsaPublicKey"],
        true,
    )?;
    crate::hybrid::mldsa_public_member(request.get("aiMldsaKey"), "aiMldsaKey")?;
    let human_did = match optional_text(request, "humanDid")? {
        None => human.did_key(),
        Some(d) if d.starts_with("did:key:") && d != human.did_key() => {
            return refuse("\"humanDid\" is a did:key of another key than the seed's");
        }
        Some(d) if is_did(d) && !d.contains('#') => d.to_string(),
        Some(_) => return refuse("\"humanDid\" must be a DID"),
    };
    let finals = match request.get("files") {
        Some(Value::Object(files)) => files,
        _ => return refuse("\"files\" must be an object of path and text"),
    };

    // The AI session's public key, which the host reads from its key store
    // outside the repository. The state is checked against it, so a state
    // signed by any other key is refused.
    let ai_key = match request.get("aiKey") {
        None | Some(Value::Null) => None,
        Some(given) => Some(
            public_key(given)
                .ok_or_else(|| CoreError::Json("\"aiKey\" is not an Ed25519 public key".into()))?,
        ),
    };
    let state_text = optional_text(request, "state")?;
    let ai_key = match (state_text, ai_key) {
        (_, Some(key)) => key,
        (Some(_), None) => {
            return refuse(
                "give the AI session's \"aiKey\" with the \"state\": the host reads it from \
                 its key store, outside the repository",
            )
        }
        (None, None) => return refuse("give the \"state\" and the AI session's \"aiKey\""),
    };
    let ai_did = did_key_of(&ai_key)?;
    let files = match state_text {
        Some(state) => read_state(state, &ai_key, &ai_did)?,
        None => Vec::new(),
    };

    let mut manifest_files = Vec::new();
    let mut attestations = Vec::new();
    for (path, final_text) in finals {
        if path.is_empty() {
            return refuse("a file in \"files\" has an empty path");
        }
        let final_text = final_text
            .as_str()
            .ok_or_else(|| CoreError::Json(format!("the text of {path} must be text")))?;
        let final_lines = split_lines(final_text);
        if final_lines.len() as u64 > MAX_LINES {
            return refuse(format!(
                "{path} has more than {MAX_LINES_SHOWN} lines, and a manifest describes at most \
                 that many"
            ));
        }
        let state = files.iter().find(|(p, _)| p == path).map(|(_, f)| f);
        let mut authorship = match state {
            None => vec![Tag::of(Source::Human); final_lines.len()],
            Some(file) => retag(&file.snapshot, final_text, &file.authorship, None),
        };
        if let Some(attested) = state.and_then(|f| f.attestation.as_ref()) {
            if attested.get("sha256").and_then(Value::as_str)
                == Some(sha256_hex(final_text).as_str())
            {
                // Exactly the text the AI attested, so its lines are the
                // AI's, also one changed and typed back since.
                let model = model_of(attested.get("model")).ok_or_else(|| {
                    CoreError::Json(format!("the attestation of {path} names no model"))
                })?;
                let spans = match attested.get("aiLines") {
                    None => Vec::new(),
                    Some(Value::Array(spans)) => spans.iter().collect(),
                    Some(_) => return refuse(format!("the attestation of {path} has no lines")),
                };
                for value in spans {
                    let (start, end) = span(value)
                        .filter(|(_, end)| *end as usize <= authorship.len())
                        .ok_or_else(|| {
                            CoreError::Json(format!("the attestation of {path} has a bad line"))
                        })?;
                    for tag in &mut authorship[start as usize - 1..end as usize] {
                        if tag.source != Source::Ai {
                            *tag = Tag {
                                source: Source::Ai,
                                model: model.clone(),
                            };
                        }
                    }
                }
            }
        }
        let mut file_regions = regions(&authorship, &human_did, &ai_did);
        let mut has_ai = false;
        for region in &mut file_regions {
            if region["source"] == SOURCE_AI {
                has_ai = true;
                let start = region["startLine"].as_u64().unwrap_or(1) as usize;
                let end = region["endLine"].as_u64().unwrap_or(0) as usize;
                region.insert(
                    "lineDigests".into(),
                    json!(line_digests(&final_lines[start - 1..end])),
                );
            }
        }
        if has_ai {
            if let Some(attested) = state.and_then(|f| f.attestation.as_ref()) {
                attestations.push(attested.clone());
            }
        }
        manifest_files.push(json!({
            "path": path,
            "sha256": sha256_hex(final_text),
            "lineCount": final_lines.len(),
            "regions": file_regions,
        }));
    }

    let mut manifest = json!({
        "@context": CONTEXT,
        "type": MANIFEST_TYPE,
        "commit": commit,
        "createdBy": human_did,
        "aiSession": {
            "did": ai_did,
            "model": session_model,
            "publicKeyJwk": jwk_of(&ai_key),
        },
        "files": manifest_files,
        "aiAttestations": attestations,
        "createdAt": now,
    });
    if let Some(key) = request.get("aiMldsaKey").filter(|k| !k.is_null()) {
        manifest["aiSession"][AI_MLDSA_MEMBER] = key.clone();
    }
    let signed = sign_as(
        &manifest,
        &human,
        human_mldsa.as_ref(),
        &format!("{human_did}#vouch"),
        &now,
    )?;
    Ok(json!({ "manifest": document_text(&signed)? }))
}

// ---------------------------------------------------------------------------
// Checking a manifest
// ---------------------------------------------------------------------------

/// A 1-based line number: a whole number of at least 1.
fn line_number(value: &Value) -> Option<u64> {
    value.as_u64().filter(|n| *n >= 1)
}

fn is_text(value: Option<&Value>) -> bool {
    value.and_then(Value::as_str).is_some_and(|s| !s.is_empty())
}

fn are_digests(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().all(|d| is_text(Some(d))))
}

use crate::rule_text::{is_did, is_sha256, py_str};

/// The name of a value's Python type.
fn py_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// A refusal of the core, in the words Python's proof check raises it with.
fn py_message(error: &CoreError) -> String {
    let text = error.to_string();
    if let Some(rest) = text.strip_prefix("crypto error: ") {
        return rest.to_string();
    }
    let mut message = text.as_str();
    for prefix in [
        "json error: ",
        "invalid did: ",
        "invalid multikey: ",
        "unknown multicodec prefix: ",
        "threshold signing error: ",
    ] {
        if let Some(rest) = message.strip_prefix(prefix) {
            message = rest;
            break;
        }
    }
    if message.starts_with("json: ") {
        format!("JCS: {message}")
    } else {
        message.to_string()
    }
}

/// Why `manifest` is not an attribution manifest anyone can check, or None
/// when its shape is right. The reference's words.
fn shape_problem(manifest: &Value) -> Option<String> {
    let Some(m) = manifest.as_object() else {
        return Some(format!(
            "this is not an attribution manifest (its type is not {MANIFEST_TYPE})"
        ));
    };
    if m.get("type").and_then(Value::as_str) != Some(MANIFEST_TYPE) {
        return Some(format!(
            "this is not an attribution manifest (its type is not {MANIFEST_TYPE})"
        ));
    }
    let created_by = m.get("createdBy").and_then(Value::as_str);
    if !created_by.is_some_and(is_did) {
        return Some("createdBy is not a DID".into());
    }
    if !matches!(
        m.get("aiSession"),
        None | Some(Value::Null | Value::Object(_))
    ) {
        return Some("aiSession is not an object".into());
    }
    match m.get("aiAttestations") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) if items.iter().all(Value::is_object) => {}
        Some(_) => return Some("aiAttestations is not a list of attestations".into()),
    }
    let Some(files) = m.get("files").and_then(Value::as_array) else {
        return Some("files is not a list".into());
    };
    for entry in files {
        let Some(entry) = entry.as_object().filter(|e| is_text(e.get("path"))) else {
            return Some("a file has no path".into());
        };
        let path = py_str(entry.get("path"));
        if !entry
            .get("sha256")
            .and_then(Value::as_str)
            .is_some_and(is_sha256)
        {
            return Some(format!(
                "{path}: the file has no sha256 (64 lower-case hex letters)"
            ));
        }
        let mut last = MAX_LINES;
        if let Some(count) = entry.get("lineCount") {
            let Some(count) = count.as_u64() else {
                return Some(format!("{path}: lineCount is not a number of lines"));
            };
            if count > MAX_LINES {
                return Some(format!(
                    "{path}: more than {MAX_LINES_SHOWN} lines, which no manifest describes"
                ));
            }
            last = count;
        }
        let Some(regions) = entry.get("regions").and_then(Value::as_array) else {
            return Some(format!("{path}: regions is not a list"));
        };
        for region in regions {
            let Some(region) = region.as_object() else {
                return Some(format!("{path}: a region is not an object"));
            };
            let (start, end) = match (
                region.get("startLine").and_then(line_number),
                region.get("endLine").and_then(line_number),
            ) {
                (Some(s), Some(e)) if s <= e => (s, e),
                _ => {
                    return Some(format!(
                        "{path}: a region has no startLine and endLine in order"
                    ))
                }
            };
            if end > last {
                return Some(format!(
                    "{path}: lines {start}-{end} go past the end of the file"
                ));
            }
            if region
                .get("source")
                .and_then(Value::as_str)
                .is_none_or(|s| Source::from_word(s).is_none())
            {
                return Some(format!(
                    "{path}: lines {start}-{end} have an unknown source"
                ));
            }
            if let Some(digests) = region.get("lineDigests").filter(|d| !d.is_null()) {
                if !are_digests(digests) {
                    return Some(format!(
                        "{path}: lines {start}-{end} have no usable lineDigests"
                    ));
                }
            }
        }
    }
    None
}

/// Why a signed AI attestation cannot be used, or None.
fn attestation_problem(att: &Map<String, Value>) -> Option<&'static str> {
    if att.get("type").and_then(Value::as_str) != Some(ATTESTATION_TYPE) {
        return Some("its type is not VouchAuthorshipAttestation");
    }
    if !is_text(att.get("path"))
        || !att
            .get("sha256")
            .and_then(Value::as_str)
            .is_some_and(is_sha256)
    {
        return Some("it names no file");
    }
    let spans_ok = att
        .get("aiLines")
        .and_then(Value::as_array)
        .is_some_and(|spans| {
            spans
                .iter()
                .all(|s| span(s).is_some_and(|(_, end)| end <= MAX_LINES))
        });
    if !spans_ok {
        return Some("its aiLines are not line ranges");
    }
    if let Some(digests) = att.get("aiLineDigests").filter(|d| !d.is_null()) {
        if !are_digests(digests) {
            return Some("its aiLineDigests are not digests");
        }
    }
    None
}

/// A region of a manifest whose shape is checked.
struct Region<'m> {
    start: u64,
    end: u64,
    source: Source,
    author: Option<&'m Value>,
    digests: Option<Vec<&'m str>>,
}

impl<'m> Region<'m> {
    fn read(region: &'m Value) -> Self {
        let get = |name: &str| region.get(name).and_then(line_number).unwrap_or(1);
        Region {
            start: get("startLine"),
            end: get("endLine"),
            source: region
                .get("source")
                .and_then(Value::as_str)
                .and_then(Source::from_word)
                .unwrap_or(Source::Preexisting),
            author: region.get("author"),
            digests: region
                .get("lineDigests")
                .and_then(Value::as_array)
                .map(|items| items.iter().filter_map(Value::as_str).collect()),
        }
    }

    fn span(&self) -> String {
        format!("{}-{}", self.start, self.end)
    }

    fn size(&self) -> u64 {
        self.end - self.start + 1
    }
}

/// A signed AI attestation that checked.
struct Attested<'m> {
    sha256: &'m str,
    lines: Vec<(u64, u64)>,
    digests: Option<Vec<&'m str>>,
}

/// The first line of the ranges `lines` that no region holds, or None.
/// `regions` are in order.
fn first_line_not_in(lines: &[(u64, u64)], regions: &[&Region]) -> Option<u64> {
    for &(start, end) in lines {
        let mut line = u128::from(start);
        for region in regions {
            if u128::from(region.start) <= line && line <= u128::from(region.end) {
                line = u128::from(region.end) + 1;
            }
        }
        if line <= u128::from(end) {
            return Some(line as u64);
        }
    }
    None
}

/// Whether every line of `start..=end` is inside one of `ranges`, or inside
/// them taken together.
fn within_any(start: u64, end: u64, ranges: &[(u64, u64)]) -> bool {
    if ranges.iter().any(|&(a, b)| a <= start && end <= b) {
        return true;
    }
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut need = u128::from(start);
    for (a, b) in sorted {
        if u128::from(a) > need {
            break;
        }
        need = need.max(u128::from(b) + 1);
    }
    need > u128::from(end)
}

fn count<'a>(digests: impl IntoIterator<Item = &'a str>) -> HashMap<&'a str, usize> {
    let mut counts = HashMap::new();
    for d in digests {
        *counts.entry(d).or_insert(0) += 1;
    }
    counts
}

/// Why the AI regions of one file and its AI attestation do not agree.
fn ai_region_problems(
    path: &str,
    entry_sha: &str,
    regions: &[Region],
    att: Option<&Attested>,
    disk_lines: Option<&[&str]>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let ai_regions: Vec<&Region> = regions.iter().filter(|r| r.source == Source::Ai).collect();
    let Some(att) = att else {
        for r in &ai_regions {
            problems.push(format!(
                "{path}: AI region {} has no signed AI attestation",
                r.span()
            ));
        }
        return problems;
    };
    let same_bytes = att.sha256 == entry_sha;
    if !att.lines.is_empty() && ai_regions.is_empty() {
        problems.push(format!(
            "{path}: the AI attested writing lines, and the manifest gives no line to the AI"
        ));
    }
    if same_bytes {
        if let Some(missing) = first_line_not_in(&att.lines, &ai_regions) {
            problems.push(format!(
                "{path}: the manifest does not give line {missing} to the AI, and the AI \
                 attested writing it in this very text"
            ));
        }
    }
    let available = count(att.digests.iter().flatten().copied());
    let mut claimed: Vec<&str> = Vec::new();
    for r in &ai_regions {
        let span = r.span();
        let Some(digests) = &r.digests else {
            // An older manifest: only places in unchanged bytes can be checked.
            if !(same_bytes && within_any(r.start, r.end, &att.lines)) {
                problems.push(format!(
                    "{path}: AI region {span} has no signed AI attestation"
                ));
            }
            continue;
        };
        if digests.len() as u64 != r.size() {
            problems.push(format!(
                "{path}: AI region {span} does not list one digest per line"
            ));
            continue;
        }
        if same_bytes && !within_any(r.start, r.end, &att.lines) {
            problems.push(format!(
                "{path}: AI region {span} has no signed AI attestation"
            ));
        }
        if let Some(lines) = disk_lines {
            let from = usize::try_from(r.start - 1)
                .unwrap_or(usize::MAX)
                .min(lines.len());
            let to = usize::try_from(r.end)
                .unwrap_or(usize::MAX)
                .min(lines.len());
            let actual = line_digests(&lines[from.min(to)..to]);
            if actual
                .iter()
                .map(String::as_str)
                .ne(digests.iter().copied())
            {
                problems.push(format!(
                    "{path}: AI region {span} does not match the file's lines"
                ));
            }
        }
        claimed.extend(digests.iter().copied());
    }
    let none_attested = att.digests.as_ref().is_none_or(Vec::is_empty);
    if !claimed.is_empty() && none_attested {
        problems.push(format!(
            "{path}: the AI attestation lists no AI lines to back these regions"
        ));
    } else if count(claimed)
        .iter()
        .any(|(d, n)| available.get(d).copied().unwrap_or(0) < *n)
    {
        problems.push(format!(
            "{path}: AI regions claim lines the AI attestation does not cover"
        ));
    }
    problems
}

/// The reason for a name that may be the same file as one listed before it.
const MAYBE_SAME_FILE: &str = "the manifest lists another name that may be this same file on \
     some disks, and this check cannot tell them apart";

/// One part of a file name, for comparing names as many disks do.
#[derive(Clone, PartialEq, Eq, Hash)]
enum NamePart {
    /// An ASCII character that is not a letter, as it is.
    Mark(char),
    /// A run of letters as they are once composed and case-folded, known
    /// for sure: ASCII letters, CJK ideographs, and the few letters that
    /// fold to ASCII ones.
    Word(String),
    /// A run of letters that holds any other character. Without the
    /// Unicode tables the core cannot tell what it becomes once composed
    /// and case-folded. It is never all ASCII, so it may only be the same
    /// as another such run or a run with letters outside ASCII.
    Unsure,
}

/// A letter as it is once composed and case-folded, when that is known
/// for sure without the Unicode tables. None for any other character.
fn folded(c: char) -> Option<String> {
    Some(match c {
        c if c.is_ascii() => c.to_ascii_lowercase().to_string(),
        // CJK ideographs: neither composing nor case folding changes them.
        '\u{3400}'..='\u{4dbf}' | '\u{4e00}'..='\u{9fff}' => c.to_string(),
        // The letters whose case folding is all ASCII.
        '\u{df}' | '\u{1e9e}' => "ss".into(),
        '\u{17f}' => "s".into(),
        '\u{212a}' => "k".into(),
        '\u{fb00}' => "ff".into(),
        '\u{fb01}' => "fi".into(),
        '\u{fb02}' => "fl".into(),
        '\u{fb03}' => "ffi".into(),
        '\u{fb04}' => "ffl".into(),
        '\u{fb05}' | '\u{fb06}' => "st".into(),
        _ => return None,
    })
}

/// A character the way [`name_parts`] reads it, so that both ways of
/// writing a name give the same marks.
///
/// Composing turns two characters into ASCII marks: U+037E into `;` and
/// U+1FEF into `` ` ``. It also joins three ASCII marks with a following
/// U+0338 (a long slash drawn over them) into one character: `<` into
/// U+226E, `=` into U+2260 and `>` into U+226F. So each of those three is
/// read as its ASCII mark and a U+0338, the way the other spelling writes
/// it. U+0338 is a letter the core cannot fold, so the letters after the
/// mark compare only as unsure.
fn spelled_out(c: char) -> impl Iterator<Item = char> {
    let (first, second) = match c {
        '\u{37e}' => (';', None),
        '\u{1fef}' => ('`', None),
        '\u{226e}' => ('<', Some('\u{338}')),
        '\u{2260}' => ('=', Some('\u{338}')),
        '\u{226f}' => ('>', Some('\u{338}')),
        c => (c, None),
    };
    core::iter::once(first).chain(second)
}

/// The parts of a file name: one name for every way of writing a path to
/// the same file (`./a.py` and `a.py`, `\\` and `/`, other letter case,
/// two ways of encoding a letter such as "e" with an accent).
fn name_parts(path: &str) -> Vec<NamePart> {
    let name = normpath(&path.replace('\\', "/"));
    let mut parts = Vec::new();
    let mut run = String::new();
    let mut unsure = false;
    let end_run = |parts: &mut Vec<NamePart>, run: &mut String, unsure: &mut bool| {
        if !run.is_empty() || *unsure {
            parts.push(if *unsure {
                NamePart::Unsure
            } else {
                NamePart::Word(core::mem::take(run))
            });
        }
        run.clear();
        *unsure = false;
    };
    for c in name.chars().flat_map(spelled_out) {
        if c.is_ascii() && !c.is_ascii_alphabetic() {
            end_run(&mut parts, &mut run, &mut unsure);
            parts.push(NamePart::Mark(c));
        } else {
            match folded(c) {
                Some(f) => run.push_str(&f),
                None => unsure = true,
            }
        }
    }
    end_run(&mut parts, &mut run, &mut unsure);
    parts
}

/// Whether two names may be the same file.
fn may_be_same(a: &[NamePart], b: &[NamePart]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| match (x, y) {
            (NamePart::Unsure, NamePart::Unsure) => true,
            (NamePart::Unsure, NamePart::Word(w)) | (NamePart::Word(w), NamePart::Unsure) => {
                !w.is_ascii()
            }
            _ => x == y,
        })
}

/// What adding a name to [`FileNames`] found.
#[derive(Debug, PartialEq)]
enum Seen {
    New,
    /// The same file, surely: Python's `_file_key` gives both one key.
    Again,
    /// Perhaps the same file: a name outside ASCII the core cannot compare.
    Maybe,
}

/// The names of the files a manifest lists so far.
#[derive(Default)]
struct FileNames {
    sure: std::collections::HashSet<Vec<NamePart>>,
    unsure: Vec<Vec<NamePart>>,
    all: Vec<Vec<NamePart>>,
}

impl FileNames {
    fn add(&mut self, path: &str) -> Seen {
        let parts = name_parts(path);
        let is_unsure = parts.contains(&NamePart::Unsure);
        let found = if !is_unsure && self.sure.contains(&parts) {
            Seen::Again
        } else if self.unsure.iter().any(|u| may_be_same(u, &parts))
            || (is_unsure && self.all.iter().any(|n| may_be_same(n, &parts)))
        {
            Seen::Maybe
        } else {
            Seen::New
        };
        if is_unsure {
            self.unsure.push(parts.clone());
        } else {
            self.sure.insert(parts.clone());
        }
        self.all.push(parts);
        found
    }
}

/// Python's `posixpath.normpath`: `.` and empty parts gone, `..` taken back
/// where it can be, two leading slashes kept, one for three or more.
fn normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let initial = if !path.starts_with('/') {
        ""
    } else if path.starts_with("//") && !path.starts_with("///") {
        "//"
    } else {
        "/"
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part != ".." || (initial.is_empty() && parts.is_empty()) || parts.last() == Some(&"..") {
            parts.push(part);
        } else if !parts.is_empty() {
            parts.pop();
        }
    }
    let out = format!("{initial}{}", parts.join("/"));
    if out.is_empty() {
        ".".into()
    } else {
        out
    }
}

/// The member of `aiSession` that names the session's ML-DSA key.
const AI_MLDSA_MEMBER: &str = "mldsaPublicKey";

/// What a verify request asks: the keys, the files on disk, and whether the
/// manifest's own AI key may be used.
struct Check<'r> {
    human_key: Option<[u8; 32]>,
    human_mldsa: Option<Vec<u8>>,
    ai_key: Option<&'r Value>,
    ai_mldsa: Option<Vec<u8>>,
    second: SecondProof,
    trust_manifest_ai_key: bool,
    files: Option<&'r Map<String, Value>>,
}

impl Check<'_> {
    /// The post-quantum side of the check of one signer.
    fn rule<'k>(&self, mldsa: &'k Option<Vec<u8>>) -> ProofRule<'k> {
        self.second.with_key(mldsa.as_deref())
    }
}

fn check_request<'r>(request: &'r Map<String, Value>) -> Result<Check<'r>> {
    let human_key = public_key_member(request, "humanKey")?;
    let files = match request.get("files") {
        None => {
            return refuse(
                "\"files\" must be given: the files to compare, or null to check the \
                 signatures and the shape only",
            )
        }
        Some(Value::Null) => None,
        Some(Value::Object(files)) if files.values().all(Value::is_string) => Some(files),
        Some(_) => return refuse("\"files\" must be an object of path and text"),
    };
    Ok(Check {
        human_key,
        human_mldsa: crate::hybrid::mldsa_public_member(
            request.get("humanMldsaKey"),
            "humanMldsaKey",
        )?,
        ai_key: request.get("aiKey").filter(|v| !v.is_null()),
        ai_mldsa: crate::hybrid::mldsa_public_member(request.get("aiMldsaKey"), "aiMldsaKey")?,
        second: SecondProof::from_json(request.get("requirePostQuantum"))?,
        trust_manifest_ai_key: optional_bool(request, "trustManifestAiKey")?.unwrap_or(false),
        files,
    })
}

fn not_the_signer(human_did: &str) -> String {
    format!("createdBy names {human_did}, which is not the DID that signed")
}

/// What a document's proofs say, for a document that names its signer apart
/// from its proof.
enum Signed {
    /// The document carries one Ed25519 proof, which the checker takes. This
    /// is what the check of it said.
    One(Result<bool>),
    /// The document carries both proofs, and both hold.
    Both,
    /// The document is refused, for this problem.
    No(ProofProblem),
}

fn signed_by(document: &Value, party: &str, key: &[u8; 32], rule: ProofRule<'_>) -> Signed {
    if document.get("proof").is_some_and(Value::is_array) {
        return match signature_problem(document, party, key, rule) {
            None => Signed::Both,
            Some(problem) => Signed::No(problem),
        };
    }
    if rule.needs_both() {
        return Signed::No(ProofProblem::PostQuantumRequired);
    }
    Signed::One(crate::proof_json::verify_eddsa(document, key))
}

/// Every reason a manifest does not hold, in the reference's order and words.
/// Empty when it holds.
fn manifest_reasons(manifest: &Value, check: &Check) -> Vec<String> {
    if let Some(problem) = shape_problem(manifest) {
        return vec![problem];
    }
    let mut reasons = Vec::new();
    let human_did = manifest["createdBy"].as_str().unwrap_or_default();

    // The person's proof, and who made it.
    match check.human_key {
        None => {
            reasons.push("human proof error: the human key is not an Ed25519 public key".into())
        }
        Some(key) => match signed_by(manifest, human_did, &key, check.rule(&check.human_mldsa)) {
            Signed::Both => {
                if !crate::signed_record::did_key_allows(human_did, &key) {
                    reasons.push(not_the_signer(human_did));
                }
            }
            Signed::No(ProofProblem::PostQuantumRequired) => reasons.push(
                "human proof post_quantum_required: the manifest carries the Ed25519 proof alone"
                    .into(),
            ),
            Signed::No(ProofProblem::MldsaKeyMissing) => reasons.push(
                "human proof mldsa_key_missing: give the signer's ML-DSA key to check the manifest"
                    .into(),
            ),
            Signed::No(ProofProblem::NotByParty) => reasons.push(not_the_signer(human_did)),
            Signed::No(_) => reasons.push("human proof signature invalid".into()),
            Signed::One(Err(e)) => reasons.push(format!("human proof error: {}", py_message(&e))),
            Signed::One(Ok(signed)) => {
                if !signed {
                    reasons.push("human proof signature invalid".into());
                }
                match manifest["proof"].get("verificationMethod") {
                    None => reasons.push("human proof error: 'verificationMethod'".into()),
                    Some(Value::String(method)) => {
                        let signed_as = method.split('#').next().unwrap_or_default();
                        let own = did_key_of(&key).unwrap_or_default();
                        if signed_as != human_did
                            || (human_did.starts_with("did:key:") && human_did != own)
                        {
                            reasons.push(not_the_signer(human_did));
                        }
                    }
                    Some(other) => reasons.push(format!(
                        "human proof error: '{}' object has no attribute 'split'",
                        py_type(other)
                    )),
                }
            }
        },
    }

    // The AI session's key: the one the caller pins.
    let session = manifest.get("aiSession").and_then(Value::as_object);
    let mut given = check.ai_key;
    let from_manifest = session
        .and_then(|s| s.get("publicKeyJwk"))
        .filter(|k| truthy(k));
    if given.is_none() && check.trust_manifest_ai_key {
        given = from_manifest;
    }
    let mut ai_key = None;
    if let Some(given) = given {
        let usable = if check.ai_key.is_some() {
            public_key(given)
        } else {
            given.is_object().then(|| public_key(given)).flatten()
        };
        match usable {
            Some(key) => ai_key = Some(key),
            None => reasons.push(
                "the pinned AI key is not an Ed25519 key: it is not a did:key, Multikey or \
                 JWK of an Ed25519 public key"
                    .into(),
            ),
        }
    }
    let ai_did = ai_key.and_then(|k| did_key_of(&k).ok());

    let files = manifest["files"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let has_ai_regions = files.iter().any(|f| {
        f["regions"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r["source"] == SOURCE_AI))
    });
    let attestations = manifest
        .get("aiAttestations")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if (!attestations.is_empty() || has_ai_regions) && ai_key.is_none() {
        reasons.push(
            "AI lines are claimed but no AI key is pinned: pass the AI session's key \
             (ai_public_key_jwk, or --ai-key), not the one the manifest names"
                .into(),
        );
    }
    if let Some(ai_did) = &ai_did {
        match session.and_then(|s| s.get("did")) {
            None | Some(Value::Null) => {}
            Some(Value::String(did)) if did == ai_did => {}
            Some(_) => {
                reasons.push("the manifest names another AI session than the pinned AI key".into())
            }
        }
    }

    // The AI's attestations.
    let mut attested: Vec<(&str, Attested)> = Vec::new();
    if let (Some(key), Some(ai_did)) = (ai_key, &ai_did) {
        // The session's ML-DSA key: the one the caller pins, or, when the
        // caller takes the manifest's word for the session's keys, the one
        // the person's signed manifest names. Never one an attestation names.
        let named = match check.trust_manifest_ai_key && check.ai_key.is_none() {
            true => session
                .and_then(|s| s.get(AI_MLDSA_MEMBER))
                .and_then(crate::decision::mldsa_key_from_json),
            false => None,
        };
        // A key the manifest names checks an attestation that has an ML-DSA
        // proof, and asks for none.
        let rule = match (&check.ai_mldsa, check.second) {
            (None, SecondProof::ByKey) => SecondProof::WhenPresent.with_key(named.as_deref()),
            (None, second) => second.with_key(named.as_deref()),
            (given, _) => check.rule(given),
        };
        for att in attestations {
            let path = py_str(att.get("path"));
            match signed_by(att, ai_did, &key, rule) {
                Signed::Both | Signed::One(Ok(true)) => {}
                Signed::No(ProofProblem::PostQuantumRequired) => {
                    reasons.push(format!(
                        "AI attestation post_quantum_required for {path}: it carries the Ed25519 \
                         proof alone"
                    ));
                    continue;
                }
                Signed::No(ProofProblem::MldsaKeyMissing) => {
                    reasons.push(format!(
                        "AI attestation mldsa_key_missing for {path}: give the AI session's \
                         ML-DSA key"
                    ));
                    continue;
                }
                Signed::No(_) | Signed::One(Ok(false)) => {
                    reasons.push(format!("AI attestation proof invalid for {path}"));
                    continue;
                }
                Signed::One(Err(e)) => {
                    reasons.push(format!(
                        "AI attestation error for {path}: {}",
                        py_message(&e)
                    ));
                    continue;
                }
            }
            if att.get("session").and_then(Value::as_str) != Some(ai_did.as_str()) {
                reasons.push(format!(
                    "AI attestation for {path} is from another AI session"
                ));
                continue;
            }
            let att = att.as_object().expect("the shape check saw an object");
            if let Some(problem) = attestation_problem(att) {
                reasons.push(format!("AI attestation for {path}: {problem}"));
                continue;
            }
            let name = att["path"].as_str().unwrap_or_default();
            if attested.iter().any(|(p, _)| *p == name) {
                reasons.push(format!("more than one AI attestation for {path}"));
                continue;
            }
            attested.push((
                name,
                Attested {
                    sha256: att["sha256"].as_str().unwrap_or_default(),
                    lines: att["aiLines"]
                        .as_array()
                        .map(|spans| spans.iter().filter_map(span).collect())
                        .unwrap_or_default(),
                    digests: att
                        .get("aiLineDigests")
                        .and_then(Value::as_array)
                        .map(|items| items.iter().filter_map(Value::as_str).collect()),
                },
            ));
        }
    }
    for (path, _) in &attested {
        if !files.iter().any(|f| f["path"] == *path) {
            reasons.push(format!(
                "the AI attested lines in {path}, which the manifest does not list"
            ));
        }
    }

    // Each file.
    let mut seen = FileNames::default();
    for entry in files {
        let path = entry["path"].as_str().unwrap_or_default();
        match seen.add(path) {
            Seen::New => {}
            Seen::Again => reasons.push(format!(
                "{path}: the manifest lists this file more than once"
            )),
            Seen::Maybe => reasons.push(format!("{path}: {MAYBE_SAME_FILE}")),
        }
        let mut regions: Vec<Region> = entry["regions"]
            .as_array()
            .map(|rs| rs.iter().map(Region::read).collect())
            .unwrap_or_default();
        regions.sort_by_key(|r| r.start);
        // Every line once, with no gap and no overlap.
        let mut expected: u128 = 1;
        for r in &regions {
            if u128::from(r.start) != expected {
                reasons.push(format!("{path}: gap or overlap at line {expected}"));
            }
            expected = u128::from(r.end) + 1;
            let author_of_source = match r.source {
                Source::Human => Some(human_did),
                Source::Ai => ai_did.as_deref(),
                Source::Preexisting => None,
            };
            let author_matches = match (r.author, author_of_source) {
                (None | Some(Value::Null), None) => true,
                (Some(Value::String(a)), Some(want)) => a == want,
                _ => false,
            };
            if !author_matches && (r.source != Source::Ai || ai_did.is_some()) {
                reasons.push(format!(
                    "{path}: the author of lines {} is not the one a {} line has",
                    r.span(),
                    r.source.word()
                ));
            }
        }
        let covered = expected - 1;
        if let Some(count) = entry.get("lineCount") {
            if count.as_u64().map(u128::from) != Some(covered) {
                reasons.push(format!(
                    "{path}: regions do not cover all {} lines",
                    py_str(Some(count))
                ));
            }
        }
        let disk = check
            .files
            .and_then(|f| f.get(path))
            .and_then(Value::as_str);
        let disk_lines = disk.map(split_lines);
        let sha = entry["sha256"].as_str().unwrap_or_default();
        let att = attested.iter().find(|(p, _)| *p == path).map(|(_, a)| a);
        reasons.extend(ai_region_problems(
            path,
            sha,
            &regions,
            att,
            disk_lines.as_deref(),
        ));
        if let Some(disk) = disk {
            if sha256_hex(disk) != sha {
                reasons.push(format!("{path}: content hash does not match current file"));
            } else if let Some(lines) = &disk_lines {
                if lines.len() as u128 != covered {
                    reasons.push(format!(
                        "{path}: the file has {} lines and the manifest describes {covered}",
                        lines.len()
                    ));
                }
            }
        } else if check.files.is_some() {
            reasons.push(format!(
                "{path}: the file was not given, so it could not be compared"
            ));
        }
    }
    reasons
}

/// Python's truth of a value.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

const CHECK_MEMBERS: &[&str] = &[
    "fn",
    "manifest",
    "humanKey",
    "humanMldsaKey",
    "aiKey",
    "aiMldsaKey",
    "requirePostQuantum",
    "files",
    "trustManifestAiKey",
];

/// The manifest of a check request, every reason it does not hold, and
/// whether the files were given to compare it with.
fn checked_manifest(request: &Map<String, Value>) -> Result<(Option<Value>, Vec<String>, bool)> {
    let check = check_request(request)?;
    let compared = check.files.is_some();
    let manifest = match document(text_member(request, "manifest")?) {
        Ok(manifest) => manifest,
        Err(e) => {
            return Ok((
                None,
                vec![format!(
                    "the manifest is not JSON text that can be read: {}",
                    py_message(&e)
                )],
                compared,
            ))
        }
    };
    let reasons = manifest_reasons(&manifest, &check);
    Ok((Some(manifest), reasons, compared))
}

/// Whether a manifest is signed and sound: every reason it does not hold.
pub(crate) fn attribution_verify_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(request, CHECK_MEMBERS)?;
    let (_, reasons, compared) = checked_manifest(request)?;
    Ok(json!({"valid": reasons.is_empty(), "reasons": reasons, "filesCompared": compared}))
}

/// Python's `round(x, 1)` for a share between 0 and 100: the nearest tenth
/// of the double's exact value, a tie to the even tenth.
fn round_tenth(x: f64) -> f64 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let bits = x.to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32;
    let fraction = bits & ((1u64 << 52) - 1);
    let (mantissa, power) = if exponent == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1u64 << 52), exponent - 1075)
    };
    if power >= 0 {
        return x;
    }
    let shift = -power;
    if shift > 120 {
        return 0.0;
    }
    let tenths = u128::from(mantissa) * 10;
    let mut whole = tenths >> shift;
    let rest = tenths & ((1u128 << shift) - 1);
    let half = 1u128 << (shift - 1);
    if rest > half || (rest == half && whole % 2 == 1) {
        whole += 1;
    }
    format!("{}.{}", whole / 10, whole % 10)
        .parse()
        .unwrap_or(x)
}

/// The writer of each line of one file, and the count of lines of each
/// writer over the whole manifest. Given only for a manifest that holds.
pub(crate) fn attribution_blame_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let mut members = CHECK_MEMBERS.to_vec();
    members.push("path");
    let request = object(request, &members)?;
    let path = optional_text(request, "path")?;
    let (manifest, reasons, compared) = checked_manifest(request)?;
    let Some(manifest) = manifest.filter(|_| reasons.is_empty()) else {
        return Ok(
            json!({"valid": false, "reasons": reasons, "lines": null, "summary": null,
            "filesCompared": compared}),
        );
    };
    let files = manifest["files"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut lines = Vec::new();
    let (mut ai, mut human, mut preexisting) = (0u64, 0u64, 0u64);
    for file in files {
        let regions = file["regions"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let wanted = path.is_some_and(|p| file["path"] == p);
        for region in regions {
            let r = Region::read(region);
            let total = match r.source {
                Source::Ai => &mut ai,
                Source::Human => &mut human,
                Source::Preexisting => &mut preexisting,
            };
            *total = total
                .checked_add(r.size())
                .ok_or_else(|| CoreError::Json("the manifest describes too many lines".into()))?;
            if wanted {
                for line in r.start..=r.end {
                    lines.push(json!({
                        "line": line,
                        "source": r.source.word(),
                        "author": region.get("author").cloned().unwrap_or(Value::Null),
                        "model": region.get("model").cloned().unwrap_or(Value::Null),
                    }));
                }
            }
        }
    }
    let total = match ai
        .checked_add(human)
        .and_then(|n| n.checked_add(preexisting))
    {
        Some(0) => 1,
        Some(n) => n,
        None => {
            return Err(CoreError::Json(
                "the manifest describes too many lines".into(),
            ))
        }
    };
    let share = |n: u64| round_tenth(100.0 * n as f64 / total as f64);
    Ok(json!({
        "valid": true,
        "reasons": [],
        "filesCompared": compared,
        "lines": lines,
        "summary": {
            "lines": {SOURCE_AI: ai, SOURCE_HUMAN: human, SOURCE_PREEXISTING: preexisting},
            "aiPercent": share(ai),
            "humanPercent": share(human),
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_as_python_does() {
        // round(x, 1) in Python 3.13.
        for (x, want) in [
            (0.25, 0.2),
            (0.35, 0.3),
            (0.75, 0.8),
            (33.33333333333333, 33.3),
            (66.66666666666667, 66.7),
            (12.25, 12.2),
            (12.35, 12.3),
            (100.0, 100.0),
            (0.05, 0.1),
            (2.675, 2.7),
            (14.285714285714286, 14.3),
        ] {
            assert_eq!(round_tenth(x), want, "{x}");
        }
    }

    #[test]
    fn file_names_are_compared_as_disks_compare_them() {
        let mut names = FileNames::default();
        assert_eq!(names.add("app.py"), Seen::New);
        assert_eq!(names.add("App.py"), Seen::Again);
        assert_eq!(names.add("./APP.PY"), Seen::Again);
        assert_eq!(names.add("src\\app.py"), Seen::New);
        assert_eq!(names.add("src/app.py"), Seen::Again);
        assert_eq!(names.add("lib.py"), Seen::New);
        // Letters that fold to ASCII ones are known for sure.
        assert_eq!(names.add("stra\u{df}e.py"), Seen::New);
        assert_eq!(names.add("STRASSE.py"), Seen::Again);
        assert_eq!(names.add("\u{212a}.py"), Seen::New);
        assert_eq!(names.add("k.py"), Seen::Again);
        // Composed and decomposed letters cannot be told apart here.
        assert_eq!(names.add("caf\u{e9}.py"), Seen::New);
        assert_eq!(names.add("cafe\u{301}.py"), Seen::Maybe);
        assert_eq!(names.add("CAF\u{c9}.py"), Seen::Maybe);
        // CJK names are known for sure.
        assert_eq!(names.add("docs/\u{65e5}\u{672c}.md"), Seen::New);
        assert_eq!(names.add("docs/\u{4e2d}\u{6587}.md"), Seen::New);
        assert_eq!(names.add("docs/\u{65e5}\u{672c}.md"), Seen::Again);
        // A CJK compatibility ideograph may become a unified one.
        assert_eq!(names.add("docs/\u{f900}.md"), Seen::Maybe);
        // Names that differ outside the letters are surely other files.
        assert_eq!(names.add("caf\u{e9}2.py"), Seen::New);
        assert_eq!(names.add("caf\u{e9}.md"), Seen::New);
        // A mark and a long slash over it compose into one character.
        for (apart, joined) in [
            ("a<\u{338}b.py", "a\u{226e}b.py"),
            ("x=\u{338}.py", "x\u{2260}.py"),
            ("q>\u{338}", "q\u{226f}"),
            // Another mark between them is put after the slash first.
            ("m<\u{301}\u{338}.py", "m\u{226e}\u{301}.py"),
        ] {
            let mut names = FileNames::default();
            assert_eq!(names.add(apart), Seen::New);
            assert_eq!(names.add(joined), Seen::Maybe, "{joined:?}");
            let mut names = FileNames::default();
            assert_eq!(names.add(joined), Seen::New);
            assert_eq!(names.add(apart), Seen::Maybe, "{apart:?}");
        }
        // A slash between the mark and the long slash keeps them apart.
        let mut names = FileNames::default();
        assert_eq!(names.add("a</\u{338}b"), Seen::New);
        assert_eq!(names.add("a\u{226e}/b"), Seen::New);
    }

    #[test]
    fn normpath_is_pythons() {
        for (path, want) in [
            ("a/b", "a/b"),
            ("./a//b/", "a/b"),
            ("a/../b", "b"),
            ("../a", "../a"),
            ("/../a", "/a"),
            ("//a", "//a"),
            ("///a", "/a"),
            ("a/..", "."),
            ("a/b/../../..", ".."),
        ] {
            assert_eq!(normpath(path), want, "{path}");
        }
    }

    #[test]
    fn within_any_is_the_union() {
        assert!(within_any(2, 3, &[(1, 5)]));
        assert!(within_any(2, 6, &[(5, 7), (1, 4)]));
        assert!(!within_any(2, 6, &[(5, 7), (1, 3)]));
        assert!(within_any(1, u64::MAX, &[(1, u64::MAX)]));
        assert!(!within_any(1, 3, &[]));
    }
}
