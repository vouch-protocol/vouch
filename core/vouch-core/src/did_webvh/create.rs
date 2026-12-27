//! Creating a did:webvh DID: the first entry of its log, signed with an
//! Ed25519 key (spec 3.6.1, "Create (Register)").
//!
//! The port of Python's `vouch.did.webvh.create_log`. The same key, domain,
//! path and time give the same DID and the same log bytes in every language.
//! The finished log is checked with [`super::verify_log`] before it is given
//! back. Updates and key rotation are left to the DIF did:webvh tools.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use super::{
    invalid, jcs_hash, parse, verify_log, DidWebvhError, Refusal, VerifyOptions, CRYPTOSUITE,
    METHOD, PREFIX, PROOF_PURPOSE, PROOF_TYPE, SCID_PLACEHOLDER,
};
use crate::error::{CoreError, Result};
use crate::{jcs, keys, time};

/// The DID document contexts of the first entry's state.
const CONTEXT: [&str; 2] = [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/multikey/v1",
];

/// A stand-in SCID, so the rest of a DID can be checked before its SCID
/// exists.
const STAND_IN_SCID: &str = "1111111111111111111111111111111111111111111111";

/// A new did:webvh DID and the log to host for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedLog {
    /// The new DID.
    pub did: String,
    /// The `did.jsonl` contents: one entry and a newline.
    pub log: Vec<u8>,
    /// Where to host the log ([`super::log_url`] of the DID).
    pub url: String,
}

/// The path segments a caller gave: none, one text ("dids/issuer"), or a
/// list (`["dids", "issuer"]`).
#[derive(Debug, Clone, Copy)]
pub enum CreatePath<'a> {
    /// No path: the log goes under `/.well-known/`.
    None,
    /// Segments joined with "/". Slashes at either end are dropped.
    Text(&'a str),
    /// The segments, one by one.
    Segments(&'a [String]),
}

/// A path segment written for a did:webvh DID: letters, digits, `-`, `.` and
/// `_` as they are, every other UTF-8 byte as uppercase `%XX`.
fn did_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_') {
            out.push(b as char);
        } else {
            out.push_str(&alloc::format!("%{b:02X}"));
        }
    }
    out
}

/// The part of a did:webvh DID after its SCID, for a domain (`host` or
/// `host:port`) and a path, checked by [`parse`]'s rules.
pub fn location(domain: &str, path: CreatePath<'_>) -> Refusal<String> {
    let (host, port) = match domain.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (domain, None),
    };
    let mut component = host.to_lowercase();
    if let Some(port) = port {
        component.push_str("%3A");
        component.push_str(port);
    }
    if component.contains(['/', '?', '#', ':']) {
        return Err(invalid(
            "the domain holds a character a did:webvh domain cannot",
        ));
    }
    parse(&alloc::format!("{PREFIX}{STAND_IN_SCID}:{component}"))?;
    let segments: Vec<String> = match path {
        CreatePath::None => Vec::new(),
        CreatePath::Text(text) => {
            let trimmed = text.trim_matches('/');
            if trimmed.is_empty() {
                Vec::new()
            } else {
                trimmed.split('/').map(String::from).collect()
            }
        }
        CreatePath::Segments(list) => list.to_vec(),
    };
    let mut location = component;
    for segment in &segments {
        location.push(':');
        location.push_str(&did_segment(segment));
    }
    parse(&alloc::format!("{PREFIX}{STAND_IN_SCID}:{location}"))?;
    Ok(location)
}

/// The first log entry, without its proof, for `did` (which may hold the
/// `{SCID}` placeholder, with `scid` the placeholder too). Its versionId is
/// the SCID, which is what the first entry hash chains to.
fn first_entry(did: &str, scid: &str, update_key: &str, version_time: &str) -> Value {
    let key_id = alloc::format!("{did}#key-1");
    json!({
        "versionId": scid,
        "versionTime": version_time,
        "parameters": {
            "method": METHOD,
            "scid": scid,
            "updateKeys": [update_key],
            "portable": false,
        },
        "state": {
            "@context": CONTEXT,
            "id": did,
            "verificationMethod": [{
                "id": key_id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": update_key,
            }],
            "authentication": [key_id],
            "assertionMethod": [key_id],
        },
    })
}

/// JSON text of a string, as Python's `json.dumps(..., ensure_ascii=False)`
/// writes it.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

/// The log line, members in the order the reference writes them, with no
/// spaces (`json.dumps(entry, separators=(",", ":"), ensure_ascii=False)`).
/// The map types of a `no_std` build sort members, so the line is written
/// out here rather than left to the serializer.
fn entry_line(entry: &Value, proof: &Map<String, Value>) -> String {
    let text = |v: &Value| quoted(v.as_str().unwrap_or_default());
    let state = &entry["state"];
    let vm = &state["verificationMethod"][0];
    let params = &entry["parameters"];
    let proof_text = |name: &str| quoted(proof.get(name).and_then(Value::as_str).unwrap_or(""));
    alloc::format!(
        concat!(
            "{{\"versionId\":{},\"versionTime\":{},",
            "\"parameters\":{{\"method\":{},\"scid\":{},\"updateKeys\":[{}],\"portable\":false}},",
            "\"state\":{{\"@context\":[{},{}],\"id\":{},",
            "\"verificationMethod\":[{{\"id\":{},\"type\":\"Multikey\",\"controller\":{},\"publicKeyMultibase\":{}}}],",
            "\"authentication\":[{}],\"assertionMethod\":[{}]}},",
            "\"proof\":[{{\"type\":{},\"cryptosuite\":{},\"verificationMethod\":{},\"created\":{},",
            "\"proofPurpose\":{},\"proofValue\":{}}}]}}\n"
        ),
        text(&entry["versionId"]),
        text(&entry["versionTime"]),
        text(&params["method"]),
        text(&params["scid"]),
        text(&params["updateKeys"][0]),
        quoted(CONTEXT[0]),
        quoted(CONTEXT[1]),
        text(&state["id"]),
        text(&vm["id"]),
        text(&vm["controller"]),
        text(&vm["publicKeyMultibase"]),
        text(&state["authentication"][0]),
        text(&state["assertionMethod"][0]),
        proof_text("type"),
        proof_text("cryptosuite"),
        proof_text("verificationMethod"),
        proof_text("created"),
        proof_text("proofPurpose"),
        proof_text("proofValue"),
    )
}

/// Create a new did:webvh DID for the Ed25519 key of `seed`, with its log.
///
/// The log has one entry. Its parameters are `method` `did:webvh:1.0`, the
/// SCID, `updateKeys` (the key's Multikey) and `portable: false`. Its state is
/// a DID document that lists the same key as `<did>#key-1`, with the DID as
/// its controller, under `authentication` and `assertionMethod`. The entry is
/// signed with the key (`eddsa-jcs-2022`), and the log is checked with
/// [`verify_log`] at `now_ns` before it is given back.
///
/// `now_ns` (nanoseconds since the Unix epoch) is the entry's versionTime,
/// cut to whole seconds.
///
/// Errors: a did:webvh refusal when the domain or path breaks a did:webvh
/// rule.
pub fn create_log(
    seed: &[u8; keys::ED25519_SEED_LEN],
    domain: &str,
    path: CreatePath<'_>,
    now_ns: i128,
) -> Refusal<CreatedLog> {
    let location = location(domain, path)?;
    let key = keys::Ed25519KeyPair::from_seed(seed);
    let update_key = key.public_multikey();
    let seconds = now_ns.div_euclid(1_000_000_000);
    let version_time = i64::try_from(seconds)
        .ok()
        .filter(|s| (-62_135_596_800..=253_402_300_799).contains(s))
        .map(time::epoch_seconds_to_iso)
        .ok_or_else(|| invalid("the time is out of range"))?;

    let template = alloc::format!("{PREFIX}{SCID_PLACEHOLDER}:{location}");
    let scid = jcs_hash(&first_entry(
        &template,
        SCID_PLACEHOLDER,
        &update_key,
        &version_time,
    ));
    let did = alloc::format!("{PREFIX}{scid}:{location}");
    let mut entry = first_entry(&did, &scid, &update_key, &version_time);
    entry["versionId"] = Value::String(alloc::format!("1-{}", jcs_hash(&entry)));

    let mut proof = Map::new();
    proof.insert("type".into(), json!(PROOF_TYPE));
    proof.insert("cryptosuite".into(), json!(CRYPTOSUITE));
    proof.insert(
        "verificationMethod".into(),
        json!(alloc::format!("did:key:{update_key}#{update_key}")),
    );
    proof.insert("created".into(), json!(version_time));
    proof.insert("proofPurpose".into(), json!(PROOF_PURPOSE));
    // The signing input: SHA-256 of the proof options, then SHA-256 of the
    // entry, both in JCS (the entry has no @context of its own).
    let mut signing_input = [0u8; 64];
    {
        use sha2::{Digest, Sha256};
        signing_input[..32].copy_from_slice(&Sha256::digest(jcs::canonicalize(&Value::Object(
            proof.clone(),
        ))));
        signing_input[32..].copy_from_slice(&Sha256::digest(jcs::canonicalize(&entry)));
    }
    let signature = key.sign(&signing_input);
    proof.insert(
        "proofValue".into(),
        json!(alloc::format!("z{}", bs58::encode(signature).into_string())),
    );
    let log = entry_line(&entry, &proof).into_bytes();
    verify_log(&did, &log, seconds * 1_000_000_000, &VerifyOptions::new())?;
    let url = parse(&did)?.log_url();
    Ok(CreatedLog { did, log, url })
}

/// The members of a create request.
const CREATE_MEMBERS: [&str; 4] = ["seed", "domain", "path", "now"];

/// [`create_log`] as JSON. The request is `{"seed", "domain", "path"?,
/// "now"}`: `seed` the 32-byte Ed25519 seed in standard base64, `domain` as
/// `example.com` or `example.com:8443`, `path` null, a text
/// (`"dids/issuer"`) or a list of texts, and `now` a protocol time.
///
/// Returns `{"did", "log", "url"}` (`log` the `did.jsonl` text), or
/// `{"error": {"code", "text"}}` when the domain or path breaks a did:webvh
/// rule. A malformed request (a member of the wrong type, a seed that is not
/// 32 bytes) is an `Err`.
pub fn create_log_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = super::request_object(request, &CREATE_MEMBERS)?;
    let seed_text = obj
        .get("seed")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("seed must be a string".into()))?;
    let raw = zeroize::Zeroizing::new(super::base64_decode(seed_text, "seed")?);
    let seed: zeroize::Zeroizing<[u8; keys::ED25519_SEED_LEN]> = zeroize::Zeroizing::new(
        raw.as_slice()
            .try_into()
            .map_err(|_| CoreError::Json("the key is not a usable Ed25519 key".into()))?,
    );
    let domain = obj
        .get("domain")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("domain must be a string, such as example.com".into()))?;
    let list: Vec<String>;
    let path = match obj.get("path") {
        None | Some(Value::Null) => CreatePath::None,
        Some(Value::String(text)) => CreatePath::Text(text),
        Some(Value::Array(items)) => {
            list = items
                .iter()
                .map(|item| item.as_str().map(String::from))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| {
                    CoreError::Json("path must be a string or a list of strings".into())
                })?;
            CreatePath::Segments(&list)
        }
        Some(_) => {
            return Err(CoreError::Json(
                "path must be a string or a list of strings".into(),
            ))
        }
    };
    let now = obj
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("now must be a protocol time".into()))?;
    let now_ns = time::parse_protocol_time_ns(now)?;
    Ok(match create_log(&seed, domain, path, now_ns) {
        Ok(made) => json!({
            "did": made.did,
            "log": String::from_utf8(made.log).unwrap_or_default(),
            "url": made.url,
        }),
        Err(e) => refusal_json(&e),
    })
}

fn refusal_json(e: &DidWebvhError) -> Value {
    json!({"error": {"code": e.code, "text": e.text}})
}

/// [`create_log_json`] on request text that holds a seed: the text and
/// every string of the parsed request are wiped once it has run.
#[cfg(feature = "std")]
pub fn create_log_json_text(request: String) -> Result<Value> {
    crate::rule_request::with_secrets(request, create_log_json)
}
