//! Signed media and covenants.
//!
//! The host opens files and decodes pictures and sound. The core signs and
//! checks the bytes it is given, and never decodes a codec. Every function
//! takes the request's members as a JSON object, with the same names in every
//! Vouch Protocol SDK, and gives back the core's answer. `now` is the current
//! time unless you give it.
//!
//! ```
//! use serde_json::json;
//! use vouch_core::sdk::media::{sign_image_native, verify_image_native, MediaHost};
//! use vouch_core::sdk::AgentIdentity;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let agent = AgentIdentity::create()?;
//! let signed = sign_image_native(
//!     b"picture bytes",
//!     &agent.seed()?,
//!     json!({"did": agent.did(), "displayName": "Ana"}),
//! )?;
//! let record = signed["record"].as_str().unwrap();
//! let checked = verify_image_native(b"picture bytes", record, json!({}), &MediaHost::default())?;
//! assert_eq!(checked["valid"], true);
//! # Ok(())
//! # }
//! ```

use std::time::SystemTime;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

use super::protocol_time;
use super::second_signature::noted;
use crate::error::{CoreError, Result};
use crate::media_rules::{bytes_json, rules_json};

/// A request object for rule `name`: your members, and `now` when the rule
/// reads the time and you gave none.
pub(super) fn request(name: &str, members: Value, needs_now: bool) -> Result<Value> {
    let Value::Object(mut members) = members else {
        return Err(CoreError::Json("the members must be a JSON object".into()));
    };
    members.insert("fn".into(), json!(name));
    if needs_now && !members.contains_key("now") {
        members.insert("now".into(), json!(protocol_time(SystemTime::now())));
    }
    Ok(Value::Object(members))
}

fn run(name: &str, members: Value, needs_now: bool) -> Result<Value> {
    rules_json(&request(name, members, needs_now)?)
}

/// The SHA-256 digest of a file's bytes, as a record holds it.
pub fn compute_file_digest(data: &[u8]) -> Result<String> {
    let (answer, _) = bytes_json(&json!({"fn": "fileDigest"}), data)?;
    text(&answer, "digest")
}

fn text(answer: &Value, name: &str) -> Result<String> {
    answer[name]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| CoreError::Json(format!("the core gave no {name}")))
}

/// Sign a file and get the record that goes beside it. `members` takes `did`,
/// `displayName` and, as you like, `email`, `claim` (`captured`, `signed` or
/// `shared`), `exif`, `parent` (the record text, for `shared`),
/// `credentialType` and `credentials`.
pub fn sign_image_native(data: &[u8], seed: &[u8], members: Value) -> Result<Value> {
    let mut members = members;
    let object = members
        .as_object_mut()
        .ok_or_else(|| CoreError::Json("the members must be a JSON object".into()))?;
    object.insert("seedB64".into(), json!(STANDARD.encode(seed)));
    object.insert("fileDigest".into(), json!(compute_file_digest(data)?));
    run("recordSign", members, true)
}

/// Add a signature made elsewhere to the record `recordSign` gave for a
/// public key (`unsigned`, `signatureB64`).
pub fn finish_image_native(members: Value) -> Result<Value> {
    run("recordFinish", members, false)
}

/// A function of yours that gives a picture's pixel digest for an older
/// record (format 3 or 2), from the frames your codec decoded.
pub type PixelDigest<'a> = dyn Fn(i64) -> Option<String> + 'a;

/// A function of yours that fetches the DID document of a `did:web`.
pub type FetchDocument<'a> = dyn Fn(&str) -> Option<Value> + 'a;

/// What only your program can do while a record is checked. With neither, a
/// `did:key` signer of a format 3.2 record is checked offline.
#[derive(Default)]
pub struct MediaHost<'a> {
    /// The pixel digest of an older record.
    pub pixel_digest: Option<&'a PixelDigest<'a>>,
    /// The DID document of a `did:web` signer.
    pub fetch_document: Option<&'a FetchDocument<'a>>,
}

/// Check the record that goes beside `data`. `members` takes `publicKey` to
/// pin the signer's key and `minVersion`. The answer has `valid`, `reason`,
/// `did`, `claimed`, `keySource` and `warning`.
pub fn verify_image_native(
    data: &[u8],
    record: &str,
    members: Value,
    host: &MediaHost<'_>,
) -> Result<Value> {
    let mut first = request("recordStep", members, true)?;
    first["record"] = json!(record);
    first["canFetch"] = json!(host.fetch_document.is_some());
    let mut answers = json!({"digests": {}, "documents": {}});
    for _ in 0..16 {
        first["answers"] = answers.clone();
        let answer = rules_json(&first)?;
        if answer["next"] != "need" {
            return Ok(answer);
        }
        if let Some(version) = answer["digest"].as_i64() {
            let digest = match version {
                4 => Some(compute_file_digest(data)?),
                _ => host.pixel_digest.and_then(|run| run(version)),
            };
            answers["digests"][version.to_string()] = json!(digest);
        }
        for did in answer["documents"].as_array().into_iter().flatten() {
            let did = did.as_str().unwrap_or_default();
            answers["documents"][did] = json!(host.fetch_document.and_then(|run| run(did)));
        }
    }
    Err(CoreError::Json("the check did not finish".into()))
}

/// The chain of shares that a list of record texts forms (`records`).
pub fn verify_media_chain(members: Value) -> Result<Value> {
    run("chain", members, false)
}

/// The claim the camera facts in `exif` suggest.
pub fn suggest_claim(members: Value) -> Result<Value> {
    run("suggestClaim", members, true)
}

/// The short link of a signed file, and where to draw its code.
pub fn generate_verify_shortlink(members: Value) -> Result<Value> {
    run("badge", members, false)
}

/// Sign what made an output (`seedB64`, `output`, `modelWeightsHash` or
/// `chunks`, and as you like `did`, `sampler`, `runtimeAttestation`, `id`).
pub fn sign_inference_provenance(members: Value) -> Result<Value> {
    run("provenanceSign", members, true)
}

/// Check a statement's signature (`credential`, `publicKey`, `chunks`).
pub fn verify_inference_provenance(members: Value) -> Result<Value> {
    let answer = run("provenanceVerify", members.clone(), false);
    noted(&members, answer, &[("credential", "mldsaPublicKey")])
}

/// Whether an output made again fits a signed statement.
pub fn check_replay(members: Value) -> Result<Value> {
    run("replayCheck", members, false)
}

/// The digest of an output, as a statement holds it.
pub fn output_digest(members: Value) -> Result<Value> {
    run("outputDigest", members, false)
}

/// The one digest over the context chunks a model read.
pub fn context_root(members: Value) -> Result<Value> {
    run("contextRoot", members, false)
}

/// Note a file's text before the AI assistant edits it.
pub fn observe_attribution(members: Value) -> Result<Value> {
    run("attributionObserve", members, true)
}

/// Sign an edit the AI assistant made.
pub fn record_attribution_edit(members: Value) -> Result<Value> {
    run("attributionRecord", members, true)
}

/// Make the list of who wrote which lines, signed by the person.
pub fn finalize_attribution(members: Value) -> Result<Value> {
    run("attributionFinalize", members, true)
}

/// Check that list against the files.
pub fn verify_attribution_manifest(members: Value) -> Result<Value> {
    let answer = run("attributionVerify", members.clone(), false);
    noted(&members, answer, &[("manifest", "humanMldsaKey")])
}

/// Who wrote each line.
pub fn blame_attribution(members: Value) -> Result<Value> {
    let answer = run("attributionBlame", members.clone(), false);
    noted(&members, answer, &[("manifest", "humanMldsaKey")])
}

/// A covenant from a `preset` (`default`, `noAiTraining`, `noDerivatives` or
/// `permissive`) or from its `parts`.
pub fn covenant(members: Value) -> Result<Value> {
    run("covenant", members, false)
}

/// Whether a file's covenant allows an `operation`. `result` is the finished
/// answer of [`c2pa_step`], and `whenNone` answers for a file with no
/// covenant.
pub fn check_covenant_compliance(members: Value) -> Result<Value> {
    run("covenantCheck", members, true)
}

/// Tie an identity to a file for a C2PA manifest.
pub fn bind_media_identity(members: Value) -> Result<Value> {
    run("identityBind", members, true)
}

/// The C2PA manifest your C2PA library writes into the file.
pub fn media_manifest(members: Value) -> Result<Value> {
    run("manifest", members, true)
}

/// Whether a file that was just signed reads back as signed.
pub fn check_signed_media(members: Value) -> Result<Value> {
    run("selfCheck", members, false)
}

/// One step of checking a signed file, from your C2PA library's report.
pub fn c2pa_step(members: Value) -> Result<Value> {
    run("c2paStep", members, true)
}

/// The C2PA store in the bytes of a PNG, JPEG, WAV or WebP file.
pub fn manifest_store(data: &[u8], mime: &str) -> Result<Value> {
    Ok(bytes_json(&json!({"fn": "manifestStore", "mime": mime}), data)?.0)
}

/// Put a mark people do not hear into 16-bit mono sound (`sampleRate`,
/// `did`). The answer comes with the marked sound.
pub fn embed_watermark(sound: &[u8], members: Value) -> Result<(Value, Vec<u8>)> {
    let (answer, marked) = bytes_json(&request("watermarkEmbed", members, true)?, sound)?;
    let marked = marked.ok_or_else(|| CoreError::Json("the core gave no sound".into()))?;
    Ok((answer, marked))
}

/// Whether a sound holds a mark (`sampleRate`). A mark never names a signer.
pub fn detect_watermark(sound: &[u8], members: Value) -> Result<Value> {
    Ok(bytes_json(&request("watermarkDetect", members, false)?, sound)?.0)
}
