//! An identity inside a C2PA manifest: how it is tied to the file, and how
//! it is checked.
//!
//! A C2PA manifest may hold a `vouch.identity` assertion: a DID, a name and a
//! Vouch Protocol credential from that DID. The credential's
//! `intent.resource` is a digest of what it covers:
//!
//! - format 2 (current): the identity fields, the kind of media, what an
//!   image shows (its pixel digest, version 3), the certificate that signed
//!   the C2PA claim, and the manifest's title and claim generator;
//! - format 1 (older): the identity fields and the image's pixels (pixel
//!   digest, version 2).
//!
//! Anyone can write any DID into a manifest. So a DID is shown as the signer
//! only once its own credential ties it to this file and this manifest.
//! Until then it is only claimed, in a member of its own.
//!
//! The core opens no file and reads no C2PA manifest itself. The host's C2PA
//! reader reads the file, and `c2paStep` asks the host, one round at a time,
//! for what it needs next: a pixel digest, the manifest store taken from the
//! file, a second read of that store, a signature check, a DID document or a
//! status list. A missing or failed answer is `null`, and means no.

#[allow(unused_imports)]
use crate::prelude::*;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::authority_state::parse_json_no_duplicates;
use crate::covenant::COVENANT_LABEL;
use crate::decision::{self, DecisionInput, FetchPhase, KeyEntry};
use crate::der;
use crate::error::{CoreError, Result};
use crate::grant_chain::{py_repr, py_repr_str};
use crate::issuance::{self, IssueRequest};
use crate::manifest_store::{self, SignatureCheck};
use crate::rule_request::object;
use crate::rule_text::{bytes_member, optional_text, seed_member, text_member};
use crate::time::parse_protocol_time_ns;

const IDENTITY_RESOURCE_PREFIX: &str = "media:c2pa-identity:v1:sha256:";
const IDENTITY_RESOURCE_PREFIX_V2: &str = "media:c2pa-identity:v2:sha256:";
const IDENTITY_DOMAIN: &[u8] = b"vouch-protocol/c2pa-identity/v1\x00";
const IDENTITY_DOMAIN_V2: &[u8] = b"vouch-protocol/c2pa-identity/v2\x00";
/// The identity format `identityBind` writes.
pub const IDENTITY_VERSION: i64 = 2;
/// How long an identity's credential stays valid when the request does not
/// say: one year.
pub const DEFAULT_IDENTITY_VALID_SECONDS: i64 = 365 * 24 * 60 * 60;
const GOOD_STATES: &[&str] = &["Valid", "Trusted"];
const UNTRUSTED_CODE: &str = "signingCredential.untrusted";
const IDENTITY_LABEL: &str = "vouch.identity";

/// The claim generator of every manifest `manifest` writes, as a verifier
/// reads it back.
pub const CLAIM_GENERATOR: &str = "Vouch Protocol/1.0.0";
const CLAIM_GENERATOR_AUDIO: &str = "Vouch Protocol/1.0.0 (Audio)";
const GENERATOR_NAME: &str = "Vouch Protocol";
const GENERATOR_VERSION: &str = "1.0.0";
/// How a created file was made. Current C2PA libraries refuse a
/// `c2pa.created` action without it.
pub const DIGITAL_SOURCE_TYPE: &str =
    "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation";

/// The note on an identity in the older format.
pub const WARNING_OLDER_IDENTITY: &str = "the identity is in the older format (version 1): it \
     covers the image's pixels but not its orientation or colour settings, so the image may be \
     shown rotated or with other colours than the signer saw";

/// The refusal of a file whose manifest is kept outside it.
pub const REASON_REMOTE_MANIFEST: &str = "the C2PA manifest is stored outside the file; only \
     manifests embedded in the file are read, and nothing is fetched";

const NO_SINGLE_IDENTITY: &str = "no single Vouch Protocol identity assertion in the manifest";
const NOT_VALIDATED: &str = "the manifest did not validate";
const PIXELS_UNREAD: &str = "the image pixels could not be read to check the identity";
const NOT_CHECKED: &str = "the identity credential could not be checked";
/// The covenant reason when a later manifest took a covenant out of an
/// earlier one (a C2PA redaction).
pub const COVENANT_TAKEN_OUT: &str = "a covenant was taken out of an earlier manifest of the file";
/// The covenant reason when the covenant is not tied to the file by a
/// verified identity in the current format.
pub const COVENANT_NOT_COVERED: &str =
    "the covenant is not covered by a verified identity of this manifest";
/// The covenant reason for an image: a covenant is read only from sound.
pub const COVENANT_NOT_FOR_IMAGES: &str = "a covenant is read only from a sound file";

fn bad(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

// ---------------------------------------------------------------------------
// Reading a request
// ---------------------------------------------------------------------------

fn flag(members: &Map<String, Value>, name: &str) -> Result<bool> {
    members
        .get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| bad(format!("\"{name}\" must be true or false")))
}

/// `mldsaKeys`: `{DID: ML-DSA Multikey ("u", base64url)}`, or nothing.
fn mldsa_keys_member(
    members: &Map<String, Value>,
) -> Result<alloc::collections::BTreeMap<String, Vec<u8>>> {
    let mut keys = alloc::collections::BTreeMap::new();
    match members.get("mldsaKeys") {
        None | Some(Value::Null) => {}
        Some(Value::Object(given)) => {
            for (did, key) in given {
                let raw = decision::mldsa_key_from_json(key).ok_or_else(|| {
                    bad(format!(
                        "\"mldsaKeys\" must map {did} to an ML-DSA Multikey (\"u\", base64url)"
                    ))
                })?;
                keys.insert(did.clone(), raw);
            }
        }
        Some(_) => return Err(bad("\"mldsaKeys\" must be a JSON object")),
    }
    Ok(keys)
}

fn optional_flag(members: &Map<String, Value>, name: &str, otherwise: bool) -> Result<bool> {
    match members.get(name) {
        None => Ok(otherwise),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad(format!("\"{name}\" must be true or false"))),
    }
}

fn media_member(members: &Map<String, Value>) -> Result<&str> {
    match members.get("media") {
        Some(Value::String(m)) if m == "image" || m == "audio" => Ok(m),
        // A wrong value is never echoed: the same request may hold a seed.
        _ => Err(bad("\"media\" must be \"image\" or \"audio\"")),
    }
}

fn now_member(members: &Map<String, Value>) -> Result<(&str, i128)> {
    let now = text_member(members, "now")?;
    Ok((now, parse_protocol_time_ns(now)?))
}

/// Python's `datetime.isoformat()` of a UTC time: microseconds when there
/// are any, and `+00:00`.
fn py_isoformat(ns: i128) -> Result<String> {
    let micros = ns.div_euclid(1000);
    let whole = issuance::format_protocol_time(micros.div_euclid(1_000_000) * 1_000_000_000)?;
    let whole = whole.trim_end_matches('Z');
    let fraction = micros.rem_euclid(1_000_000);
    Ok(match fraction {
        0 => format!("{whole}+00:00"),
        f => format!("{whole}.{f:06}+00:00"),
    })
}

// ---------------------------------------------------------------------------
// The identity and what its credential covers
// ---------------------------------------------------------------------------

/// The identity format an assertion names.
#[derive(Debug, Clone, PartialEq)]
enum Version {
    /// Not named: the older format, 1.
    Absent,
    /// A whole number.
    Number(Value),
    /// Named, and not a whole number: a format nobody can check.
    Unreadable,
}

impl Version {
    /// 1 or 2 when the format is one this version checks.
    fn known(&self) -> Option<i64> {
        match self {
            Version::Absent => Some(1),
            Version::Number(n) => n.as_i64().filter(|v| *v == 1 || *v == IDENTITY_VERSION),
            Version::Unreadable => None,
        }
    }

    fn shown(&self) -> Value {
        match self {
            Version::Absent => Value::Null,
            Version::Number(n) => n.clone(),
            Version::Unreadable => json!(-1),
        }
    }
}

/// A `vouch.identity` assertion, read the way the reference reads it.
#[derive(Debug, Clone)]
struct Identity {
    did: String,
    display_name: String,
    email: Option<String>,
    credential_type: String,
    issued_at: Option<String>,
    expires_at: Option<String>,
    credential: Option<Value>,
    version: Version,
}

impl Identity {
    fn to_json(&self) -> Value {
        json!({
            "did": self.did,
            "displayName": self.display_name,
            "email": self.email,
            "credentialType": self.credential_type,
            "issuedAt": self.issued_at,
            "expiresAt": self.expires_at,
            "identityVersion": self.version.shown(),
            "credential": self.credential.as_ref().map(Value::to_string),
        })
    }

    /// The assertion a manifest carries.
    fn to_assertion(&self) -> Value {
        let mut data = Map::new();
        data.insert("did".into(), json!(self.did));
        data.insert("display_name".into(), json!(self.display_name));
        data.insert("email".into(), json!(self.email));
        data.insert(
            "credential".into(),
            json!({
                "type": self.credential_type,
                "issued_at": self.issued_at,
                "expires_at": self.expires_at,
            }),
        );
        if let Version::Number(n) = &self.version {
            data.insert("identity_version".into(), n.clone());
        }
        if let Some(c) = &self.credential {
            data.insert("vouch_credential".into(), c.clone());
        }
        json!({"label": IDENTITY_LABEL, "data": data})
    }
}

fn digest_resource(prefix: &str, domain: &[u8], claims: &Value) -> String {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(crate::jcs::canonicalize(claims));
    format!("{prefix}{}", crate::rule_text::hex(&h.finalize()))
}

/// The resource of a format 1 identity: the identity fields and the image's
/// pixels (pixel digest, version 2).
fn resource_v1(identity: &Identity, pixels: &str) -> String {
    let claims = json!({
        "did": identity.did,
        "display_name": identity.display_name,
        "email": identity.email,
        "credential_type": identity.credential_type,
        "pixels": pixels,
    });
    digest_resource(IDENTITY_RESOURCE_PREFIX, IDENTITY_DOMAIN, &claims)
}

/// What a format 2 identity is tied to, beside its own fields.
struct Binding<'a> {
    media: &'a str,
    content: Option<&'a str>,
    claim_signer: &'a str,
    title: Option<&'a str>,
    claim_generator: Option<&'a str>,
}

/// The resource of a format 2 identity.
fn resource_v2(identity: &Identity, binding: &Binding<'_>) -> String {
    let claims = json!({
        "did": identity.did,
        "display_name": identity.display_name,
        "email": identity.email,
        "credential_type": identity.credential_type,
        "issued_at": identity.issued_at,
        "expires_at": identity.expires_at,
        "media": binding.media,
        "content": binding.content,
        "claim_signer": binding.claim_signer,
        "title": binding.title,
        "claim_generator": binding.claim_generator,
    });
    digest_resource(IDENTITY_RESOURCE_PREFIX_V2, IDENTITY_DOMAIN_V2, &claims)
}

/// The claim generator of a manifest, as `name/version`: the first
/// `claim_generator_info` entry, else the older `claim_generator` text.
/// Signer and verifier read the same value this way.
fn claim_generator(manifest: &Map<String, Value>) -> Option<String> {
    if let Some(Value::Array(info)) = manifest.get("claim_generator_info") {
        if let Some(Value::Object(first)) = info.first() {
            if let Some(Value::String(name)) = first.get("name") {
                if !name.is_empty() {
                    return Some(match first.get("version") {
                        Some(Value::String(v)) if !v.is_empty() => format!("{name}/{v}"),
                        _ => name.clone(),
                    });
                }
            }
        }
    }
    match manifest.get("claim_generator") {
        Some(Value::String(g)) if !g.is_empty() => Some(g.clone()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Reading the reader's report
// ---------------------------------------------------------------------------

/// The active manifest, when the report names one that is a non-empty
/// object.
fn active_manifest(report: &Map<String, Value>) -> Option<&Map<String, Value>> {
    let label = report.get("active_manifest")?.as_str()?;
    let active = report
        .get("manifests")?
        .as_object()?
        .get(label)?
        .as_object()?;
    (!active.is_empty()).then_some(active)
}

/// Every failure code the reader reports, for the active manifest and its
/// ingredients. Older readers give only `validation_status`.
fn failure_codes(report: &Map<String, Value>) -> Vec<String> {
    let mut codes = Vec::new();
    let mut collect = |entries: Option<&Value>| {
        if let Some(Value::Array(entries)) = entries {
            for entry in entries {
                let code = entry.get("code").and_then(Value::as_str);
                codes.push(code.unwrap_or("unknown").to_string());
            }
        }
    };
    match report.get("validation_results") {
        Some(Value::Object(results)) => {
            if let Some(Value::Object(active)) = results.get("activeManifest") {
                collect(active.get("failure"));
            }
            if let Some(Value::Array(deltas)) = results.get("ingredientDeltas") {
                for delta in deltas {
                    if let Some(Value::Object(inner)) = delta.get("validationDeltas") {
                        collect(inner.get("failure"));
                    }
                }
            }
        }
        _ => collect(report.get("validation_status")),
    }
    codes
}

/// Whether `label` is `base`, or `base` and `__` and digits.
fn is_label(label: &str, base: &str, digit: fn(char) -> bool) -> bool {
    match label.strip_prefix(base) {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix("__")
            .is_some_and(|n| !n.is_empty() && n.chars().all(digit)),
        None => false,
    }
}

/// The assertions of the active manifest whose label passes `keep`.
fn assertions_where(
    active: Option<&Map<String, Value>>,
    keep: impl Fn(&str) -> bool,
) -> Vec<&Map<String, Value>> {
    let Some(Value::Array(all)) = active.and_then(|a| a.get("assertions")) else {
        return Vec::new();
    };
    all.iter()
        .filter_map(Value::as_object)
        .filter(|a| a.get("label").and_then(Value::as_str).is_some_and(&keep))
        .collect()
}

/// The identity assertion of the active manifest, or None when there is
/// none or more than one. C2PA labels a repeated assertion `label__1`,
/// `label__2` and so on. A label whose number uses digits other than 0 to 9
/// makes the count unsure, so then there is none.
fn extract_identity(active: Option<&Map<String, Value>>) -> Option<Identity> {
    let plain = assertions_where(active, |l| {
        is_label(l, IDENTITY_LABEL, |c| c.is_ascii_digit())
    });
    let wide = assertions_where(active, |l| is_label(l, IDENTITY_LABEL, char::is_numeric));
    let [found] = plain.as_slice() else {
        return None;
    };
    if wide.len() != 1 {
        return None;
    }
    let data = found.get("data")?.as_object()?;
    let empty = Map::new();
    let credential = match data.get("credential") {
        Some(Value::Object(c)) => c,
        _ => &empty,
    };
    let text = |v: Option<&Value>| v.and_then(Value::as_str).map(String::from);
    let non_empty = |v: Option<&Value>| text(v).filter(|t| !t.is_empty());
    let version = match data.get("identity_version") {
        None => Version::Absent,
        Some(n @ Value::Number(num)) if num.is_i64() || num.is_u64() => Version::Number(n.clone()),
        Some(_) => Version::Unreadable,
    };
    Some(Identity {
        did: non_empty(data.get("did")).unwrap_or_default(),
        display_name: non_empty(data.get("display_name")).unwrap_or_default(),
        email: text(data.get("email")),
        credential_type: non_empty(credential.get("type")).unwrap_or_else(|| "FREE".into()),
        issued_at: text(credential.get("issued_at")),
        expires_at: text(credential.get("expires_at")),
        credential: data
            .get("vouch_credential")
            .filter(|c| c.is_object())
            .cloned(),
        version,
    })
}

/// Whether a label names a covenant in any spelling: other letter case,
/// spaces around it, or something added after it.
fn is_covenant_like(label: &str) -> bool {
    let space = |c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c);
    label
        .trim_matches(space)
        .to_lowercase()
        .starts_with(COVENANT_LABEL)
}

/// Python's `str(value or "unknown")` for the state a reader reports.
fn shown_state(state: Option<&Value>) -> String {
    match state {
        None | Some(Value::Null) | Some(Value::Bool(false)) => "unknown".into(),
        Some(Value::String(s)) if s.is_empty() => "unknown".into(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) if a.is_empty() => "unknown".into(),
        Some(Value::Object(o)) if o.is_empty() => "unknown".into(),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => "unknown".into(),
        other => py_repr(other),
    }
}

/// Python's `repr` of text that came out of a file, cut at `limit`
/// characters.
fn shown(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return py_repr_str(text);
    }
    let cut: String = text.chars().take(limit).collect();
    py_repr_str(&format!("{cut}..."))
}

/// Why a manifest a signer has just written does not validate, or None. A
/// missing trust anchor alone is not a problem here: whether a verifier
/// trusts the signing certificate is the verifier's call.
fn self_check_problem(report: &Map<String, Value>) -> Option<&'static str> {
    let state = report.get("validation_state").and_then(Value::as_str);
    let failures = failure_codes(report);
    let good = state.is_some_and(|s| GOOD_STATES.contains(&s));
    let only_untrusted = failures.iter().all(|c| c == UNTRUSTED_CODE);
    if !good || !only_untrusted || active_manifest(report).is_none() {
        return Some("the signed manifest did not validate");
    }
    None
}

/// The report text, read strictly, as an object.
fn read_report(text: &str) -> core::result::Result<Map<String, Value>, &'static str> {
    match parse_json_no_duplicates(text) {
        Ok(Value::Object(report)) => Ok(report),
        Ok(_) => Err("the C2PA manifest report is not a JSON object"),
        Err(_) => Err("the C2PA manifest report is not JSON"),
    }
}

// ---------------------------------------------------------------------------
// identityBind
// ---------------------------------------------------------------------------

const BIND_MEMBERS: &[&str] = &[
    "fn",
    "did",
    "displayName",
    "email",
    "credentialType",
    "issuedAt",
    "expiresAt",
    "media",
    "content",
    "claimSigner",
    "certificateChainPem",
    "title",
    "claimGenerator",
    "validSeconds",
    "now",
    "seedB64",
    "mldsaSecretKey",
    "mldsaPublicKey",
    "postQuantum",
    "publicKeyB64",
    "unsigned",
    "signatureB64",
];

/// The refusal for an identity that binds with its Ed25519 key alone while
/// post-quantum is on.
const BIND_NEEDS_MLDSA: &str = "the identity holds no post-quantum key here, so it cannot sign \
     with one: give \"mldsaSecretKey\" and \"mldsaPublicKey\", or sign with \
     \"postQuantum\": false";

/// The refusal for a key held elsewhere while post-quantum is on.
const BIND_HELD_ELSEWHERE: &str = "a key held elsewhere signs with the Ed25519 key alone, so \
     it cannot add a post-quantum proof: sign with \"postQuantum\": false (post_quantum: false)";

/// The fingerprint of the certificate that signs the C2PA claim: given, or
/// taken from the first certificate of a PEM chain.
fn claim_signer_member(members: &Map<String, Value>) -> Result<String> {
    match (
        optional_text(members, "claimSigner")?,
        optional_text(members, "certificateChainPem")?,
    ) {
        (Some(signer), None) => {
            let hex = signer.strip_prefix("sha256:").unwrap_or("");
            if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(bad(
                    "\"claimSigner\" must be \"sha256:\" and 64 lowercase hex digits",
                ));
            }
            Ok(signer.to_string())
        }
        (None, Some(pem)) => {
            let chain = der::pem_certificates(pem.as_bytes()).map_err(|e| {
                bad(format!(
                    "the certificate chain holds no readable PEM certificate: {e}"
                ))
            })?;
            let leaf = chain
                .first()
                .ok_or_else(|| bad("the certificate chain holds no PEM certificate"))?;
            Ok(der::fingerprint(leaf))
        }
        _ => Err(bad(
            "give the claim signer as \"claimSigner\" or as \"certificateChainPem\", one of them",
        )),
    }
}

/// The identity and its resource, from an `identityBind` request.
fn bound_identity(members: &Map<String, Value>, now_ns: i128) -> Result<(Identity, String)> {
    let did = text_member(members, "did")?;
    issuance::check_issuer(did)?;
    let media = media_member(members)?;
    let content = optional_text(members, "content")?.filter(|c| !c.is_empty());
    if media == "image" && content.is_none() {
        return Err(bad("an image identity needs the image's content digest"));
    }
    let credential_type = match members.get("credentialType") {
        None => "FREE",
        Some(Value::String(t)) => t,
        Some(_) => return Err(bad("\"credentialType\" must be a string")),
    };
    let issued_at = match optional_text(members, "issuedAt")? {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => py_isoformat(now_ns)?,
    };
    let generator = match members.get("claimGenerator") {
        None => Some(CLAIM_GENERATOR),
        Some(_) => optional_text(members, "claimGenerator")?,
    };
    let identity = Identity {
        did: did.into(),
        display_name: text_member(members, "displayName")?.into(),
        email: optional_text(members, "email")?.map(String::from),
        credential_type: credential_type.into(),
        issued_at: Some(issued_at),
        expires_at: optional_text(members, "expiresAt")?.map(String::from),
        credential: None,
        version: Version::Number(json!(IDENTITY_VERSION)),
    };
    let signer = claim_signer_member(members)?;
    let resource = resource_v2(
        &identity,
        &Binding {
            media,
            content,
            claim_signer: &signer,
            title: optional_text(members, "title")?,
            claim_generator: generator,
        },
    );
    Ok((identity, resource))
}

fn intent_for(resource: &str) -> Value {
    json!({"action": "vouch-media", "target": "c2pa-asset", "resource": resource})
}

/// What an identity signs, so that it fits one file and one manifest.
///
/// The request names the identity (`did`, `displayName`, and maybe `email`,
/// `credentialType` (default "FREE"), `issuedAt` (default `now`),
/// `expiresAt`), what it is tied to (`media` "image" or "audio", `content`
/// for an image: its pixel digest, version 3; the C2PA signing certificate as
/// `claimSigner` "sha256:<hex>" or as `certificateChainPem`; `title`;
/// `claimGenerator`, by default the one `manifest` writes), `validSeconds`
/// (default one year) and `now`.
///
/// With `seedB64`, the DID's Ed25519 seed, the answer is `{"assertion",
/// "resource"}`: the `vouch.identity` assertion as JSON text, for
/// `manifest`. The credential carries two proofs by default, Ed25519 and
/// ML-DSA: give the identity's ML-DSA key as `mldsaSecretKey` and
/// `mldsaPublicKey`. `"postQuantum": false` signs with the Ed25519 key
/// alone. For a key held elsewhere, give `publicKeyB64` instead, with
/// `"postQuantum": false`: that key signs the Ed25519 proof alone. The
/// answer is then `{"unsigned", "signingInput", "issuedAt", "resource"}`.
/// Sign the 64 bytes of `signingInput`, and call again with the same members,
/// `issuedAt` from that answer, `unsigned` as it came and `signatureB64`. The
/// signature is checked before the assertion is given back.
pub(crate) fn identity_bind_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, BIND_MEMBERS)?;
    let (now, now_ns) = now_member(members)?;
    let (mut identity, resource) = bound_identity(members, now_ns)?;
    let valid_seconds = match members.get("validSeconds") {
        None => DEFAULT_IDENTITY_VALID_SECONDS,
        Some(v) => v
            .as_i64()
            .filter(|s| *s > 0)
            .ok_or_else(|| bad(issuance::INVALID_VALID_SECONDS))?,
    };
    let issue = IssueRequest {
        issuer_did: identity.did.clone(),
        intent: intent_for(&resource),
        now: now.into(),
        valid_seconds: Some(valid_seconds),
        ..Default::default()
    };
    let has = |name: &str| members.contains_key(name);
    let post_quantum = optional_flag(members, "postQuantum", true)?;
    let mldsa_given = has("mldsaSecretKey") || has("mldsaPublicKey");
    let credential = match (has("seedB64"), has("publicKeyB64")) {
        (true, false) => {
            if has("unsigned") || has("signatureB64") {
                return Err(bad(
                    "\"unsigned\" and \"signatureB64\" go with \"publicKeyB64\"",
                ));
            }
            let seed = seed_member(members, "seedB64")?;
            match (post_quantum, mldsa_given) {
                (false, false) => issuance::issue_credential(&issue, &seed[..])?,
                (false, true) => {
                    return Err(bad(
                        "the ML-DSA key goes with \"postQuantum\" left out or true",
                    ))
                }
                (true, false) => return Err(bad(BIND_NEEDS_MLDSA)),
                (true, true) => {
                    let secret = bytes_member(members, "mldsaSecretKey")?;
                    let public = bytes_member(members, "mldsaPublicKey")?;
                    let pair =
                        crate::pq::MlDsaKeyPair::from_bytes(&secret, &public).map_err(|_| {
                            bad("\"mldsaSecretKey\" and \"mldsaPublicKey\" are not one ML-DSA key")
                        })?;
                    issuance::issue_credential_set(&issue, &seed[..], Some(&pair), None)?
                }
            }
        }
        (false, true) => {
            if post_quantum || mldsa_given {
                return Err(bad(BIND_HELD_ELSEWHERE));
            }
            let key = bytes_member(members, "publicKeyB64")?;
            match (has("unsigned"), has("signatureB64")) {
                (false, false) => {
                    let prepared = issuance::prepare_signing(&issue)?;
                    let unsigned = json!({
                        "credential": prepared["credential"],
                        "proof": prepared["proof"],
                    });
                    return Ok(json!({
                        "unsigned": unsigned.to_string(),
                        "signingInput": prepared["signingInput"],
                        "issuedAt": identity.issued_at,
                        "resource": resource,
                    }));
                }
                (true, true) => finish_signed(members, &key, &identity.did, &resource, now)?,
                _ => return Err(bad("give \"unsigned\" and \"signatureB64\" together")),
            }
        }
        _ => return Err(bad("give \"seedB64\" or \"publicKeyB64\", one of them")),
    };
    identity.credential = Some(credential);
    Ok(json!({
        "assertion": identity.to_assertion().to_string(),
        "resource": resource,
    }))
}

/// The credential a key held elsewhere signed, once its signature verifies
/// and it is the one for this identity.
fn finish_signed(
    members: &Map<String, Value>,
    key: &[u8],
    did: &str,
    resource: &str,
    now: &str,
) -> Result<Value> {
    if let Some(problem) = issuance::did_key_mismatch(did, key) {
        return Err(bad(problem));
    }
    let unsigned = parse_json_no_duplicates(text_member(members, "unsigned")?)?;
    let parts = object(&unsigned, &["credential", "proof"])?;
    let (Some(Value::Object(credential)), Some(Value::Object(proof))) =
        (parts.get("credential"), parts.get("proof"))
    else {
        return Err(bad("\"unsigned\" is not what the first call gave"));
    };
    let subject = credential.get("credentialSubject");
    let intent = subject.and_then(|s| s.get("intent"));
    if intent != Some(&intent_for(resource)) || credential.get("issuer") != Some(&json!(did)) {
        return Err(bad("\"unsigned\" is not for this identity"));
    }
    if proof.contains_key("proofValue") || credential.contains_key("proof") {
        return Err(bad("\"unsigned\" is not what the first call gave"));
    }
    let signature = bytes_member(members, "signatureB64")?;
    if signature.len() != 64 {
        return Err(bad("\"signatureB64\" must be a 64-byte Ed25519 signature"));
    }
    let mut proof = proof.clone();
    proof.insert(
        "proofValue".into(),
        json!(format!("z{}", bs58::encode(&signature[..]).into_string())),
    );
    let mut signed = credential.clone();
    signed.insert("proof".into(), Value::Object(proof));
    let signed = Value::Object(signed);
    let mut input = DecisionInput::new(signed.clone(), now);
    input.public_key = Some(KeyEntry::Ed25519(key.to_vec()));
    input.expected_resource = Some(resource.into());
    input.check_status = false;
    // A key held elsewhere signs the Ed25519 proof alone: the caller opted
    // out of post-quantum for it.
    input.require_post_quantum = false;
    let decision = decision::decide(&input)?;
    if !decision.valid {
        return Err(bad(format!(
            "the signature does not check out: {}",
            decision.reason.unwrap_or_default()
        )));
    }
    Ok(signed)
}

// ---------------------------------------------------------------------------
// manifest
// ---------------------------------------------------------------------------

/// The manifest definition for a C2PA builder.
///
/// The request is `{"fn": "manifest", "media": "image" | "audio", "title",
/// "format", "identity", "did", "displayName", "creativeWorkName",
/// "covenant", "now"}`. `identity` is the assertion `identityBind` gave, as
/// text. Without it, give `did` and `displayName`: the identity is then only
/// claimed, and no verifier shows it as the signer. `format` is the file's
/// media type (an image without one is written as
/// "application/octet-stream"). `creativeWorkName` names an image's work.
/// `covenant` is a covenant assertion as text, for audio only.
///
/// The answer is `{"manifest", "claimGenerator", "warning"}`: the definition
/// as JSON text, and the claim generator a verifier reads from it. Sign the
/// file with a certificate whose fingerprint the identity was bound to, and
/// with the same title.
pub(crate) fn manifest_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &[
            "fn",
            "media",
            "title",
            "format",
            "identity",
            "did",
            "displayName",
            "creativeWorkName",
            "covenant",
            "now",
        ],
    )?;
    let media = media_member(members)?;
    let title = text_member(members, "title")?;
    let (_, now_ns) = now_member(members)?;
    let (assertion, did, name, bound) = match optional_text(members, "identity")? {
        Some(text) => {
            if members.contains_key("did") || members.contains_key("displayName") {
                return Err(bad(
                    "give \"identity\", or \"did\" and \"displayName\", not both",
                ));
            }
            let assertion = parse_json_no_duplicates(text)?;
            let label = assertion.get("label").and_then(Value::as_str);
            let data = assertion.get("data").and_then(Value::as_object);
            let did = data.and_then(|d| d.get("did")).and_then(Value::as_str);
            let name = data
                .and_then(|d| d.get("display_name"))
                .and_then(Value::as_str);
            let (Some(IDENTITY_LABEL), Some(did), Some(name)) = (label, did, name) else {
                return Err(bad("\"identity\" is not a vouch.identity assertion"));
            };
            let bound =
                data.is_some_and(|d| d.get("vouch_credential").is_some_and(Value::is_object));
            (assertion.clone(), did.to_string(), name.to_string(), bound)
        }
        None => {
            let did = text_member(members, "did")?;
            let name = text_member(members, "displayName")?;
            let identity = Identity {
                did: did.into(),
                display_name: name.into(),
                email: None,
                credential_type: "FREE".into(),
                issued_at: Some(py_isoformat(now_ns)?),
                expires_at: None,
                credential: None,
                version: Version::Absent,
            };
            (identity.to_assertion(), did.into(), name.into(), false)
        }
    };
    let format = optional_text(members, "format")?;
    let covenant = match optional_text(members, "covenant")? {
        None => None,
        Some(_) if media == "image" => return Err(bad("a covenant is for audio only")),
        Some(text) => {
            let covenant = parse_json_no_duplicates(text)?;
            let fits = covenant.get("label").and_then(Value::as_str) == Some(COVENANT_LABEL)
                && covenant.get("data").is_some_and(Value::is_object);
            if !fits {
                return Err(bad("\"covenant\" is not a vouch.covenant assertion"));
            }
            Some(covenant)
        }
    };
    let author = json!([{"@type": "Person", "name": name, "identifier": did}]);
    let info = json!([{"name": GENERATOR_NAME, "version": GENERATOR_VERSION}]);
    let mut manifest = Map::new();
    let warning = if media == "image" {
        let mut work = Map::new();
        work.insert("@context".into(), json!("https://schema.org"));
        work.insert("@type".into(), json!("CreativeWork"));
        work.insert("author".into(), author);
        if let Some(n) = optional_text(members, "creativeWorkName")? {
            work.insert("name".into(), json!(n));
        }
        manifest.insert("claim_generator".into(), json!(CLAIM_GENERATOR));
        manifest.insert("claim_generator_info".into(), info);
        manifest.insert("title".into(), json!(title));
        manifest.insert(
            "format".into(),
            json!(format.unwrap_or("application/octet-stream")),
        );
        let action = created_action(CLAIM_GENERATOR, py_isoformat(now_ns)?);
        manifest.insert(
            "assertions".into(),
            json!([
                {"label": "c2pa.actions", "data": {"actions": [action]}},
                {"label": "stds.schema-org.CreativeWork", "data": work},
                assertion,
            ]),
        );
        Value::Null
    } else {
        if members.contains_key("creativeWorkName") {
            return Err(bad("\"creativeWorkName\" is for images only"));
        }
        let when = issuance::format_protocol_time(now_ns)?;
        let action = created_action(CLAIM_GENERATOR_AUDIO, when);
        let mut assertions = vec![
            json!({"label": "c2pa.actions", "data": {"actions": [action]}}),
            assertion,
            json!({"label": "stds.schema-org.CreativeWork", "data": {
                "@context": "https://schema.org/",
                "@type": "AudioObject",
                "author": author,
            }}),
        ];
        let warning = match (&covenant, bound) {
            (Some(_), false) => json!(WARNING_COVENANT_NOT_VOUCHED),
            _ => Value::Null,
        };
        assertions.extend(covenant);
        manifest.insert("claim_generator".into(), json!(CLAIM_GENERATOR_AUDIO));
        manifest.insert("claim_generator_info".into(), info);
        manifest.insert("title".into(), json!(title));
        manifest.insert("assertions".into(), Value::Array(assertions));
        if let Some(f) = format {
            manifest.insert("format".into(), json!(f));
        }
        warning
    };
    Ok(json!({
        "manifest": Value::Object(manifest).to_string(),
        "claimGenerator": CLAIM_GENERATOR,
        "warning": warning,
    }))
}

/// The note on a covenant whose identity no credential ties to the file.
pub const WARNING_COVENANT_NOT_VOUCHED: &str = "the covenant is signed without a Vouch \
     Protocol credential for the signer, so verifiers do not treat its yes answers as the \
     owner's";

fn created_action(software_agent: &str, when: String) -> Value {
    json!({
        "action": "c2pa.created",
        "when": when,
        "softwareAgent": software_agent,
        "digitalSourceType": DIGITAL_SOURCE_TYPE,
    })
}

// ---------------------------------------------------------------------------
// selfCheck
// ---------------------------------------------------------------------------

/// Whether a file that was just signed reads back as it should: its own
/// manifest has a sound signature and matching hashes. Whether a verifier
/// trusts the certificate is the verifier's call, so a missing trust anchor
/// alone is fine here.
///
/// The request is `{"fn": "selfCheck", "report", "embedded", "readError"}`:
/// what the host's C2PA reader said about the signed file (`report` null
/// when it could not read it, with `readError` saying why). The answer is
/// `{"ok", "reason"}`.
pub(crate) fn self_check_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "report", "embedded", "readError"])?;
    let report = match members.get("report") {
        Some(Value::String(r)) => Some(r.as_str()),
        Some(Value::Null) => None,
        _ => return Err(bad("\"report\" must be the reader's JSON text or null")),
    };
    let embedded = optional_flag(members, "embedded", report.is_some())?;
    let read_error = optional_text(members, "readError")?;
    let unread = |why: &str| json!({"ok": false, "reason": format!("the signed manifest could not be read: {why}")});
    if !embedded && (report.is_some() || members.contains_key("embedded")) {
        return Ok(unread(REASON_REMOTE_MANIFEST));
    }
    let Some(report) = report else {
        return Ok(match read_error {
            Some(e) => unread(e),
            None => json!({"ok": false, "reason": "the signed manifest could not be read"}),
        });
    };
    let report = match read_report(report) {
        Ok(r) => r,
        Err(why) => return Ok(unread(why)),
    };
    Ok(match self_check_problem(&report) {
        Some(problem) => json!({"ok": false, "reason": problem}),
        None => json!({"ok": true, "reason": null}),
    })
}

// ---------------------------------------------------------------------------
// c2paStep: the rounds
// ---------------------------------------------------------------------------

/// Why a walk stops before it is done.
enum Stop {
    /// The host answers this and calls again.
    Need(Value),
    Error(CoreError),
}

impl From<CoreError> for Stop {
    fn from(e: CoreError) -> Self {
        Stop::Error(e)
    }
}

type Walk<T> = core::result::Result<T, Stop>;

/// What the host answered, and what this round's walk used of it. Each call
/// walks again from the start, so an answer counts only when the walk asks
/// for it, and anything else the host gives is refused.
struct Answers<'a> {
    given: &'a Map<String, Value>,
    used: Vec<(&'static str, String)>,
    rounds: usize,
}

const ANSWER_KINDS: &[&str] = &[
    "content",
    "storeB64",
    "storeReason",
    "mayHoldManifest",
    "audioType",
    "secondReport",
    "signatures",
    "documents",
    "statusLists",
];
const MAPPED: &[&str] = &["content", "signatures", "documents", "statusLists"];
/// The members of the `manifestStore` answer that come with `storeB64`.
const STORE_FACTS: &[&str] = &["storeReason", "mayHoldManifest", "audioType"];

impl<'a> Answers<'a> {
    fn read(value: Option<&'a Value>) -> Result<Self> {
        let given = value
            .and_then(Value::as_object)
            .ok_or_else(|| bad("\"answers\" must be an object"))?;
        for (kind, answer) in given {
            if !ANSWER_KINDS.contains(&kind.as_str()) {
                return Err(bad(format!(
                    "\"answers\" holds a member this rule does not know. It takes: {}",
                    ANSWER_KINDS.join(", ")
                )));
            }
            if MAPPED.contains(&kind.as_str()) && !answer.is_object() {
                return Err(bad(format!("\"answers.{kind}\" must be an object")));
            }
        }
        Ok(Answers {
            given,
            used: Vec::new(),
            rounds: 1,
        })
    }

    fn get(&self, kind: &str, name: &str) -> Option<&'a Value> {
        match self.given.get(kind)? {
            Value::Object(m) if MAPPED.contains(&kind) => m.get(name),
            v if name.is_empty() => Some(v),
            _ => None,
        }
    }

    /// The answers for `names` of `kind`, or a stop that asks for them.
    fn ask(&mut self, kind: &'static str, names: &[String], need: Value) -> Walk<Vec<&'a Value>> {
        let here: Vec<&'a Value> = names.iter().filter_map(|n| self.get(kind, n)).collect();
        if here.len() == names.len() {
            self.rounds += 1;
            if self.rounds > crate::rule_text::MAX_HOST_ROUNDS {
                return Err(Stop::Error(bad("the check needs too many rounds")));
            }
            self.used.extend(names.iter().map(|n| (kind, n.clone())));
            return Ok(here);
        }
        if !here.is_empty() {
            return Err(Stop::Error(bad("the host left out an answer")));
        }
        Err(Stop::Need(need))
    }

    fn one(&mut self, kind: &'static str, name: &str, need: Value) -> Walk<&'a Value> {
        Ok(self.ask(kind, &[name.to_string()], need)?[0])
    }

    /// Refuses an answer the walk did not ask for.
    fn all_used(&self) -> Result<()> {
        for (kind, answer) in self.given {
            let kind = kind.as_str();
            let used = |name: &str| self.used.iter().any(|(k, n)| *k == kind && n == name);
            let ok = match answer {
                Value::Object(m) if MAPPED.contains(&kind) => m.keys().all(|n| used(n)),
                _ if STORE_FACTS.contains(&kind) => self.used.iter().any(|(k, _)| *k == "storeB64"),
                _ => used(""),
            };
            if !ok {
                return Err(bad("the host gave an answer that was not asked for"));
            }
        }
        Ok(())
    }
}

/// An answer that is a JSON object, given as an object or as text. Anything
/// else counts as a failed fetch.
fn object_or_text(answer: &Value) -> Option<Value> {
    match answer {
        Value::Object(_) => Some(answer.clone()),
        Value::String(text) => parse_json_no_duplicates(text).ok().filter(Value::is_object),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// c2paStep: the check
// ---------------------------------------------------------------------------

struct Request<'a> {
    mime: &'a str,
    media: &'a str,
    can_fetch: bool,
    check_status: bool,
    now: &'a str,
    /// Refuse an identity credential without a post-quantum proof.
    require_post_quantum: bool,
    /// ML-DSA keys the host pinned, by DID.
    mldsa_keys: alloc::collections::BTreeMap<String, Vec<u8>>,
}

/// The answer when everything is known.
#[derive(Default)]
struct Outcome {
    valid: bool,
    reason: Option<String>,
    state: Value,
    failure_codes: Vec<String>,
    identity: Option<Identity>,
    claimed: Option<Identity>,
    identity_reason: Option<String>,
    identity_version: Option<i64>,
    title: Option<String>,
    claim_generator: Option<String>,
    signed_at: Option<Value>,
    covered: bool,
    warnings: Vec<&'static str>,
    covenant: Option<String>,
    earlier_covenants: Vec<String>,
    covenant_reason: Option<String>,
}

impl Outcome {
    fn unread(reason: String, covenant_reason: Option<String>) -> Self {
        Outcome {
            reason: Some(reason),
            covenant_reason,
            ..Default::default()
        }
    }

    fn to_json(&self) -> Value {
        // The manifest fields that have a value and no verified identity covers.
        let mut unverified = Vec::new();
        if self.title.is_some() && !self.covered {
            unverified.push("title");
        }
        if self.claim_generator.is_some() && !self.covered {
            unverified.push("claimGenerator");
        }
        if self.signed_at.as_ref().is_some_and(|v| !v.is_null()) {
            unverified.push("signedAt");
        }
        json!({
            "next": "done",
            "valid": self.valid,
            "reason": self.reason,
            "state": self.state,
            "failureCodes": self.failure_codes,
            "identityVerified": self.identity.is_some(),
            "identity": self.identity.as_ref().map(Identity::to_json),
            "claimedIdentity": self.claimed.as_ref().map(Identity::to_json),
            "identityReason": self.identity_reason,
            "identityVersion": self.identity_version,
            "title": self.title,
            "claimGenerator": self.claim_generator,
            "signedAt": self.signed_at.as_ref().and_then(Value::as_str),
            "unverifiedFields": unverified,
            "warnings": self.warnings,
            "covenant": self.covenant,
            "earlierCovenants": self.earlier_covenants,
            "covenantReason": self.covenant_reason,
        })
    }
}

/// One round of checking a file. The answer's `next` is `need` or `done`.
///
/// The request is `{"fn": "c2paStep", "report", "embedded", "readError",
/// "noManifest", "mime", "media", "canFetch", "checkStatus", "now",
/// "answers"}`:
///
/// - `report`: the host's C2PA reader's JSON report of the file, as text, or
///   null when it could not read the file. Then `readError` says why, and
///   `noManifest` says the reader looked into the file and found no
///   manifest. The core then asks for `manifestStore` over the bytes and
///   counts the file as one with no covenant only when the bytes agree.
/// - `embedded`: whether the reader read a manifest kept in the file.
/// - `mime`, `media` ("image" or "audio"), `now`.
/// - `canFetch`: the host may fetch DID documents. `checkStatus`: check the
///   credential's status list.
/// - `requirePostQuantum` (default true): refuse an identity credential that
///   carries no post-quantum proof. `mldsaKeys`: `{DID: ML-DSA Multikey}`,
///   the ML-DSA keys you pinned (a did:key names only its Ed25519 key). A
///   known ML-DSA key always requires its proof.
/// - `answers`: what the host has answered so far, `{}` at first. A failed
///   answer is null. Give every answer again in every round, and nothing that
///   was not asked for.
///
/// `need` asks for one of: `{"content": 3}` or `{"content": 2}` (the image's
/// pixel digest of that version, in `answers.content["3"]`); `{"store":
/// true}` (`manifestStore` over the file: its `storeB64`, `storeReason`,
/// `mayHoldManifest` and `audioType`, as they are);
/// `{"readAgain": true}` (the reader's report for the file read together
/// with that store, in `answers.secondReport`); `{"signature": {"id", "alg",
/// "leafDerB64", "dataB64", "signatureB64"}}` (check it with the certificate's
/// key; `answers.signatures[id]` is true, false or null); `{"documents":
/// [did]}`; `{"statusLists": [url]}`.
///
/// The order is fixed. The report must say Valid or Trusted with no failure
/// code, for a manifest kept in the file. Then the store is taken from the
/// file; a file of a type read here whose store is not found is refused. Then
/// the identity: the pixels of an image, the reader's second read of the
/// store, which must match the first, and the signing certificate, which
/// must have made the claim's signature. Only then is the identity's
/// credential checked, against the resource worked out from what was read.
pub(crate) fn c2pa_step_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &[
            "fn",
            "report",
            "readError",
            "noManifest",
            "embedded",
            "mime",
            "media",
            "canFetch",
            "checkStatus",
            "requirePostQuantum",
            "mldsaKeys",
            "now",
            "answers",
        ],
    )?;
    let report = match members.get("report") {
        Some(Value::String(r)) => Some(r.as_str()),
        Some(Value::Null) => None,
        _ => return Err(bad("\"report\" must be the reader's JSON text or null")),
    };
    let embedded = match (report, members.get("embedded")) {
        (_, Some(Value::Bool(b))) => Some(*b),
        (None, None) => None,
        _ => return Err(bad("\"embedded\" must be true or false")),
    };
    let req = Request {
        mime: text_member(members, "mime")?,
        media: media_member(members)?,
        can_fetch: flag(members, "canFetch")?,
        check_status: flag(members, "checkStatus")?,
        now: now_member(members)?.0,
        require_post_quantum: optional_flag(members, "requirePostQuantum", true)?,
        mldsa_keys: mldsa_keys_member(members)?,
    };
    let read_error = optional_text(members, "readError")?;
    let no_manifest = optional_flag(members, "noManifest", false)?;
    let mut answers = Answers::read(members.get("answers"))?;

    let outcome = match (report, embedded) {
        (_, Some(false)) => Ok(Outcome::unread(
            REASON_REMOTE_MANIFEST.into(),
            Some(format!(
                "the file could not be checked: {REASON_REMOTE_MANIFEST}"
            )),
        )),
        (None, _) => {
            let reason = match read_error {
                Some(e) => format!("No readable C2PA manifest: {e}"),
                None => "No readable C2PA manifest".into(),
            };
            if no_manifest {
                no_manifest_outcome(&req, reason, &mut answers)
            } else {
                let covenant_reason = Some(format!("the file could not be checked: {reason}"));
                Ok(Outcome::unread(reason, covenant_reason))
            }
        }
        (Some(text), _) => match read_report(text) {
            Err(why) => {
                let reason = format!("No readable C2PA manifest: {why}");
                let covenant_reason = Some(format!("the file could not be checked: {reason}"));
                Ok(Outcome::unread(reason, covenant_reason))
            }
            Ok(report) => check(&req, &report, &mut answers),
        },
    };
    match outcome {
        Ok(outcome) => {
            answers.all_used()?;
            Ok(outcome.to_json())
        }
        Err(Stop::Need(need)) => {
            answers.all_used()?;
            Ok(json!({"next": "need", "need": need}))
        }
        Err(Stop::Error(e)) => Err(e),
    }
}

/// A file the reader found no manifest in. The core looks at the bytes
/// itself (through `manifestStore`) before it counts the file as one with no
/// covenant: bytes that hold the start of a manifest store, a covenant label
/// or a reference to a manifest stored at a web address may hold a covenant,
/// and a sound file whose bytes are of another kind than its name says was
/// not looked into the right way.
fn no_manifest_outcome(
    req: &Request<'_>,
    reason: String,
    answers: &mut Answers<'_>,
) -> Walk<Outcome> {
    let store = answers.one("storeB64", "", json!({"store": true}))?;
    let may_hold = match answers.given.get("mayHoldManifest") {
        Some(Value::Bool(b)) => *b,
        _ => {
            return Err(Stop::Error(bad(
                "\"answers.mayHoldManifest\" must be true or false, as manifestStore gives it",
            )))
        }
    };
    let audio_type = match answers.given.get("audioType") {
        Some(Value::String(t)) => Some(t.as_str()),
        Some(Value::Null) => None,
        _ => {
            return Err(Stop::Error(bad(
                "\"answers.audioType\" must be text or null, as manifestStore gives it",
            )))
        }
    };
    let covenant_reason = if may_hold || !store.is_null() {
        Some(format!("the file could not be checked: {reason}"))
    } else if req.media == "audio" && audio_type != Some(manifest_store::plain_audio_type(req.mime))
    {
        Some(format!(
            "the file is not what its type says (a {} file), so it could not be checked",
            shown(req.mime, 40)
        ))
    } else {
        None
    };
    Ok(Outcome::unread(reason, covenant_reason))
}

/// The check of a file whose reader gave a report.
fn check(
    req: &Request<'_>,
    report: &Map<String, Value>,
    answers: &mut Answers<'_>,
) -> Walk<Outcome> {
    let state = report.get("validation_state");
    let failures = failure_codes(report);
    let active = active_manifest(report);
    let title = active
        .and_then(|a| a.get("title"))
        .and_then(Value::as_str)
        .map(String::from);
    let generator = active.and_then(claim_generator);
    let signed_at = active
        .and_then(|a| a.get("signature_info"))
        .and_then(Value::as_object)
        .and_then(|s| s.get("time"))
        .cloned();
    let claimed = extract_identity(active);
    let labelled: Vec<&Map<String, Value>> = assertions_where(active, is_covenant_like);
    let earlier = earlier_covenants(report);
    let redacted = redacts_a_covenant(report);
    let mut out = Outcome {
        state: state.cloned().unwrap_or(Value::Null),
        title,
        claim_generator: active.map(|_| generator.clone().unwrap_or_else(|| "Unknown".into())),
        signed_at,
        claimed: claimed.clone(),
        ..Default::default()
    };

    let good = state
        .and_then(Value::as_str)
        .is_some_and(|s| GOOD_STATES.contains(&s));
    if !good || !failures.is_empty() || active.is_none() {
        let mut reason = format!("C2PA validation failed (state {}", shown_state(state));
        if failures.is_empty() {
            reason.push(')');
        } else {
            reason.push_str(&format!(", failures: {})", failures.join(", ")));
        }
        out.covenant_reason = if redacted {
            Some(COVENANT_TAKEN_OUT.into())
        } else if !labelled.is_empty() || !earlier.is_empty() {
            Some(format!(
                "the file has a covenant, and its manifest is not valid ({reason}). If you trust \
                 the CA that signed it, pass that CA in trust_anchors"
            ))
        } else if self_check_problem(report).is_some() {
            Some(format!(
                "the file's manifest is not valid ({reason}), so nobody can tell whether it held \
                 a covenant"
            ))
        } else {
            None
        };
        out.reason = Some(reason);
        out.failure_codes = failures;
        out.identity_reason = Some(NOT_VALIDATED.into());
        return Ok(out);
    }

    // The store, taken from the file by our own reader.
    let mut store: Option<Vec<u8>> = None;
    if manifest_store::reads_type(req.mime) {
        let given = answers.one("storeB64", "", json!({"store": true}))?;
        let store_reason = answers.given.get("storeReason").and_then(Value::as_str);
        match given {
            Value::String(b64) => {
                let bytes = STANDARD
                    .decode(b64)
                    .map_err(|_| bad("\"answers.storeB64\" must be standard base64"))?;
                store = Some(bytes);
            }
            Value::Null => {
                let reason = match store_reason {
                    Some(manifest_store::NO_STORE) => REASON_REMOTE_MANIFEST.to_string(),
                    Some(why) => {
                        format!("the C2PA manifest store could not be taken from the file: {why}")
                    }
                    None => "the C2PA manifest store could not be taken from the file".into(),
                };
                out.covenant_reason = Some(format!("the file could not be checked: {reason}"));
                out.reason = Some(reason);
                out.identity_reason = Some(NOT_VALIDATED.into());
                return Ok(out);
            }
            _ => {
                return Err(Stop::Error(bad(
                    "\"answers.storeB64\" must be text or null",
                )))
            }
        }
    }
    out.valid = true;
    match claimed {
        None => out.identity_reason = Some(NO_SINGLE_IDENTITY.into()),
        Some(claimed) => {
            let problem =
                identity_problem(req, report, active, store.as_deref(), &claimed, answers)?;
            match problem {
                Some(why) => out.identity_reason = Some(why),
                None => {
                    let version = claimed.version.known().unwrap_or(1);
                    out.identity_version = Some(version);
                    out.covered = version == IDENTITY_VERSION;
                    if version == 1 {
                        out.warnings.push(WARNING_OLDER_IDENTITY);
                    }
                    out.identity = Some(claimed);
                }
            }
        }
    }
    covenant_of(req, &labelled, &earlier, redacted, &mut out);
    Ok(out)
}

/// The covenant-like assertions of every manifest in the report other than
/// the active one: the file's history, for example the owner's covenant in
/// the file this one was made from.
fn earlier_covenants(report: &Map<String, Value>) -> Vec<&Map<String, Value>> {
    let active = report.get("active_manifest").and_then(Value::as_str);
    let Some(manifests) = report.get("manifests").and_then(Value::as_object) else {
        return Vec::new();
    };
    manifests
        .iter()
        .filter(|(label, _)| Some(label.as_str()) != active)
        .flat_map(|(_, manifest)| assertions_where(manifest.as_object(), is_covenant_like))
        .collect()
}

/// Whether a manifest in the report takes a covenant out of another one (a
/// C2PA redaction), or lists a redaction that cannot be read.
fn redacts_a_covenant(report: &Map<String, Value>) -> bool {
    let Some(manifests) = report.get("manifests").and_then(Value::as_object) else {
        return false;
    };
    for manifest in manifests.values() {
        let redactions = match manifest.as_object().and_then(|m| m.get("redactions")) {
            None | Some(Value::Null) => continue,
            Some(Value::Array(list)) => list,
            Some(_) => return true,
        };
        for uri in redactions {
            let Some(uri) = uri.as_str() else {
                return true;
            };
            if percent_decoded(uri).split('/').any(is_covenant_like) {
                return true;
            }
        }
    }
    false
}

/// Text with its `%XX` escapes decoded, as Python's `urllib.parse.unquote`
/// does: bytes that are not UTF-8 become U+FFFD, and a `%` that starts no
/// escape stays as it is.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let hex = |b: u8| (b as char).to_digit(16);
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((high * 16 + low) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The covenant of a valid manifest, or why there is none to use.
///
/// The file's own covenant is handed over only for a sound file whose
/// identity is verified in the current format, since only that format ties
/// the identity to this manifest. The covenants of earlier manifests are
/// handed over too: their no answers count.
fn covenant_of(
    req: &Request<'_>,
    labelled: &[&Map<String, Value>],
    earlier: &[&Map<String, Value>],
    redacted: bool,
    out: &mut Outcome,
) {
    let label = |a: &Map<String, Value>| {
        a.get("label")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let exact_label =
        |a: &Map<String, Value>| is_label(&label(a), COVENANT_LABEL, |c| c.is_ascii_digit());
    let exact: Vec<&&Map<String, Value>> = labelled.iter().filter(|a| exact_label(a)).collect();
    if redacted {
        out.covenant_reason = Some(COVENANT_TAKEN_OUT.into());
    } else if labelled.len() > 1 {
        out.covenant_reason = Some("the manifest has more than one covenant".into());
    } else if exact.len() < labelled.len() {
        out.covenant_reason = Some(format!(
            "the covenant could not be read: its label {} is not one this version knows",
            shown(&label(labelled[0]), 40)
        ));
    } else if let Some(found) = exact.first() {
        match found.get("data") {
            Some(data @ Value::Object(_)) => {
                if req.media != "audio" {
                    out.covenant_reason = Some(COVENANT_NOT_FOR_IMAGES.into());
                } else if out.identity.is_none() || !out.covered {
                    out.covenant_reason = Some(COVENANT_NOT_COVERED.into());
                } else {
                    out.covenant = Some(data.to_string());
                }
            }
            _ => {
                out.covenant_reason = Some(
                    "the covenant could not be read: the covenant assertion is not an object"
                        .into(),
                )
            }
        }
    }
    if out.covenant_reason.is_some() {
        out.covenant = None;
        return;
    }
    for assertion in earlier {
        if !exact_label(assertion) {
            out.covenant_reason = Some(format!(
                "a covenant in an earlier manifest of the file could not be read: its label {} \
                 is not one this version knows",
                shown(&label(assertion), 40)
            ));
        } else {
            let data = assertion.get("data").unwrap_or(&Value::Null);
            match crate::covenant::Covenant::read(data) {
                Ok(_) => out.earlier_covenants.push(data.to_string()),
                Err(why) => {
                    out.covenant_reason = Some(format!(
                        "a covenant in an earlier manifest of the file could not be read: {why}"
                    ))
                }
            }
        }
        if out.covenant_reason.is_some() {
            out.covenant = None;
            out.earlier_covenants.clear();
            return;
        }
    }
}

/// Why the claimed identity is not tied to this file and manifest, or None.
fn identity_problem(
    req: &Request<'_>,
    report: &Map<String, Value>,
    active: Option<&Map<String, Value>>,
    store: Option<&[u8]>,
    claimed: &Identity,
    answers: &mut Answers<'_>,
) -> Walk<Option<String>> {
    let Some(credential) = &claimed.credential else {
        return Ok(Some(
            "no Vouch Protocol credential from the DID ties it to this file".into(),
        ));
    };
    let expected = match claimed.version.known() {
        Some(1) => {
            if req.media != "image" {
                return Ok(Some(
                    "an identity in the older format can only be checked on an image".into(),
                ));
            }
            let Some(pixels) = pixel_digest(answers, "2")? else {
                return Ok(Some(PIXELS_UNREAD.into()));
            };
            resource_v1(claimed, &pixels)
        }
        Some(_) => {
            let content = if req.media == "image" {
                match pixel_digest(answers, "3")? {
                    Some(pixels) => Some(pixels),
                    None => return Ok(Some(PIXELS_UNREAD.into())),
                }
            } else {
                None
            };
            let signer = match claim_signer(report, active, store, answers)? {
                Ok(signer) => signer,
                Err(why) => {
                    return Ok(Some(format!(
                        "the certificate that signed the manifest could not be read: {why}"
                    )))
                }
            };
            let title = active.and_then(|a| a.get("title")).and_then(Value::as_str);
            let generator = active.and_then(claim_generator);
            resource_v2(
                claimed,
                &Binding {
                    media: req.media,
                    content: content.as_deref(),
                    claim_signer: &signer,
                    title,
                    claim_generator: generator.as_deref(),
                },
            )
        }
        None => {
            return Ok(Some(
                "the identity is in a format this version of Vouch Protocol cannot check".into(),
            ))
        }
    };
    verify_credential(req, credential, expected, &claimed.did, answers)
}

/// The image's pixel digest of `version`, or None when the host could not
/// read the pixels.
fn pixel_digest(answers: &mut Answers<'_>, version: &str) -> Walk<Option<String>> {
    let number: u8 = if version == "2" { 2 } else { 3 };
    match answers.one("content", version, json!({"content": number}))? {
        Value::Null => Ok(None),
        Value::String(hex)
            if hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(Some(hex.clone()))
        }
        _ => Err(Stop::Error(bad(
            "a pixel digest must be 64 lowercase hex digits or null",
        ))),
    }
}

/// The fingerprint of the certificate that signed the active manifest's
/// claim. It counts only when the host's reader, given exactly that store
/// and the file, reports what it reported for the file, and when the
/// certificate's key made the claim's signature.
fn claim_signer(
    report: &Map<String, Value>,
    active: Option<&Map<String, Value>>,
    store: Option<&[u8]>,
    answers: &mut Answers<'_>,
) -> Walk<core::result::Result<String, String>> {
    let Some(label) = report.get("active_manifest").and_then(Value::as_str) else {
        return Ok(Err("the manifest store has no active manifest".into()));
    };
    let Some(store) = store else {
        return Ok(Err(manifest_store::TYPE_NOT_READ.into()));
    };
    let second = match answers.one("secondReport", "", json!({"readAgain": true}))? {
        Value::String(text) => read_report(text).ok(),
        Value::Null => None,
        _ => {
            return Err(Stop::Error(bad(
                "\"answers.secondReport\" must be text or null",
            )))
        }
    };
    let Some(second) = second else {
        return Ok(Err("the manifest store could not be checked again".into()));
    };
    if &second != report {
        return Ok(Err(
            "the manifest store found is not the one the reader checked".into(),
        ));
    }
    let signed = match manifest_store::claim_signature(store, label) {
        Ok(signed) => signed,
        Err(why) => return Ok(Err(why)),
    };
    match manifest_store::check_claim_signature(&signed) {
        Err(why) => return Ok(Err(why)),
        Ok(SignatureCheck::Holds) => {}
        Ok(SignatureCheck::Host(alg)) => {
            let mut h = Sha256::new();
            for part in [&signed.leaf[..], &signed.data, &signed.signature] {
                h.update((part.len() as u64).to_be_bytes());
                h.update(part);
            }
            h.update(alg.name());
            let id = crate::rule_text::hex(&h.finalize()[..16]);
            let need = json!({"signature": {
                "id": id,
                "alg": alg.name(),
                "leafDerB64": STANDARD.encode(&signed.leaf),
                "dataB64": STANDARD.encode(&signed.data),
                "signatureB64": STANDARD.encode(&signed.signature),
            }});
            match answers.one("signatures", &id, need)? {
                Value::Bool(true) => {}
                Value::Bool(false) => return Ok(Err(manifest_store::signature_refused())),
                Value::Null => {
                    return Ok(Err(
                        "the manifest signature could not be checked by the host".into(),
                    ))
                }
                _ => {
                    return Err(Stop::Error(bad(
                        "a signature answer must be true, false or null",
                    )))
                }
            }
        }
    }
    let Some(certificate) = der::certificate(&signed.leaf) else {
        return Ok(Err("the signing certificate could not be read".into()));
    };
    let serial = active
        .and_then(|a| a.get("signature_info"))
        .and_then(Value::as_object)
        .and_then(|s| s.get("cert_serial_number"));
    match serial {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if *s == certificate.serial => {}
        Some(_) => {
            return Ok(Err(
                "the certificate found is not the one the reader checked".into(),
            ))
        }
    }
    Ok(Ok(der::fingerprint(&signed.leaf)))
}

/// Checks the identity's credential: issued by the identity's DID, for the
/// resource worked out from what was read. None when it holds, else why not.
fn verify_credential(
    req: &Request<'_>,
    credential: &Value,
    expected: String,
    did: &str,
    answers: &mut Answers<'_>,
) -> Walk<Option<String>> {
    let does_not =
        |reason: &str| Some(format!("the identity credential does not verify: {reason}"));
    let mut input = DecisionInput::new(credential.clone(), req.now);
    input.expected_resource = Some(expected);
    input.check_status = req.check_status;
    input.require_post_quantum = req.require_post_quantum;
    input.mldsa_keys = req.mldsa_keys.clone();
    // The media names this one signer.
    input.callers_by_name = Some(vec![did.into()]);

    let Ok(plan) = decision::fetch_plan(&input, FetchPhase::Documents) else {
        return Ok(Some(NOT_CHECKED.into()));
    };
    if let Some(refusal) = &plan.refusal {
        return Ok(does_not(refusal));
    }
    // The host is asked for did:web documents.
    let wanted: Vec<String> = plan
        .dids
        .iter()
        .filter(|d| d.starts_with("did:web:"))
        .cloned()
        .collect();
    if req.can_fetch && !wanted.is_empty() {
        let docs = answers.ask("documents", &wanted, json!({"documents": wanted}))?;
        for (did, answer) in wanted.iter().zip(docs) {
            if let Some(document) = object_or_text(answer) {
                input.documents.insert(did.clone(), document);
            }
        }
    }
    if req.check_status {
        let Ok(plan) = decision::fetch_plan(&input, FetchPhase::StatusLists) else {
            return Ok(Some(NOT_CHECKED.into()));
        };
        if let Some(refusal) = &plan.refusal {
            return Ok(does_not(refusal));
        }
        if !plan.status_lists.is_empty() {
            let urls = plan.status_lists;
            let lists = answers.ask("statusLists", &urls, json!({"statusLists": urls}))?;
            for (url, answer) in urls.iter().zip(lists) {
                if let Some(list) = object_or_text(answer) {
                    input.status_lists.insert(url.clone(), list);
                }
            }
        }
    }
    let Ok(decision) = decision::decide(&input) else {
        return Ok(Some(NOT_CHECKED.into()));
    };
    if !decision.valid {
        return Ok(does_not(decision.reason.as_deref().unwrap_or_default()));
    }
    let issuer = decision
        .passport
        .as_ref()
        .and_then(|p| p.get("issuer"))
        .and_then(Value::as_str);
    if issuer != Some(did) {
        return Ok(Some(
            "the identity credential was issued by another DID".into(),
        ));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified_identity(version: i64) -> Identity {
        Identity {
            did: "did:key:z6Mkvictim".into(),
            display_name: "Asha".into(),
            email: None,
            credential_type: "FREE".into(),
            issued_at: None,
            expires_at: None,
            credential: Some(json!({})),
            version: Version::Number(json!(version)),
        }
    }

    fn covenant_for(media: &str, version: Option<i64>) -> Outcome {
        let req = Request {
            mime: "audio/wav",
            media,
            can_fetch: false,
            check_status: false,
            now: "2026-12-24T10:00:00Z",
            require_post_quantum: true,
            mldsa_keys: Default::default(),
        };
        let covenant = json!({"label": "vouch.covenant", "data": {"policies": {}}});
        let mut out = Outcome {
            valid: true,
            identity: version.map(verified_identity),
            covered: version == Some(IDENTITY_VERSION),
            ..Default::default()
        };
        covenant_of(&req, &[covenant.as_object().unwrap()], &[], false, &mut out);
        out
    }

    #[test]
    fn a_covenant_needs_a_current_identity_on_a_sound_file() {
        let out = covenant_for("audio", Some(2));
        assert!(out.covenant.is_some());
        assert_eq!(out.covenant_reason, None);
        // A format 1 identity ties nothing but the pixels, so it vouches for
        // no covenant, on an image or on sound.
        for (media, version) in [
            ("image", Some(1)),
            ("image", Some(2)),
            ("image", None),
            ("audio", Some(1)),
            ("audio", None),
        ] {
            let out = covenant_for(media, version);
            assert_eq!(out.covenant, None, "{media} {version:?}");
            assert!(out.covenant_reason.is_some(), "{media} {version:?}");
        }
    }

    #[test]
    fn percent_escapes_are_read_as_python_reads_them() {
        assert_eq!(percent_decoded("vouch%2Ecovenant"), "vouch.covenant");
        assert_eq!(percent_decoded("a%2"), "a%2");
        assert_eq!(percent_decoded("a%zz%41"), "a%zzA");
        assert_eq!(percent_decoded("%ff"), "\u{fffd}");
    }

    #[test]
    fn isoformat_is_python_s() {
        let ns = parse_protocol_time_ns("2026-12-24T14:05:06Z").unwrap();
        assert_eq!(py_isoformat(ns).unwrap(), "2026-12-24T14:05:06+00:00");
        assert_eq!(
            py_isoformat(ns + 123_456_789).unwrap(),
            "2026-12-24T14:05:06.123456+00:00"
        );
        assert_eq!(
            py_isoformat(ns + 1_000).unwrap(),
            "2026-12-24T14:05:06.000001+00:00"
        );
    }

    #[test]
    fn labels_are_read_as_python_reads_them() {
        let ascii = |c: char| c.is_ascii_digit();
        assert!(is_label("vouch.identity", IDENTITY_LABEL, ascii));
        assert!(is_label("vouch.identity__12", IDENTITY_LABEL, ascii));
        assert!(!is_label("vouch.identity__", IDENTITY_LABEL, ascii));
        assert!(!is_label("vouch.identity_1", IDENTITY_LABEL, ascii));
        assert!(!is_label("vouch.identityx", IDENTITY_LABEL, ascii));
        assert!(!is_label("vouch.identity__\u{661}", IDENTITY_LABEL, ascii));
        assert!(is_label(
            "vouch.identity__\u{661}",
            IDENTITY_LABEL,
            char::is_numeric
        ));
        assert!(is_covenant_like("  VOUCH.Covenant.v2 "));
        assert!(!is_covenant_like("my.vouch.covenant"));
    }

    #[test]
    fn a_wide_digit_label_makes_the_identity_count_unsure() {
        let active = json!({"assertions": [
            {"label": "vouch.identity", "data": {"did": "did:web:a"}},
            {"label": "vouch.identity__\u{661}", "data": {"did": "did:web:b"}},
        ]});
        assert!(extract_identity(active.as_object()).is_none());
    }

    #[test]
    fn the_state_is_shown_as_python_shows_it() {
        assert_eq!(shown_state(None), "unknown");
        assert_eq!(shown_state(Some(&json!(""))), "unknown");
        assert_eq!(shown_state(Some(&json!(0))), "unknown");
        assert_eq!(shown_state(Some(&json!(true))), "True");
        assert_eq!(shown_state(Some(&json!("Invalid"))), "Invalid");
        assert_eq!(shown_state(Some(&json!(["a"]))), "['a']");
    }
}
