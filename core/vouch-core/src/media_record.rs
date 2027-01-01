//! The signed record that goes beside a file: who signed it, what they
//! claim, and the chain of shares.
//!
//! This is the signature that needs no certificate. `vouch media sign` uses
//! it by default, and it works the same in every language. The rules are
//! those of the Python reference (`vouch.profiles.media.native`):
//!
//! - The record is a JSON object with two signatures over the same bytes:
//!   Ed25519 in `signature` and ML-DSA in `mldsa_signature`. Each covers every
//!   other member, as canonical JSON (JCS) after the label
//!   `vouch-protocol/media-native/v3` and a zero byte. A record made with an
//!   older version has the Ed25519 signature alone.
//! - Format 3.2 carries the digest of the whole file, byte for byte. Formats
//!   3.1 and 3.0 carry a digest of the decoded pixels; they still verify,
//!   with a warning, unless the caller asks for a newer format.
//! - The key must be the signer's DID's own key: the did:key itself, a key
//!   the caller pins, or a key the did:web document lists for assertions. The
//!   ML-DSA key is one the caller pins or one that document lists. The record
//!   never names it.
//!
//! Until all of that holds, every value in a record is only `claimed`. Even
//! then the record proves only that the DID's key signed those claims, never
//! that they are true.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::hybrid::MLDSA87_ON;
use crate::media_pixels::FILE_DIGEST_VERSION;
use crate::pq::{MlDsaKeyPair, MlDsaLevel};
use crate::record_proof::{MLDSA_KEY_MISSING, POST_QUANTUM_REQUIRED};
use crate::rule_request::object;
use crate::rule_text::{hex, is_sha256, optional_text, text_member};

/// The record format this module writes.
pub(crate) const RECORD_VERSION: &str = "3.2";
const PAYLOAD_DOMAIN: &[u8] = b"vouch-protocol/media-native/v3\x00";
/// The longest record text read or written.
pub(crate) const MAX_RECORD_BYTES: usize = 1 << 20;
/// The most the two signatures add to an unsigned record's text: 88 letters
/// for Ed25519, and 6,172 for the longest ML-DSA one with its member's name.
const MAX_SIGNATURES_TEXT: usize = 88 + 6_172 + 21;
/// The most credentials one record may carry.
const MAX_CREDENTIALS: usize = 1000;
/// The longest chain of shares: every number up to it reads the same in
/// every language.
const MAX_CHAIN_DEPTH: u64 = (1 << 53) - 1;
/// The most records one `chain` request may hold.
const MAX_CHAIN_RECORDS: usize = 1000;
/// The most assertion keys looked at in one DID document.
const MAX_DOCUMENT_KEYS: usize = 256;
/// One day. A record's time may be up to a day after `now`, so a clock
/// that runs a little fast never matters. A camera time a day either side
/// of `now` counts as recent.
const DAY_NS: i128 = 86_400 * 1_000_000_000;

/// The reason a record in a format this module does not read is refused.
pub(crate) const REASON_OLD_FORMAT: &str =
    "the image was signed in an older Vouch Protocol media format, which did not cover every \
     field it shows or tie the key to the DID; sign the image again";
const WARNING_PIXELS_ONLY: &str =
    "the image was signed in format 3.0, whose digest covers the pixels but not the orientation \
     or colour settings that change how they are shown; sign the image again to cover them";
const WARNING_LISTED_SETTINGS_ONLY: &str =
    "the image was signed in format 3.1, whose digest covers the pixels and a listed set of \
     display settings but not the rest of the file, so some changes to how the image is shown \
     go undetected; sign the image again to cover the whole file";
const REASON_SIGNATURE: &str = "Signature verification failed";
const REASON_DOCUMENT: &str = "the signer's DID document could not be read";

/// The digest version a record format carries, and the warning it verifies
/// with.
fn format_of(version: &str) -> Option<(u8, Option<&'static str>)> {
    match version {
        "3.2" => Some((FILE_DIGEST_VERSION, None)),
        "3.1" => Some((3, Some(WARNING_LISTED_SETTINGS_ONLY))),
        "3.0" => Some((2, Some(WARNING_PIXELS_ONLY))),
        _ => None,
    }
}

/// The three claims a signer can make.
const CLAIMS: &[&str] = &["captured", "signed", "shared"];

/// A record, read with the reference's rules: unknown members refused, the
/// members a record may leave out filled in with their defaults.
#[derive(Clone, Debug)]
pub(crate) struct Record {
    pub version: String,
    pub did: String,
    pub display_name: String,
    pub email: Option<String>,
    pub public_key: String,
    pub timestamp: String,
    pub image_hash: String,
    pub signature: String,
    pub credential_type: String,
    pub claim_type: String,
    pub chain_id: Option<String>,
    pub chain_depth: u64,
    pub parent_hash: Option<String>,
    pub credentials: Option<Vec<Value>>,
    /// The ML-DSA signature, None in a record signed with Ed25519 alone.
    pub mldsa_signature: Option<String>,
}

fn text_or_null(value: &Option<String>) -> Value {
    value.clone().map_or(Value::Null, Value::String)
}

impl Record {
    /// Every member, in the reference's order, with the signatures or
    /// without them.
    fn members(&self, with_signature: bool) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("version".into(), Value::String(self.version.clone()));
        m.insert("did".into(), Value::String(self.did.clone()));
        m.insert(
            "display_name".into(),
            Value::String(self.display_name.clone()),
        );
        m.insert("email".into(), text_or_null(&self.email));
        m.insert("public_key".into(), Value::String(self.public_key.clone()));
        m.insert("timestamp".into(), Value::String(self.timestamp.clone()));
        m.insert("image_hash".into(), Value::String(self.image_hash.clone()));
        if with_signature {
            m.insert("signature".into(), Value::String(self.signature.clone()));
        }
        m.insert(
            "credential_type".into(),
            Value::String(self.credential_type.clone()),
        );
        m.insert("claim_type".into(), Value::String(self.claim_type.clone()));
        m.insert("chain_id".into(), text_or_null(&self.chain_id));
        m.insert("chain_depth".into(), Value::from(self.chain_depth));
        m.insert("parent_hash".into(), text_or_null(&self.parent_hash));
        m.insert(
            "credentials".into(),
            self.credentials.clone().map_or(Value::Null, Value::Array),
        );
        if let Some(second) = self.mldsa_signature.as_ref().filter(|_| with_signature) {
            m.insert("mldsa_signature".into(), Value::String(second.clone()));
        }
        m
    }

    /// The bytes each signature covers.
    pub(crate) fn payload(&self) -> Vec<u8> {
        let mut out = PAYLOAD_DOMAIN.to_vec();
        out.extend(crate::jcs::canonicalize(&Value::Object(
            self.members(false),
        )));
        out
    }

    /// The record as the text that goes in the `.vouch` file, written the way
    /// the reference writes it.
    pub(crate) fn text(&self) -> String {
        ascii_json(&Value::Object(self.members(true)))
    }

    /// The values a reader sees, all of them only claimed until the record
    /// verifies.
    fn claimed(&self) -> Value {
        json!({
            "version": self.version,
            "did": self.did,
            "displayName": self.display_name,
            "email": self.email,
            "timestamp": self.timestamp,
            "credentialType": self.credential_type,
            "claim": self.claim_type,
            "chainId": self.chain_id,
            "chainDepth": self.chain_depth,
            "parentHash": self.parent_hash,
            "credentials": self.credentials,
        })
    }

    /// What the next share of this record carries as its `parent_hash`.
    fn link(&self) -> String {
        let digest = hex(&Sha256::digest(self.signature.as_bytes()));
        digest[..16].to_string()
    }

    /// How far the record is trusted for its place in a chain of shares.
    fn strength(&self) -> f64 {
        1.0 / (1.0 + 0.2 * self.chain_depth as f64)
    }
}

/// Compact JSON with every character outside printable ASCII written as
/// `\uXXXX`, as Python's `json.dumps` writes it.
fn ascii_json(value: &Value) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if (c as u32) < 0x7f {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

const RECORD_MEMBERS: &[&str] = &[
    "version",
    "did",
    "display_name",
    "email",
    "public_key",
    "timestamp",
    "image_hash",
    "signature",
    "credential_type",
    "claim_type",
    "chain_id",
    "chain_depth",
    "parent_hash",
    "credentials",
    "mldsa_signature",
];

/// Read a record's text. The error is the reason, in plain words.
pub(crate) fn parse_record(text: &str) -> core::result::Result<Record, String> {
    if text.len() > MAX_RECORD_BYTES {
        return Err("the record is longer than 1 MiB".into());
    }
    let value = crate::authority_state::parse_json_no_duplicates(text)
        .map_err(|_| "the record is not JSON, or names a member twice".to_string())?;
    record_from_value(&value)
}

fn record_from_value(value: &Value) -> core::result::Result<Record, String> {
    let map = value
        .as_object()
        .ok_or_else(|| "the record is not a JSON object".to_string())?;
    if map.keys().any(|k| !RECORD_MEMBERS.contains(&k.as_str())) {
        return Err("the record has a member a record does not have".into());
    }
    let text = |name: &str, default: Option<&str>| -> core::result::Result<String, String> {
        match map.get(name) {
            Some(Value::String(s)) => Ok(s.clone()),
            None if default.is_some() => Ok(default.unwrap_or_default().to_string()),
            _ => Err(format!("the record's {name} is not a string")),
        }
    };
    let optional = |name: &str| -> core::result::Result<Option<String>, String> {
        match map.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            _ => Err(format!("the record's {name} is not a string")),
        }
    };
    if !map.contains_key("email") {
        return Err("the record has no email member".into());
    }
    let chain_depth = match map.get("chain_depth") {
        None => 0,
        Some(v) => v
            .as_u64()
            .filter(|d| *d <= MAX_CHAIN_DEPTH)
            .ok_or_else(|| "the record's chain_depth is not a whole number".to_string())?,
    };
    let credentials = match map.get("credentials") {
        None | Some(Value::Null) => None,
        Some(Value::Array(list))
            if list.len() <= MAX_CREDENTIALS && list.iter().all(Value::is_object) =>
        {
            Some(list.clone())
        }
        Some(_) => return Err("the record's credentials are not a list of objects".into()),
    };
    Ok(Record {
        version: text("version", None)?,
        did: text("did", None)?,
        display_name: text("display_name", None)?,
        email: optional("email")?,
        public_key: text("public_key", None)?,
        timestamp: text("timestamp", None)?,
        image_hash: text("image_hash", None)?,
        signature: text("signature", None)?,
        credential_type: text("credential_type", Some("FREE"))?,
        claim_type: text("claim_type", Some("signed"))?,
        chain_id: optional("chain_id")?,
        chain_depth,
        parent_hash: optional("parent_hash")?,
        credentials,
        mldsa_signature: match map.contains_key("mldsa_signature") {
            true => Some(text("mldsa_signature", None)?),
            false => None,
        },
    })
}

fn refuse(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

fn boolean(map: &Map<String, Value>, name: &str) -> Result<bool> {
    map.get(name)
        .and_then(Value::as_bool)
        .ok_or_else(|| refuse(format!("\"{name}\" must be true or false")))
}

fn now_ns(map: &Map<String, Value>) -> Result<i128> {
    crate::time::parse_protocol_time_ns(text_member(map, "now")?)
}

/// A strict Ed25519 public key from standard base64.
fn public_key_from_b64(text: &str) -> Option<Vec<u8>> {
    let raw = STANDARD.decode(text).ok()?;
    crate::keys::strict_verifying_key(&raw).ok()?;
    Some(raw)
}

/// Whether `signature` (standard base64) is the ML-DSA signature of `key`.
fn mldsa_signed(key: &[u8], payload: &[u8], signature: &str) -> bool {
    let Some(level) = MlDsaLevel::of_public_len(key.len()) else {
        return false;
    };
    if level == MlDsaLevel::L87 && !MLDSA87_ON {
        return false;
    }
    STANDARD
        .decode(signature)
        .ok()
        .and_then(|sig| crate::pq::verify(level, key, payload, &sig).ok())
        .unwrap_or(false)
}

/// The record's ML-DSA signature with `pair`, in standard base64.
fn mldsa_sign(pair: &MlDsaKeyPair, payload: &[u8]) -> Result<String> {
    if pair.level() == MlDsaLevel::L87 && !MLDSA87_ON {
        return Err(CoreError::Crypto(
            crate::hybrid::REASON_SUITE_NOT_DEFINED.into(),
        ));
    }
    Ok(STANDARD.encode(pair.sign(payload)?))
}

/// `now` as the reference writes a record's time:
/// `YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00`, in UTC.
fn record_time(now_ns: i128) -> String {
    let seconds = now_ns.div_euclid(1_000_000_000) as i64;
    let micros = now_ns.rem_euclid(1_000_000_000) / 1_000;
    let iso = crate::time::epoch_seconds_to_iso(seconds);
    let base = iso.trim_end_matches('Z');
    if micros == 0 {
        format!("{base}+00:00")
    } else {
        format!("{base}.{micros:06}+00:00")
    }
}

/// A new chain's name: twelve random hex letters, as the reference makes.
fn new_chain_id() -> Result<String> {
    let mut bytes = [0u8; 6];
    crate::random::fill(&mut bytes).map_err(|e| CoreError::Crypto(format!("rng: {e}")))?;
    Ok(format!("vouch:chain:{}", hex(&bytes)))
}

// ---------------------------------------------------------------------------
// The camera facts
// ---------------------------------------------------------------------------

/// What the host read from a picture's EXIF data.
#[derive(Default)]
struct Exif {
    camera: bool,
    gps: bool,
    lens: bool,
    capture_time: Option<String>,
}

const EXIF_MEMBERS: &[&str] = &[
    "make",
    "model",
    "gps",
    "lensMake",
    "lensModel",
    "dateTimeOriginal",
    "dateTime",
];

fn read_exif(value: Option<&Value>) -> Result<Exif> {
    let map = match value {
        None | Some(Value::Null) => return Ok(Exif::default()),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(refuse("\"exif\" must be an object")),
    };
    if map.keys().any(|k| !EXIF_MEMBERS.contains(&k.as_str())) {
        return Err(refuse(format!(
            "\"exif\" holds a member it does not know. It takes: {}",
            EXIF_MEMBERS.join(", ")
        )));
    }
    let given = |name: &str| -> Result<Option<String>> {
        Ok(optional_text(map, name)?
            .filter(|s| !s.is_empty())
            .map(str::to_string))
    };
    let gps = match map.get("gps") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(refuse("\"gps\" must be true or false")),
    };
    Ok(Exif {
        camera: given("make")?.is_some() && given("model")?.is_some(),
        gps,
        lens: given("lensMake")?.is_some() || given("lensModel")?.is_some(),
        capture_time: given("dateTimeOriginal")?.or(given("dateTime")?),
    })
}

/// An EXIF time, `YYYY:MM:DD HH:MM:SS`, as nanoseconds since 1970 read as
/// UTC. Any other spelling is None.
fn exif_time_ns(text: &str) -> Option<i128> {
    let b = text.as_bytes();
    if !text.is_ascii() || b.len() != 19 || b[4] != b':' || b[7] != b':' || b[10] != b' ' {
        return None;
    }
    let iso = format!(
        "{}-{}-{}T{}Z",
        &text[..4],
        &text[5..7],
        &text[8..10],
        &text[11..]
    );
    crate::time::parse_protocol_time_ns(&iso).ok()
}

/// The score, in hundredths, and whether the capture time is recent.
fn exif_score(exif: &Exif, now: i128) -> (u32, bool) {
    // EXIF times carry no time zone, so a day either way counts as recent.
    let recent = exif
        .capture_time
        .as_deref()
        .and_then(exif_time_ns)
        .is_some_and(|t| (now - t).abs() < DAY_NS);
    let score = 35 * u32::from(exif.camera)
        + 15 * u32::from(exif.gps)
        + 15 * u32::from(exif.lens)
        + 15 * u32::from(exif.capture_time.is_some())
        + 20 * u32::from(recent);
    (score.min(100), recent)
}

fn suggested(score: u32) -> &'static str {
    if score >= 70 {
        "captured"
    } else {
        "signed"
    }
}

/// `{"fn": "suggestClaim", "exif"?: {...}, "now"}` to `{"score",
/// "likelyOriginal", "claim", "recent"}`.
///
/// `exif` holds what the host read from the picture, each left out when it
/// is not there: `make`, `model`, `lensMake`, `lensModel`,
/// `dateTimeOriginal` and `dateTime` as text, and `gps` as true or false.
/// `score` is from 0 to 100. A picture scoring 50 or more looks like an
/// original; from 70 the suggested claim is `captured`, else `signed`.
pub(crate) fn suggest_claim_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(request, &["fn", "exif", "now"])?;
    let now = now_ns(map)?;
    let exif = read_exif(map.get("exif"))?;
    let (score, recent) = exif_score(&exif, now);
    Ok(json!({
        "score": score,
        "likelyOriginal": score >= 50,
        "claim": suggested(score),
        "recent": recent,
    }))
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// The signer's DID must be one a record can be checked for: the did:key of
/// this very key, or a well-formed did:web.
fn check_signer(did: &str, public_key: &[u8]) -> Result<()> {
    if did.starts_with("did:key:") {
        match crate::keys::did_key_to_ed25519(did) {
            Ok(key) if key == public_key => Ok(()),
            _ => Err(refuse(
                "the private key is not the key of the did:key given",
            )),
        }
    } else if did.starts_with("did:web:") {
        crate::did_web::parse_did_web(did)
            .map(|_| ())
            .map_err(|_| refuse("the signer's did:web is not well formed"))
    } else {
        Err(refuse("the signer's DID must be a did:key or a did:web"))
    }
}

const SIGN_MEMBERS: &[&str] = &[
    "fn",
    "seedB64",
    "publicKeyB64",
    "did",
    "displayName",
    "email",
    "credentialType",
    "claim",
    "exif",
    "parent",
    "fileDigest",
    "credentials",
    "now",
    "mldsaSecretKey",
    "mldsaPublicKey",
    "postQuantum",
];

/// `{"seedB64" | "publicKeyB64", "did", "displayName", "email"?,
/// "credentialType"?, "claim"?, "exif"?, "parent"?, "fileDigest",
/// "credentials"?, "now"}`.
///
/// With `seedB64` the record is signed with both keys, so give
/// `mldsaSecretKey` and `mldsaPublicKey` too (standard base64), or
/// `postQuantum` false to sign with the Ed25519 key alone. The answer is
/// `{"record", "claim", "warning"}`. With
/// `publicKeyB64`, for a key held elsewhere, it is `{"unsigned",
/// "signingInput", "claim", "warning"}`: sign the bytes of `signingInput`
/// with each key and hand the signatures to `recordFinish`.
///
/// `claim` is `captured`, `signed`, `shared` or null. Null takes the claim
/// the camera facts in `exif` suggest. `captured` on a picture whose facts
/// score below 50 becomes `signed`, with a warning. `shared` needs the
/// `parent` record's text and continues its chain. `fileDigest` is the
/// `fileDigest` of the file being signed.
pub(crate) fn record_sign_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(request, SIGN_MEMBERS)?;
    let signing_key = match (map.get("seedB64"), map.get("publicKeyB64")) {
        (Some(_), None) => {
            let seed = crate::rule_text::seed_member(map, "seedB64")?;
            Some(ed25519_dalek::SigningKey::from_bytes(&seed))
        }
        (None, Some(_)) => None,
        _ => {
            return Err(refuse(
                "give exactly one of \"seedB64\" and \"publicKeyB64\"",
            ))
        }
    };
    let public_key = match &signing_key {
        Some(key) => key.verifying_key().to_bytes().to_vec(),
        None => public_key_from_b64(text_member(map, "publicKeyB64")?)
            .ok_or_else(|| refuse("\"publicKeyB64\" is not a usable Ed25519 key"))?,
    };
    let mldsa = crate::hybrid::record_signer(request, signing_key.is_some())?;
    let did = text_member(map, "did")?;
    check_signer(did, &public_key)?;
    let display_name = text_member(map, "displayName")?;
    let email = optional_text(map, "email")?;
    let credential_type = optional_text(map, "credentialType")?.unwrap_or("FREE");
    let file_digest = text_member(map, "fileDigest")?;
    if !is_sha256(file_digest) {
        return Err(refuse(
            "\"fileDigest\" must be the file's digest: 64 lower-case hex letters",
        ));
    }
    let now = now_ns(map)?;
    let credentials = match map.get("credentials") {
        None | Some(Value::Null) => None,
        Some(Value::Array(list))
            if list.len() <= MAX_CREDENTIALS && list.iter().all(Value::is_object) =>
        {
            Some(list.clone())
        }
        Some(_) => {
            return Err(refuse(
                "\"credentials\" must be a list of at most 1000 objects",
            ))
        }
    };

    let exif = read_exif(map.get("exif"))?;
    let (score, _) = exif_score(&exif, now);
    let mut warning = None;
    let mut claim = match optional_text(map, "claim")? {
        None => suggested(score),
        Some(c) => CLAIMS
            .iter()
            .copied()
            .find(|known| *known == c)
            .ok_or_else(|| refuse("\"claim\" must be captured, signed, shared or null"))?,
    };
    if claim == "captured" && score < 50 {
        warning = Some(format!(
            "This image appears to be downloaded (EXIF score: {score}%). Using 'signed' claim \
             instead of 'captured'."
        ));
        claim = "signed";
    }
    let parent = optional_text(map, "parent")?;
    let (chain_id, chain_depth, parent_hash) = match (claim, parent) {
        ("shared", Some(text)) => {
            let parent = parse_record(text)
                .map_err(|why| refuse(format!("the parent record could not be read: {why}")))?;
            let depth = parent
                .chain_depth
                .checked_add(1)
                .filter(|d| *d <= MAX_CHAIN_DEPTH)
                .ok_or_else(|| refuse("the parent record's chain is too long"))?;
            let id = match parent.chain_id.clone() {
                Some(id) => id,
                None => new_chain_id()?,
            };
            (Some(id), depth, Some(parent.link()))
        }
        ("shared", None) => return Err(refuse("the claim shared needs the parent record")),
        (_, Some(_)) => return Err(refuse("a parent record goes only with the claim shared")),
        (_, None) => (Some(new_chain_id()?), 0, None),
    };

    let mut record = Record {
        version: RECORD_VERSION.into(),
        did: did.into(),
        display_name: display_name.into(),
        email: email.map(str::to_string),
        public_key: STANDARD.encode(&public_key),
        timestamp: record_time(now),
        image_hash: file_digest.into(),
        signature: String::new(),
        credential_type: credential_type.into(),
        claim_type: claim.into(),
        chain_id,
        chain_depth,
        parent_hash,
        credentials,
        mldsa_signature: None,
    };
    let payload = record.payload();
    let warning = warning.map_or(Value::Null, Value::String);
    match signing_key {
        Some(key) => {
            use ed25519_dalek::Signer;
            record.signature = STANDARD.encode(key.sign(&payload).to_bytes());
            if let Some(pair) = &mldsa {
                record.mldsa_signature = Some(mldsa_sign(pair, &payload)?);
            }
            let text = record.text();
            if text.len() > MAX_RECORD_BYTES {
                return Err(refuse("the record would be longer than 1 MiB"));
            }
            Ok(json!({"record": text, "claim": claim, "warning": warning}))
        }
        None => {
            let text = record.text();
            if text.len() + MAX_SIGNATURES_TEXT > MAX_RECORD_BYTES {
                return Err(refuse("the record would be longer than 1 MiB"));
            }
            Ok(json!({
                "unsigned": text,
                "signingInput": STANDARD.encode(&payload),
                "claim": claim,
                "warning": warning,
            }))
        }
    }
}

/// `{"fn": "recordFinish", "unsigned", "signatureB64", "mldsaSignatureB64"?,
/// "mldsaPublicKey"?, "postQuantum"?}` to `{"record"}`: the record
/// `recordSign` gave for a key held elsewhere, with the signatures made over
/// its `signingInput`. A record carries both, so give the ML-DSA signature
/// and the ML-DSA key it is checked with (a "u" Multikey), or `postQuantum`
/// false for the Ed25519 signature alone. Each signature must verify, and the
/// Ed25519 key must still be the signer's DID's, or nothing comes back.
pub(crate) fn record_finish_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(
        request,
        &[
            "fn",
            "unsigned",
            "signatureB64",
            "mldsaSignatureB64",
            "mldsaPublicKey",
            "postQuantum",
        ],
    )?;
    let post_quantum = match map.get("postQuantum") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(refuse("postQuantum must be true or false")),
    };
    let second = match (
        optional_text(map, "mldsaSignatureB64")?,
        crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?,
    ) {
        (Some(signature), Some(key)) if post_quantum => Some((signature, key)),
        (None, None) if !post_quantum => None,
        _ if post_quantum => {
            return Err(refuse(
                "a record has two signatures: give mldsaSignatureB64 and mldsaPublicKey, or \
                 postQuantum false for the Ed25519 signature alone",
            ))
        }
        _ => {
            return Err(refuse(
                "postQuantum is false, so give no mldsaSignatureB64 and no mldsaPublicKey",
            ))
        }
    };
    let mut record = parse_record(text_member(map, "unsigned")?)
        .map_err(|why| refuse(format!("the unsigned record could not be read: {why}")))?;
    if record.version != RECORD_VERSION
        || !record.signature.is_empty()
        || record.mldsa_signature.is_some()
    {
        return Err(refuse(
            "\"unsigned\" must be a record that recordSign made for a key held elsewhere",
        ));
    }
    if !CLAIMS.contains(&record.claim_type.as_str()) || !is_sha256(&record.image_hash) {
        return Err(refuse("the unsigned record is not one recordSign makes"));
    }
    let public_key = public_key_from_b64(&record.public_key)
        .ok_or_else(|| refuse("the record's public key is not a usable Ed25519 key"))?;
    check_signer(&record.did, &public_key)?;
    let signature = STANDARD
        .decode(text_member(map, "signatureB64")?)
        .map_err(|_| refuse("\"signatureB64\" must be standard base64"))?;
    let payload = record.payload();
    if !crate::keys::verify(&public_key, &payload, &signature).unwrap_or(false) {
        return Err(refuse("the signature does not verify for this record"));
    }
    if let Some((text, key)) = second {
        if !mldsa_signed(&key, &payload, text) {
            return Err(refuse(
                "the ML-DSA signature does not verify for this record",
            ));
        }
        record.mldsa_signature = Some(text.into());
    }
    record.signature = STANDARD.encode(&signature);
    Ok(json!({"record": record.text()}))
}

// ---------------------------------------------------------------------------
// Checking
// ---------------------------------------------------------------------------

fn version_key(version: &str) -> (u32, u32) {
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

fn done(
    valid: bool,
    reason: Option<&str>,
    record: Option<&Record>,
    key_source: Option<&str>,
    warning: Option<&str>,
) -> Value {
    json!({
        "next": "done",
        "valid": valid,
        "reason": reason,
        "did": if valid { record.map(|r| r.did.clone()) } else { None },
        "claimed": record.map_or(Value::Null, Record::claimed),
        "keySource": if valid { key_source } else { None },
        "warning": if valid { warning } else { None },
    })
}

fn refused(reason: &str, record: Option<&Record>) -> Value {
    done(false, Some(reason), record, None, None)
}

/// The ids a DID document lists in `assertionMethod`, made absolute, each
/// once and in order.
fn assertion_ids(document: &Value, did: &str) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut ids = Vec::new();
    let listed = document
        .get("assertionMethod")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for reference in listed {
        let target = if reference.is_object() {
            reference.get("id")
        } else {
            Some(reference)
        };
        let Some(text) = target.and_then(Value::as_str).filter(|t| !t.is_empty()) else {
            continue;
        };
        let id = if text.starts_with('#') {
            format!("{did}{text}")
        } else {
            text.to_string()
        };
        if seen.insert(id.clone()) {
            ids.push(id);
        }
    }
    ids
}

/// The keys of `algorithm` the DID document lists for assertions.
fn document_keys(document: &Value, did: &str, algorithm: &str) -> Vec<Vec<u8>> {
    assertion_ids(document, did)
        .iter()
        .take(MAX_DOCUMENT_KEYS)
        .filter_map(|id| crate::did_document::assertion_key(document, did, id, algorithm).ok())
        .collect()
}

/// A DID document the host fetched: an object, its JSON text, or null when
/// the fetch failed. None when it cannot be read.
fn read_document(answer: &Value) -> Option<Value> {
    match answer {
        Value::Object(_) => Some(answer.clone()),
        Value::String(text) if text.len() <= MAX_RECORD_BYTES => {
            crate::authority_state::parse_json_no_duplicates(text)
                .ok()
                .filter(Value::is_object)
        }
        _ => None,
    }
}

const STEP_MEMBERS: &[&str] = &[
    "fn",
    "record",
    "minVersion",
    "publicKey",
    "mldsaPublicKey",
    "requirePostQuantum",
    "canFetch",
    "now",
    "answers",
];

/// The host's answers so far: digests by version, documents by DID.
struct Answers<'a> {
    digests: Option<&'a Map<String, Value>>,
    documents: Option<&'a Map<String, Value>>,
}

fn read_answers(value: Option<&Value>) -> Result<Answers<'_>> {
    let map = match value {
        None | Some(Value::Null) => {
            return Ok(Answers {
                digests: None,
                documents: None,
            })
        }
        Some(v) => object(v, &["digests", "documents"])?,
    };
    let section = |name: &str| -> Result<Option<&Map<String, Value>>> {
        match map.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Object(m)) => Ok(Some(m)),
            Some(_) => Err(refuse(format!("\"answers.{name}\" must be an object"))),
        }
    };
    let digests = section("digests")?;
    if let Some(digests) = digests {
        for (version, digest) in digests {
            if !["2", "3", "4"].contains(&version.as_str()) {
                return Err(refuse("\"answers.digests\" is keyed by 2, 3 or 4"));
            }
            if !(digest.is_null() || digest.as_str().is_some_and(is_sha256)) {
                return Err(refuse(
                    "a digest answer is 64 lower-case hex letters, or null when the file \
                     could not be read",
                ));
            }
        }
    }
    Ok(Answers {
        digests,
        documents: section("documents")?,
    })
}

/// `{"fn": "recordStep", "record", "minVersion"?, "publicKey"?,
/// "mldsaPublicKey"?, "requirePostQuantum"?, "canFetch", "now", "answers"?: {"digests": {"4": hex | null},
/// "documents": {did: text | object | null}}}`.
///
/// The answer is `{"next": "need", "digest": 4 | 3 | 2}` (give the file's
/// digest of that version under `answers.digests`), `{"next": "need",
/// "documents": [did]}` (give the DID's document under `answers.documents`),
/// or `{"next": "done", "valid", "reason", "did", "claimed", "keySource",
/// "warning"}`. Null for an answer means it could not be had, and the record
/// does not verify. `did` is set only when the record verifies; until then
/// everything the record says is in `claimed`.
///
/// `publicKey` pins the signer's key, for a did:web checked offline. It
/// takes a key in any form the other rules take: a did:key, a Multikey or
/// a JWK.
///
/// Both signatures are checked. `mldsaPublicKey` is the signer's ML-DSA key
/// (a "u" Multikey). Without it the key comes from the signer's did:web
/// document. A did:key names the Ed25519 key alone, so for one it must be
/// given: with no key the reason is `mldsa_key_missing`. A record with one
/// signature is refused with `post_quantum_required`. `requirePostQuantum`
/// false checks the Ed25519 signature alone, and a yes then names the signer
/// in `oneSignature`.
///
/// `canFetch` says whether the host may fetch a did:web document.
/// `minVersion` ("3.0", "3.1" or "3.2") refuses older record formats.
pub(crate) fn record_step_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(request, STEP_MEMBERS)?;
    let min_version = optional_text(map, "minVersion")?;
    if min_version.is_some_and(|v| format_of(v).is_none()) {
        return Err(refuse("\"minVersion\" must be 3.0, 3.1 or 3.2"));
    }
    let pinned = match map.get("publicKey") {
        None | Some(Value::Null) => None,
        Some(given) => Some(
            crate::rule_text::public_key(given)
                .ok_or_else(|| refuse("\"publicKey\" is not a usable Ed25519 key"))?
                .to_vec(),
        ),
    };
    let both = crate::hybrid::require_post_quantum_of(request)?;
    let mldsa_pin = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
    let can_fetch = boolean(map, "canFetch")?;
    let now = now_ns(map)?;
    let answers = read_answers(map.get("answers"))?;
    let record = match parse_record(text_member(map, "record")?) {
        Ok(record) => record,
        Err(why) => {
            return Ok(refused(
                &format!("the record could not be read: {why}"),
                None,
            ))
        }
    };
    let r = Some(&record);

    // The format.
    let Some((digest_version, warning)) = format_of(&record.version) else {
        return Ok(refused(REASON_OLD_FORMAT, r));
    };
    if let Some(min) = min_version {
        if version_key(&record.version) < version_key(min) {
            return Ok(refused(
                &format!(
                    "the image was signed in format {}, older than the format {min} this check \
                     requires; sign the image again",
                    record.version
                ),
                r,
            ));
        }
    }
    if !CLAIMS.contains(&record.claim_type.as_str()) {
        return Ok(refused(
            "the record's claim is not captured, signed or shared",
            r,
        ));
    }
    match crate::time::parse_protocol_time_ns(&record.timestamp) {
        Ok(at) if at - now <= DAY_NS => {}
        Ok(_) => return Ok(refused("the record was signed more than a day from now", r)),
        Err(_) => return Ok(refused("the record's time cannot be read", r)),
    }

    // The key, and its tie to the DID.
    let Some(raw) = public_key_from_b64(&record.public_key) else {
        return Ok(refused(
            "the signature's public key is not a usable Ed25519 key",
            r,
        ));
    };
    let did = record.did.as_str();
    let mut key_source = None;
    if did.starts_with("did:key:") {
        match crate::keys::did_key_to_ed25519(did) {
            Err(_) => {
                return Ok(refused(
                    "the signer's did:key does not decode to an Ed25519 key",
                    r,
                ))
            }
            Ok(key) if key != raw => {
                return Ok(refused(
                    "the signature's key is not the key of the signer's DID",
                    r,
                ))
            }
            Ok(_) => key_source = Some("did:key"),
        }
    }
    if let Some(pinned) = &pinned {
        if *pinned != raw {
            return Ok(refused(
                "the signature's key is not the public key given",
                r,
            ));
        }
        key_source = key_source.or(Some("pinned"));
    }
    let needs_document = key_source.is_none();
    if needs_document {
        if !did.starts_with("did:web:") {
            return Ok(refused("the signer's DID is not a did:key or did:web", r));
        }
        if !can_fetch {
            return Ok(refused(
                "the signer's did:web key cannot be checked offline",
                r,
            ));
        }
        if crate::did_web::parse_did_web(did).is_err() {
            return Ok(refused(REASON_DOCUMENT, r));
        }
    }

    // The Ed25519 signature, over every member but the signatures.
    let payload = record.payload();
    let signature_ok = STANDARD
        .decode(&record.signature)
        .ok()
        .and_then(|sig| crate::keys::verify(&raw, &payload, &sig).ok())
        .unwrap_or(false);
    if !signature_ok {
        return Ok(refused(REASON_SIGNATURE, r));
    }

    // The ML-DSA signature. Its key is the one given, else one the signer's
    // did:web document lists.
    let second = match (both, &record.mldsa_signature) {
        (false, _) => None,
        (true, None) => return Ok(refused(POST_QUANTUM_REQUIRED, r)),
        (true, Some(text)) => Some(text.as_str()),
    };
    let mut mldsa_keys: Vec<Vec<u8>> = mldsa_pin.into_iter().collect();
    let look_up = second.is_some()
        && mldsa_keys.is_empty()
        && can_fetch
        && crate::did_web::parse_did_web(did).is_ok();

    // The did:web document, once the Ed25519 signature holds.
    if needs_document || look_up {
        match answers.documents.and_then(|d| d.get(did)) {
            None => return Ok(json!({"next": "need", "documents": [did]})),
            Some(answer) => match read_document(answer) {
                None => return Ok(refused(REASON_DOCUMENT, r)),
                Some(document) => {
                    if needs_document {
                        let listed = document_keys(&document, did, crate::did_document::ED25519);
                        if !listed.contains(&raw) {
                            return Ok(refused(
                                "the signature's key is not listed in the signer's DID document",
                                r,
                            ));
                        }
                        key_source = Some("did:web");
                    }
                    if look_up {
                        mldsa_keys = document_keys(&document, did, crate::did_document::MLDSA);
                    }
                }
            },
        }
    }
    if let Some(text) = second {
        if mldsa_keys.is_empty() {
            return Ok(refused(MLDSA_KEY_MISSING, r));
        }
        if !mldsa_keys
            .iter()
            .any(|key| mldsa_signed(key, &payload, text))
        {
            return Ok(refused(REASON_SIGNATURE, r));
        }
    }

    // The file.
    match answers
        .digests
        .and_then(|d| d.get(&digest_version.to_string()))
    {
        None => Ok(json!({"next": "need", "digest": digest_version})),
        Some(Value::String(digest)) if *digest == record.image_hash => {
            let mut answer = done(true, None, r, key_source, warning);
            if !both {
                answer[crate::record_proof::ONE_SIGNATURE] = json!([did]);
            }
            Ok(answer)
        }
        Some(Value::String(_)) => Ok(refused("the file has changed since it was signed", r)),
        Some(_) => Ok(refused(
            "the file could not be read, so it cannot be checked",
            r,
        )),
    }
}

// ---------------------------------------------------------------------------
// The chain of shares
// ---------------------------------------------------------------------------

/// `{"fn": "chain", "records": [text, ...]}`, the oldest record first, to
/// `{"linked", "reason", "chainId", "depth", "strength", "link"}`.
///
/// It checks how the records hang together: each later one is a share of
/// the one before it (claim `shared`, the next depth, the same chain, and a
/// `parent_hash` that names the one before). It does not check signatures:
/// check every record with `recordStep` first. `strength` is how far the
/// last record is trusted for its depth, and `link` is the `parent_hash` a
/// share of it will carry.
pub(crate) fn chain_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let map = object(request, &["fn", "records"])?;
    let texts = map
        .get("records")
        .and_then(Value::as_array)
        .filter(|list| !list.is_empty() && list.len() <= MAX_CHAIN_RECORDS)
        .ok_or_else(|| refuse("\"records\" must be a list of 1 to 1000 record texts"))?;
    let mut records = Vec::with_capacity(texts.len());
    for (i, text) in texts.iter().enumerate() {
        let text = text
            .as_str()
            .ok_or_else(|| refuse("\"records\" must be a list of 1 to 1000 record texts"))?;
        match parse_record(text) {
            Ok(record) => records.push(record),
            Err(why) => {
                return Ok(json!({
                    "linked": false,
                    "reason": format!("record {i} could not be read: {why}"),
                    "chainId": null, "depth": null, "strength": null, "link": null,
                }))
            }
        }
    }
    let mut reason = None;
    if records[0].claim_type != "shared" && records[0].chain_depth != 0 {
        reason = Some("record 0 starts a chain, but its depth is not 0".to_string());
    }
    for (i, pair) in records.windows(2).enumerate() {
        if reason.is_some() {
            break;
        }
        let (parent, child) = (&pair[0], &pair[1]);
        let n = i + 1;
        reason = if child.claim_type != "shared" {
            Some(format!("record {n} is not a share"))
        } else if child.parent_hash.as_deref() != Some(parent.link().as_str()) {
            Some(format!("record {n} does not name record {i} as its parent"))
        } else if Some(child.chain_depth) != parent.chain_depth.checked_add(1) {
            Some(format!("record {n} is not one step deeper than record {i}"))
        } else if parent.chain_id.is_some() && child.chain_id != parent.chain_id {
            Some(format!("record {n} is in another chain than record {i}"))
        } else {
            None
        };
    }
    let last = &records[records.len() - 1];
    Ok(json!({
        "linked": reason.is_none(),
        "reason": reason,
        "chainId": last.chain_id,
        "depth": last.chain_depth,
        "strength": last.strength(),
        "link": last.link(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];
    const NOW: &str = "2026-12-24T10:00:00Z";

    fn did_key() -> String {
        crate::keys::Ed25519KeyPair::from_seed(&SEED).did_key()
    }

    /// The signer's ML-DSA key.
    fn mldsa() -> &'static MlDsaKeyPair {
        static KEY: std::sync::OnceLock<MlDsaKeyPair> = std::sync::OnceLock::new();
        KEY.get_or_init(|| MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap())
    }

    fn mldsa_multikey(pair: &MlDsaKeyPair) -> String {
        crate::multikey::encode_mldsa_public(&pair.public_key()).unwrap()
    }

    fn sign(extra: Value) -> Value {
        let mut request = json!({
            "fn": "recordSign",
            "seedB64": STANDARD.encode(SEED),
            "did": did_key(),
            "displayName": "Asha",
            "email": null,
            "claim": "signed",
            "fileDigest": crate::media_pixels::file_digest(b"picture"),
            "now": NOW,
            "mldsaSecretKey": STANDARD.encode(&mldsa().secret_key()[..]),
            "mldsaPublicKey": STANDARD.encode(mldsa().public_key()),
        });
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                request.as_object_mut().unwrap().remove(k);
            } else {
                request[k] = v.clone();
            }
        }
        record_sign_json(&request).unwrap()
    }

    fn step(record: &str, extra: Value) -> Value {
        let mut request = json!({
            "fn": "recordStep",
            "record": record,
            "canFetch": false,
            "now": NOW,
            "mldsaPublicKey": mldsa_multikey(mldsa()),
            "answers": {"digests": {"4": crate::media_pixels::file_digest(b"picture")}},
        });
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        record_step_json(&request).unwrap()
    }

    #[test]
    fn a_signed_record_verifies() {
        let signed = sign(json!({}));
        let text = signed["record"].as_str().unwrap();
        let answer = step(text, json!({}));
        assert_eq!(answer["valid"], true, "{answer}");
        assert_eq!(answer["did"], did_key());
        assert_eq!(answer["keySource"], "did:key");
        assert_eq!(answer["claimed"]["displayName"], "Asha");
        assert!(answer["warning"].is_null());
    }

    #[test]
    fn the_time_is_written_as_the_reference_writes_it() {
        assert_eq!(record_time(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            record_time(1_500_000_000),
            "1970-01-01T00:00:01.500000+00:00"
        );
        assert_eq!(record_time(999), "1970-01-01T00:00:00+00:00");
    }

    #[test]
    fn text_escapes_like_python() {
        assert_eq!(
            ascii_json(&json!({"a": "é😀\u{7f}"})),
            r#"{"a":"\u00e9\ud83d\ude00\u007f"}"#
        );
    }

    #[test]
    fn a_changed_record_or_file_is_refused() {
        let signed = sign(json!({}));
        let text = signed["record"].as_str().unwrap();
        let mut value: Value = serde_json::from_str(text).unwrap();
        value["display_name"] = json!("Mallory");
        let answer = step(&value.to_string(), json!({}));
        assert_eq!(answer["valid"], false);
        assert_eq!(answer["reason"], REASON_SIGNATURE);
        assert!(answer["did"].is_null());
        let other = json!({"answers": {"digests": {"4": crate::media_pixels::file_digest(b"x")}}});
        let answer = step(text, other);
        assert_eq!(answer["valid"], false);
        let unread = json!({"answers": {"digests": {"4": null}}});
        assert_eq!(step(text, unread)["valid"], false);
        let asks = step(text, json!({"answers": {}}));
        assert_eq!(asks, json!({"next": "need", "digest": 4}));
    }

    #[test]
    fn a_wrong_key_is_refused() {
        let other = crate::keys::Ed25519KeyPair::from_seed(&[8u8; 32]);
        let bad = json!({
            "fn": "recordSign", "seedB64": STANDARD.encode([8u8; 32]), "did": did_key(),
            "displayName": "x", "fileDigest": "0".repeat(64), "now": NOW,
        });
        assert!(record_sign_json(&bad).is_err());
        let signed = sign(json!({}));
        let text = signed["record"].as_str().unwrap();
        let multikey = crate::multikey::encode_ed25519_public(&other.public_key()).unwrap();
        let pinned = json!({"publicKey": multikey});
        assert_eq!(step(text, pinned)["valid"], false);
    }

    #[test]
    fn a_key_held_elsewhere_signs_through_finish() {
        let pair = crate::keys::Ed25519KeyPair::from_seed(&SEED);
        let prepared = sign(json!({
            "seedB64": null,
            "publicKeyB64": STANDARD.encode(pair.public_key()),
            "mldsaSecretKey": null, "mldsaPublicKey": null,
        }));
        let input = STANDARD
            .decode(prepared["signingInput"].as_str().unwrap())
            .unwrap();
        let signature = pair.sign(&input);
        let finish = |extra: Value| {
            let mut request = json!({
                "fn": "recordFinish",
                "unsigned": prepared["unsigned"],
                "signatureB64": STANDARD.encode(signature),
                "mldsaSignatureB64": STANDARD.encode(mldsa().sign(&input).unwrap()),
                "mldsaPublicKey": mldsa_multikey(mldsa()),
            });
            for (k, v) in extra.as_object().unwrap() {
                request[k] = v.clone();
            }
            record_finish_json(&request)
        };
        let finished = finish(json!({})).unwrap();
        let answer = step(finished["record"].as_str().unwrap(), json!({}));
        assert_eq!(answer["valid"], true, "{answer}");
        let mut wrong = signature;
        wrong[0] ^= 1;
        let other = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        for bad in [
            json!({"signatureB64": STANDARD.encode(wrong)}),
            json!({"mldsaSignatureB64": null}),
            json!({"mldsaPublicKey": null}),
            json!({"mldsaSignatureB64": null, "mldsaPublicKey": null}),
            json!({"mldsaPublicKey": mldsa_multikey(&other)}),
            json!({"mldsaSignatureB64": STANDARD.encode(other.sign(&input).unwrap())}),
            // Asked for one, and given two.
            json!({"postQuantum": false}),
            json!({"postQuantum": 0}),
        ] {
            assert!(finish(bad.clone()).is_err(), "{bad}");
        }
        let one = json!({"postQuantum": false, "mldsaSignatureB64": null, "mldsaPublicKey": null});
        let finished = finish(one).unwrap();
        let text = finished["record"].as_str().unwrap();
        assert!(!text.contains("mldsa_signature"));
        assert_eq!(
            step(text, json!({"requirePostQuantum": false}))["valid"],
            true
        );
    }

    #[test]
    fn a_record_has_two_signatures_and_both_are_checked() {
        let signed = sign(json!({}));
        let text = signed["record"].as_str().unwrap();
        let reason = |text: &str, extra: Value| {
            let answer = step(text, extra);
            assert_eq!(answer["valid"], false, "{answer}");
            assert!(answer["did"].is_null());
            answer["reason"].as_str().unwrap().to_string()
        };
        // No key: a did:key names the Ed25519 key alone.
        assert_eq!(
            reason(text, json!({"mldsaPublicKey": null})),
            MLDSA_KEY_MISSING
        );
        let other = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let wrong = json!({"mldsaPublicKey": mldsa_multikey(&other)});
        assert_eq!(reason(text, wrong), REASON_SIGNATURE);

        let mut record: Value = serde_json::from_str(text).unwrap();
        let second = record["mldsa_signature"].as_str().unwrap().to_string();
        // Another key's signature over the same record.
        let payload = parse_record(text).unwrap().payload();
        for bad in [
            STANDARD.encode(other.sign(&payload).unwrap()),
            second[..second.len() - 4].to_string(),
            String::new(),
            "not base64".to_string(),
            record["signature"].as_str().unwrap().to_string(),
        ] {
            record["mldsa_signature"] = json!(bad);
            assert_eq!(reason(&record.to_string(), json!({})), REASON_SIGNATURE);
        }
        for bad in [json!(null), json!(1), json!([second])] {
            record["mldsa_signature"] = bad;
            assert!(reason(&record.to_string(), json!({})).contains("mldsa_signature"));
        }
        // The second signature taken off.
        record.as_object_mut().unwrap().remove("mldsa_signature");
        let once = record.to_string();
        assert_eq!(reason(&once, json!({})), POST_QUANTUM_REQUIRED);
        let alone = json!({"requirePostQuantum": false, "mldsaPublicKey": null});
        let answer = step(&once, alone.clone());
        assert_eq!(answer["valid"], true);
        assert_eq!(answer["oneSignature"], json!([did_key()]));
        assert!(step(text, json!({})).get("oneSignature").is_none());
        assert_eq!(step(text, alone)["valid"], true);
        assert!(record_step_json(
            &json!({"fn": "recordStep", "record": text, "canFetch": false,
            "now": NOW, "requirePostQuantum": "no"})
        )
        .is_err());
    }

    #[test]
    fn a_signer_without_its_second_key_is_refused_unless_it_asks_for_one() {
        let mut request = json!({
            "fn": "recordSign", "seedB64": STANDARD.encode(SEED), "did": did_key(),
            "displayName": "Asha", "fileDigest": "0".repeat(64), "now": NOW,
        });
        let error = record_sign_json(&request).unwrap_err().to_string();
        assert!(error.contains("mldsaSecretKey"), "{error}");
        request["postQuantum"] = json!(false);
        let signed = record_sign_json(&request).unwrap();
        assert!(!signed["record"]
            .as_str()
            .unwrap()
            .contains("mldsa_signature"));
    }

    #[test]
    fn did_web_asks_for_its_document() {
        let pair = crate::keys::Ed25519KeyPair::from_seed(&SEED);
        let did = "did:web:example.com";
        let signed = sign(json!({"did": did}));
        let text = signed["record"].as_str().unwrap();
        // The document gives both keys, so no key is pinned here.
        let step = |text: &str, extra: Value| {
            let mut all = json!({"mldsaPublicKey": null});
            for (k, v) in extra.as_object().unwrap() {
                all[k] = v.clone();
            }
            super::tests::step(text, all)
        };
        assert_eq!(step(text, json!({}))["valid"], false);
        let asks = step(text, json!({"canFetch": true}));
        assert_eq!(asks, json!({"next": "need", "documents": [did]}));
        let document = json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#key-1"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": pair.public_multikey(),
            }, {
                "id": "#key-2", "type": "Multikey", "controller": did,
                "publicKeyMultibase": mldsa_multikey(mldsa()),
            }],
            "assertionMethod": ["#key-1", "#key-2"],
        });
        let digest = crate::media_pixels::file_digest(b"picture");
        let answers = json!({"digests": {"4": digest}, "documents": {did: document.to_string()}});
        let answer = step(text, json!({"canFetch": true, "answers": answers}));
        assert_eq!(answer["valid"], true, "{answer}");
        assert_eq!(answer["keySource"], "did:web");
        // A pinned Ed25519 key still leaves the ML-DSA key to the document.
        let pinned = json!({"canFetch": true, "answers": answers,
            "publicKey": pair.public_multikey()});
        let answer = step(text, pinned);
        assert_eq!(answer["valid"], true, "{answer}");
        assert_eq!(answer["keySource"], "pinned");
        // A document that does not list the ML-DSA key for assertions.
        let mut one_key = document.clone();
        one_key["assertionMethod"] = json!(["#key-1"]);
        let one_key = json!({"digests": {"4": digest}, "documents": {did: one_key}});
        let answer = step(text, json!({"canFetch": true, "answers": one_key}));
        assert_eq!(answer["reason"], MLDSA_KEY_MISSING);
        let failed = json!({"digests": {"4": digest}, "documents": {did: null}});
        assert_eq!(
            step(text, json!({"canFetch": true, "answers": failed}))["valid"],
            false
        );
        let mut not_listed = document.clone();
        not_listed["assertionMethod"] = json!([]);
        let answers = json!({"digests": {"4": digest}, "documents": {did: not_listed}});
        assert_eq!(
            step(text, json!({"canFetch": true, "answers": answers}))["valid"],
            false
        );
    }

    #[test]
    fn claims_follow_the_camera_facts() {
        let downloaded = sign(json!({"claim": "captured"}));
        assert_eq!(downloaded["claim"], "signed");
        assert!(downloaded["warning"].as_str().unwrap().contains("0%"));
        let camera = json!({"make": "Canon", "model": "R5", "gps": true,
            "dateTimeOriginal": "2026:12:24 09:00:00"});
        let original = sign(json!({"claim": null, "exif": camera}));
        assert_eq!(original["claim"], "captured");
        assert!(original["warning"].is_null());
        assert!(record_sign_json(&json!({"fn": "recordSign"})).is_err());
    }

    #[test]
    fn a_share_continues_its_chain() {
        let first = sign(json!({}));
        let first_text = first["record"].as_str().unwrap();
        let shared = sign(json!({"claim": "shared", "parent": first_text}));
        let shared_text = shared["record"].as_str().unwrap();
        let answer =
            chain_json(&json!({"fn": "chain", "records": [first_text, shared_text]})).unwrap();
        assert_eq!(answer["linked"], true, "{answer}");
        assert_eq!(answer["depth"], 1);
        assert!((answer["strength"].as_f64().unwrap() - 1.0 / 1.2).abs() < 1e-15);
        let swapped =
            chain_json(&json!({"fn": "chain", "records": [shared_text, first_text]})).unwrap();
        assert_eq!(swapped["linked"], false);
        let mut request = json!({"claim": "shared"});
        assert!(std::panic::catch_unwind(|| sign(request.clone())).is_err());
        request = json!({"parent": first_text});
        assert!(std::panic::catch_unwind(|| sign(request.clone())).is_err());
    }
}
