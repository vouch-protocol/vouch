//! The record's envelope (3.1): `@context`, `type`, `id`, `issuer`, the
//! validity period, `credentialSubject`'s own members and
//! `credentialStatus`, with the DID spellings of 3.3.1.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use super::codes;
use super::read::{self, join, refuse, R};
use crate::engagement::names::{self, codes as vcodes, Stage};

/// The longest DID this core reads, in bytes.
pub const MAX_DID_BYTES: usize = 2048;

/// The longest `statusListCredential` URL or entry `id`, in bytes.
pub const MAX_STATUS_URL_BYTES: usize = 2048;

/// The most `credentialStatus` entries (the core's status-list limit).
pub const MAX_STATUS_ENTRIES: usize = crate::status_list::MAX_STATUS_ENTRIES;

/// True for a grant `id` (3.1): `urn:uuid:` and a lower-case 8-4-4-4-12 hex
/// UUID.
pub(super) fn is_grant_id(id: &str) -> bool {
    let Some(u) = id.strip_prefix("urn:uuid:") else {
        return false;
    };
    let b = u.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

/// A DID that passed 3.3.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDid {
    /// The canonical spelling.
    pub did: String,
    /// The `did:web` or `did:webvh` host, lower case, when the DID has one.
    pub host: Option<String>,
    /// A builder lowered the host (report `lowered`).
    pub lowered: bool,
}

fn did_refusal(detail: impl Into<String>) -> names::Refusal {
    names::Refusal::new(codes::DID_INVALID, detail)
}

fn hex_val(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// RFC 3986 section 6.2.2's minimal spelling of one percent-encoded part:
/// escapes of unreserved characters decoded, every other escape in
/// upper-case hex. None when a `%` does not start an escape.
fn normalize_escapes(part: &str) -> Option<String> {
    let b = part.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = hex_val(*b.get(i + 1)?)?;
            let lo = hex_val(*b.get(i + 2)?)?;
            let c = hi * 16 + lo;
            if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
                out.push(char::from(c));
            } else {
                out.push_str(&format!("%{c:02X}"));
            }
            i += 3;
        } else {
            out.push(char::from(b[i]));
            i += 1;
        }
    }
    Some(out)
}

/// The host rules of 3.3.1 for a DID's host, as a builder or the validator
/// reads it. A refusal is `did_invalid`, and its detail names the host code;
/// upper case in a validated grant is `not_canonical`.
fn did_host(host: &str, stage: Stage) -> Result<(String, bool), names::Refusal> {
    let named = |e: names::Refusal| {
        if e.code == vcodes::NOT_CANONICAL {
            return names::Refusal::new(e.code, format!("in the DID's host: {}", e.detail));
        }
        did_refusal(format!(
            "the DID's host {host:?} is refused ({}): {}",
            e.code, e.detail
        ))
    };
    match stage {
        Stage::Build => names::build_name(host)
            .map(|b| (b.name, b.lowered))
            .map_err(named),
        Stage::Validate => {
            names::validate_name(host).map_err(named)?;
            Ok((host.to_string(), false))
        }
    }
}

/// A `did:web` or `did:webvh` domain part (`host` or `host%3Aport`) read by
/// 3.3.1: its canonical spelling, the same with the host as written, the
/// canonical host, and whether a builder lowered it.
struct DidDomain {
    canonical: String,
    as_written: String,
    host: String,
    lowered: bool,
}

fn did_domain(part: &str, stage: Stage) -> Result<DidDomain, names::Refusal> {
    let lower = part.to_ascii_lowercase();
    let (written, port) = match lower.find("%3a") {
        Some(i) => (&part[..i], Some(&part[i + 3..])),
        None => (part, None),
    };
    let (host, lowered) = did_host(written, stage)?;
    let mut tail = String::new();
    if let Some(p) = port {
        let pb = p.as_bytes();
        let n: u32 = p.parse().unwrap_or(0);
        if pb.is_empty()
            || pb.len() > 5
            || pb[0] == b'0'
            || !pb.iter().all(u8::is_ascii_digit)
            || !(1..=65535).contains(&n)
        {
            return Err(did_refusal(
                "a DID's port is 1 to 65535, with no leading zero",
            ));
        }
        if n != 443 {
            tail = format!("%3A{n}");
        }
    }
    Ok(DidDomain {
        canonical: format!("{host}{tail}"),
        as_written: format!("{written}{tail}"),
        host,
        lowered,
    })
}

/// The path segments of a `did:web` or `did:webvh` DID in their minimal
/// spelling, each with its leading `:`.
fn did_segments<'a>(parts: impl Iterator<Item = &'a str>) -> Result<String, names::Refusal> {
    let mut out = String::new();
    for seg in parts {
        let seg = normalize_escapes(seg)
            .ok_or_else(|| did_refusal("a DID path segment holds a broken escape"))?;
        out.push(':');
        out.push_str(&seg);
    }
    Ok(out)
}

/// The generic DID syntax (W3C DID Core): `did:`, a method name of lower-case
/// letters and digits, and a method-specific ID of `idchar`s and `:`, not
/// ending in `:`.
fn generic_did_ok(did: &str) -> bool {
    let Some(rest) = did.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    if method.is_empty()
        || !method
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return false;
    }
    let b = id.as_bytes();
    if b.is_empty() || b[b.len() - 1] == b':' {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if b.len() < i + 3 || hex_val(b[i + 1]).is_none() || hex_val(b[i + 2]).is_none() {
                    return false;
                }
                i += 3;
            }
            c if c.is_ascii_alphanumeric() || b".-_:".contains(&c) => i += 1,
            _ => return false,
        }
    }
    true
}

/// Read a DID as 3.3.1 says (`did_invalid`): at most 2048 bytes, no DID URL
/// (path, query or fragment). A `did:key` must decode to an Ed25519 key. A
/// `did:web` or `did:webvh` host follows rules 1 to 12 (a builder lowers
/// it), and the rest is RFC 3986's minimal spelling: the port separator
/// `%3A`, no `%3A443`, escapes of unreserved characters decoded, other
/// escapes in upper-case hex. Another spelling is `not_canonical`, in
/// builders and the validator alike, because only the host's case has a
/// builder rewrite. Every other method follows the generic DID syntax and
/// compares byte for byte. Paths are the DID's own.
pub fn check_did(did: &str, stage: Stage) -> Result<CheckedDid, names::Refusal> {
    if did.len() > MAX_DID_BYTES {
        return Err(did_refusal(format!(
            "a DID is at most {MAX_DID_BYTES} bytes"
        )));
    }
    if did.contains(['/', '?', '#']) {
        return Err(did_refusal(
            "a DID here names a party, so a DID URL (a path, query or fragment) is refused",
        ));
    }
    if did.starts_with("did:key:") {
        crate::keys::did_key_to_ed25519(did).map_err(|e| {
            did_refusal(format!(
                "a did:key here must hold an Ed25519 public key ({e})"
            ))
        })?;
        return Ok(CheckedDid {
            did: did.to_string(),
            host: None,
            lowered: false,
        });
    }
    if let Some(rest) = did.strip_prefix("did:web:") {
        crate::did_web::parse_did_web(did)
            .map_err(|e| did_refusal(format!("not a valid did:web DID ({e})")))?;
        let mut parts = rest.split(':');
        let d = did_domain(parts.next().unwrap_or(""), stage)?;
        let segments = did_segments(parts)?;
        let canonical = format!("did:web:{}{segments}", d.canonical);
        let as_written = format!("did:web:{}{segments}", d.as_written);
        return finish_web(did, canonical, as_written, d.host, d.lowered);
    }
    if let Some(rest) = did.strip_prefix("did:webvh:") {
        crate::did_webvh::parse(did)
            .map_err(|e| did_refusal(format!("not a valid did:webvh DID ({})", e.text)))?;
        let mut parts = rest.split(':');
        let scid = parts.next().unwrap_or("");
        let d = did_domain(parts.next().unwrap_or(""), stage)?;
        let segments = did_segments(parts)?;
        let canonical = format!("did:webvh:{scid}:{}{segments}", d.canonical);
        let as_written = format!("did:webvh:{scid}:{}{segments}", d.as_written);
        return finish_web(did, canonical, as_written, d.host, d.lowered);
    }
    if !generic_did_ok(did) {
        return Err(did_refusal(
            "not a DID: write did:, a method name in lower-case letters and digits, ':' and the \
             method's identifier",
        ));
    }
    Ok(CheckedDid {
        did: did.to_string(),
        host: None,
        lowered: false,
    })
}

/// Accept a web DID when it is canonical, or when only its host's case
/// differs and a builder lowered it (report `lowered`). Any other spelling
/// is `not_canonical`.
fn finish_web(
    did: &str,
    canonical: String,
    as_written: String,
    host: String,
    lowered: bool,
) -> Result<CheckedDid, names::Refusal> {
    if as_written != did {
        return Err(names::Refusal::new(
            vcodes::NOT_CANONICAL,
            format!("write this DID as {canonical}"),
        ));
    }
    Ok(CheckedDid {
        did: canonical,
        host: Some(host),
        lowered,
    })
}

/// True when a DID is in its canonical spelling.
pub fn is_canonical_did(did: &str) -> bool {
    check_did(did, Stage::Validate).is_ok()
}

/// Read a DID member (`wrong_type`, then [`check_did`]) at an absolute path.
pub(super) fn did_member(value: &Value, path: &str, what: &str, stage: Stage) -> R<CheckedDid> {
    let s = read::string(value, path, what)?;
    check_did(s, stage).map_err(|e| e.at(path))
}

/// Read `@context` (3.1): exactly the three URLs, in order.
pub(super) fn context(value: Option<&Value>, required: bool) -> R<()> {
    match value {
        None if required => Err(refuse(
            codes::MISSING_CONTEXT,
            "/@context",
            "a grant has @context",
        )),
        None => Ok(()),
        Some(v) => {
            let ok = v.as_array().is_some_and(|a| {
                a.len() == super::CONTEXTS.len()
                    && a.iter()
                        .zip(super::CONTEXTS)
                        .all(|(x, c)| x.as_str() == Some(c))
            });
            if ok {
                Ok(())
            } else {
                Err(refuse(
                    codes::CONTEXT_INVALID,
                    "/@context",
                    format!("@context is exactly {}", json!(super::CONTEXTS)),
                ))
            }
        }
    }
}

/// Read `type` (3.1): exactly the two names, in order.
pub(super) fn types(value: Option<&Value>, required: bool) -> R<()> {
    match value {
        None if required => Err(refuse(codes::MISSING_TYPE, "/type", "a grant has type")),
        None => Ok(()),
        Some(v) => {
            let ok = v.as_array().is_some_and(|a| {
                a.len() == super::TYPES.len()
                    && a.iter()
                        .zip(super::TYPES)
                        .all(|(x, t)| x.as_str() == Some(t))
            });
            if ok {
                Ok(())
            } else {
                Err(refuse(
                    codes::TYPE_INVALID,
                    "/type",
                    format!("type is exactly {}", json!(super::TYPES)),
                ))
            }
        }
    }
}

/// Read `id` (3.1).
pub(super) fn grant_id(value: Option<&Value>) -> R<String> {
    let Some(v) = value else {
        return Err(refuse(codes::MISSING_ID, "/id", "a grant has an id"));
    };
    let s = read::string(v, "/id", "id")?;
    if !is_grant_id(s) {
        return Err(refuse(
            codes::ID_INVALID,
            "/id",
            "id is urn:uuid: and a lower-case UUID, such as \
             urn:uuid:00000000-0000-4000-8000-000000000001",
        ));
    }
    Ok(s.to_string())
}

/// One `credentialStatus` entry (3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusEntry {
    pub id: Option<String>,
    /// `revocation` or `suspension`.
    pub purpose: String,
    pub index: u64,
    pub list_credential: String,
}

impl StatusEntry {
    /// The entry's JSON.
    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(id) = &self.id {
            m.insert("id".into(), Value::String(id.clone()));
        }
        m.insert("type".into(), json!("BitstringStatusListEntry"));
        m.insert("statusPurpose".into(), Value::String(self.purpose.clone()));
        m.insert(
            "statusListIndex".into(),
            Value::String(self.index.to_string()),
        );
        m.insert(
            "statusListCredential".into(),
            Value::String(self.list_credential.clone()),
        );
        Value::Object(m)
    }
}

fn printable_url(s: &str) -> bool {
    (1..=MAX_STATUS_URL_BYTES).contains(&s.len()) && s.bytes().all(|b| (0x21..0x7f).contains(&b))
}

fn status_entry(value: &Value, path: &str) -> R<StatusEntry> {
    let obj = read::object(value, path, "a credentialStatus entry")?;
    read::first_unknown(
        obj,
        &[
            "id",
            "type",
            "statusPurpose",
            "statusListIndex",
            "statusListCredential",
        ],
        path,
    )?;
    let bad = |member: &str, detail: &str| {
        refuse(
            codes::CREDENTIAL_STATUS_INVALID,
            &join(path, member),
            detail.to_string(),
        )
    };
    let get = |member: &str| -> R<&str> {
        match obj.get(member) {
            None => Err(bad(member, "each credentialStatus entry has this member")),
            Some(v) => read::string(v, &join(path, member), member),
        }
    };
    if get("type")? != "BitstringStatusListEntry" {
        return Err(bad("type", "type is BitstringStatusListEntry"));
    }
    let purpose = get("statusPurpose")?;
    if purpose != "revocation" && purpose != "suspension" {
        return Err(bad(
            "statusPurpose",
            "statusPurpose is revocation or suspension",
        ));
    }
    let index_text = get("statusListIndex")?;
    let ib = index_text.as_bytes();
    let index = (!ib.is_empty()
        && ib.len() <= 16
        && ib.iter().all(u8::is_ascii_digit)
        && (ib.len() == 1 || ib[0] != b'0'))
        .then(|| index_text.parse::<u64>().ok())
        .flatten()
        .filter(|n| *n <= read::MAX_SAFE as u64)
        .ok_or_else(|| {
            bad(
                "statusListIndex",
                "statusListIndex is a decimal string with no leading zero, at most 2^53 - 1",
            )
        })?;
    let list_credential = get("statusListCredential")?;
    if !list_credential.starts_with("https://") || !printable_url(list_credential) {
        return Err(bad(
            "statusListCredential",
            "statusListCredential is an https:// URL of printable ASCII, at most 2048 bytes",
        ));
    }
    let id = match obj.get("id") {
        None => None,
        Some(v) => {
            let s = read::string(v, &join(path, "id"), "id")?;
            if !printable_url(s) || !s.contains(':') {
                return Err(bad(
                    "id",
                    "an entry's id is a URL of printable ASCII, at most 2048 bytes",
                ));
            }
            Some(s.to_string())
        }
    };
    Ok(StatusEntry {
        id,
        purpose: purpose.to_string(),
        index,
        list_credential: list_credential.to_string(),
    })
}

/// Read `credentialStatus` (3.1): a non-empty list of at most 8 entries,
/// sorted by JCS bytes, with no repeats. A builder sorts; the validator
/// refuses an unsorted list (`not_canonical`). A repeat is
/// `duplicate_entry` in both.
pub(super) fn credential_status(value: &Value, stage: Stage) -> R<Vec<StatusEntry>> {
    let path = "/credentialStatus";
    let items = read::list(value, path, "credentialStatus")?;
    if items.is_empty() {
        return Err(refuse(
            codes::CREDENTIAL_STATUS_INVALID,
            path,
            "credentialStatus is a non-empty list; leave it out for a grant with no status list",
        ));
    }
    let mut entries = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        entries.push((status_entry(item, &read::at(path, i))?, i));
    }
    let key = |e: &StatusEntry| crate::jcs::canonicalize_to_string(&e.to_json());
    let mut sorted = entries.clone();
    sorted.sort_by(|a, b| key(&a.0).cmp(&key(&b.0)).then(a.1.cmp(&b.1)));
    for w in sorted.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(refuse(
                vcodes::DUPLICATE_ENTRY,
                &read::at(path, w[0].1.max(w[1].1)),
                format!(
                    "this status entry repeats {}",
                    read::at(path, w[0].1.min(w[1].1))
                ),
            ));
        }
    }
    if sorted.len() > MAX_STATUS_ENTRIES {
        return Err(refuse(
            vcodes::LIST_TOO_LONG,
            path,
            format!("at most {MAX_STATUS_ENTRIES} credentialStatus entries"),
        ));
    }
    if stage == Stage::Validate {
        if let Some(i) = (0..entries.len()).find(|&i| entries[i].1 != sorted[i].1) {
            return Err(refuse(
                vcodes::NOT_CANONICAL,
                &read::at(path, i),
                "credentialStatus entries are sorted by their JCS bytes",
            ));
        }
    }
    Ok(sorted.into_iter().map(|(e, _)| e).collect())
}
