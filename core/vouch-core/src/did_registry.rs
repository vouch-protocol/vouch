//! The list of revoked DIDs that a domain publishes about its own agents.
//!
//! The list is at `https://{host}[:{port}]/.well-known/did-revocations.json`:
//!
//! ```json
//! {"revocations": [
//!   {"did": "did:web:example.com:agent1", "revoked_at": 1764547200,
//!    "reason": "key lost", "revoked_by": null, "effective_from": null}
//! ]}
//! ```
//!
//! The host fetches the list. This module says where it is and what it says,
//! as the Python reference `vouch.status.registry` does.
//!
//! An error here means "nobody knows", and the caller refuses. It never means
//! "not revoked".

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::borrow::Cow;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Number, Value};

use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::time::parse_protocol_time_ns;

/// The largest list read, in bytes.
pub const MAX_BYTES: usize = 1024 * 1024;

/// The deepest JSON nesting a list may have.
const MAX_NESTING: usize = 64;

const LIST_PATH: &str = "/.well-known/did-revocations.json";
const NS_PER_SECOND: i128 = 1_000_000_000;

fn refuse<T>(text: impl Into<String>) -> Result<T> {
    Err(CoreError::Json(text.into()))
}

/// Why a list cannot be used. `why` is fixed text: nothing from the list is
/// repeated.
fn malformed(why: &str) -> CoreError {
    CoreError::Json(format!("the revocation list is malformed: {why}"))
}

/// One entry of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationRecord {
    /// The revoked DID.
    pub did: String,
    /// When it was revoked, in seconds since 1970.
    pub revoked_at: i128,
    /// Why, in the publisher's words.
    pub reason: String,
    /// The DID of who revoked it.
    pub revoked_by: Option<String>,
    /// The second from which the DID is refused. None means at once.
    pub effective_from: Option<i128>,
}

impl RevocationRecord {
    /// Read one entry. Members it does not know are ignored, so that a
    /// publisher can add one. The ones it knows must have their types.
    fn read(entry: &Value) -> Result<Self> {
        let Some(entry) = entry.as_object() else {
            return Err(malformed("an entry is not an object"));
        };
        let did = match entry.get("did") {
            Some(Value::String(did)) if !did.is_empty() => did.clone(),
            _ => return Err(malformed("did must be text that is not empty")),
        };
        let Some(revoked_at) = entry.get("revoked_at").and_then(whole) else {
            return Err(malformed("revoked_at must be a whole number"));
        };
        let Some(Value::String(reason)) = entry.get("reason") else {
            return Err(malformed("reason must be text"));
        };
        let revoked_by = match entry.get("revoked_by") {
            None | Some(Value::Null) => None,
            Some(Value::String(did)) => Some(did.clone()),
            Some(_) => return Err(malformed("revoked_by must be text")),
        };
        let effective_from = match entry.get("effective_from") {
            None | Some(Value::Null) => None,
            Some(seconds) => Some(
                whole(seconds).ok_or_else(|| malformed("effective_from must be a whole number"))?,
            ),
        };
        Ok(Self {
            did,
            revoked_at,
            reason: reason.clone(),
            revoked_by,
            effective_from,
        })
    }

    /// Whether the entry counts at `now_ns` (nanoseconds since 1970).
    pub fn in_effect(&self, now_ns: i128) -> bool {
        self.effective_from
            .is_none_or(|from| now_ns >= from * NS_PER_SECOND)
    }

    fn to_json(&self) -> Value {
        let number = |n: i128| Number::from_i128(n).map_or(Value::Null, Value::Number);
        json!({
            "did": self.did,
            "revoked_at": number(self.revoked_at),
            "reason": self.reason,
            "revoked_by": self.revoked_by,
            "effective_from": self.effective_from.map(number),
        })
    }
}

/// A JSON whole number. `1.0` and `true` are not one.
fn whole(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

/// Where the domain of `did` publishes its list.
///
/// None when no domain stands behind the DID, as with did:key: there is no
/// list to ask. Errors for a did:web or did:webvh that is not well formed.
pub fn registry_url(did: &str) -> Result<Option<String>> {
    let (host, port) = if did.starts_with(crate::did_webvh::PREFIX) {
        let Ok(parsed) = crate::did_webvh::parse(did) else {
            return refuse("not a well-formed did:webvh identifier");
        };
        (parsed.host, parsed.port)
    } else if did.starts_with("did:web:") {
        let Ok(parsed) = crate::did_web::parse_did_web(did) else {
            return refuse("not a well-formed did:web identifier");
        };
        (parsed.host, parsed.port)
    } else {
        return Ok(None);
    };
    Ok(Some(match port {
        None => format!("https://{host}{LIST_PATH}"),
        Some(port) => format!("https://{host}:{port}{LIST_PATH}"),
    }))
}

/// The entries of a published list, every one of them checked.
///
/// Errors when the list is too large, is nested too deeply, is not UTF-8
/// JSON, names a member twice, or holds an entry that is not well formed. One
/// bad entry makes the whole list unusable: it may be the one that matters.
pub fn read_list(body: &[u8]) -> Result<Vec<RevocationRecord>> {
    if body.len() > MAX_BYTES {
        return Err(malformed("it is larger than 1 MiB"));
    }
    if crate::nesting::text_too_deep(body, MAX_NESTING) {
        return Err(malformed("it is nested too deeply"));
    }
    let list = core::str::from_utf8(body)
        .ok()
        .and_then(|text| crate::authority_state::parse_json_no_duplicates(text).ok())
        .ok_or_else(|| malformed("it is not valid JSON, or it names a member twice"))?;
    match list.get("revocations") {
        Some(Value::Array(entries)) => entries.iter().map(RevocationRecord::read).collect(),
        _ => Err(malformed("it must be an object with a revocations array")),
    }
}

/// `{"fn": "registryAddress", "did": text}` to `{"url": text | null,
/// "maxBytes": n}`.
///
/// `url` is null when no domain stands behind the DID: then there is no list,
/// and this DID is not on one. Fetch the list over https, from a public
/// address, with no redirects, and stop at `maxBytes`.
pub fn registry_address_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "did"])?;
    Ok(json!({ "url": registry_url(did_of(members)?)?, "maxBytes": MAX_BYTES }))
}

/// `{"fn": "registryRead", "did": text, "status": 200 | 404, "body": text |
/// {"b64": text} | null, "now": time}` to `{"revoked": bool, "record":
/// {...} | null}`.
///
/// 404 means that the domain publishes no list. Every other answer but 200 is
/// an error, and so is a list that cannot be used. `body` is the body as it
/// was received. `b64` is the safer form: a reader that turns the bytes into
/// text can hide a bad one.
///
/// The DID must be the same text as in the list. `record` is the first entry
/// for it, with the names used in the list. It may be there when `revoked` is
/// false: its `effective_from` has not come yet. So keep the list and ask
/// again, and do not keep the answer. The words in it are the publisher's.
pub fn registry_read_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "did", "status", "body", "now"])?;
    let did = did_of(members)?;
    if registry_url(did)?.is_none() {
        return refuse("this DID has no domain that publishes a list");
    }
    let Some(now) = members.get("now").and_then(Value::as_str) else {
        return refuse("now must be a protocol time");
    };
    let now = parse_protocol_time_ns(now)?;
    let records = match members.get("status").and_then(Value::as_u64) {
        Some(200) => read_list(&body_of(members)?)?,
        Some(404) => Vec::new(),
        _ => return refuse("the revocation list could not be fetched"),
    };
    let mut own = records.iter().filter(|record| record.did == did).peekable();
    let first = own.peek().map(|record| record.to_json());
    Ok(json!({
        "revoked": own.any(|record| record.in_effect(now)),
        "record": first,
    }))
}

fn did_of(members: &Map<String, Value>) -> Result<&str> {
    match members.get("did") {
        Some(Value::String(did)) => Ok(did),
        _ => refuse("did must be text"),
    }
}

/// The bytes of the body, as they were received.
fn body_of(members: &Map<String, Value>) -> Result<Cow<'_, [u8]>> {
    let bytes = match members.get("body") {
        Some(Value::String(text)) => Some(Cow::Borrowed(text.as_bytes())),
        Some(Value::Object(form)) if form.len() == 1 => form
            .get("b64")
            .and_then(Value::as_str)
            .and_then(|text| STANDARD.decode(text).ok())
            .map(Cow::Owned),
        _ => None,
    };
    bytes.ok_or_else(|| CoreError::Json("body must be text or {\"b64\": base64 text}".into()))
}
