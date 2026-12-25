//! Signed records of where an agent can be reached.
//!
//! An agent signs a small record: its DID, where it can be reached now (the
//! endpoint), the lane its messages travel on (the facet), when the record
//! ends, a random nonce, and a number that grows with every record it makes.
//! A lookup service keeps these records and hands them out, but it never has
//! to be trusted: whoever reads a record checks the signature against the key
//! inside the DID, so a service can hold a record back but cannot forge one.
//!
//! The rules are the same as Python's `vouch.profiles.transport.rendezvous`
//! and `http_rendezvous`, and never looser. Nothing here connects to
//! anything, keeps anything between calls, or reads a clock: the caller
//! passes `now` and the numbers it holds.
//!
//! The rules, each one JSON request:
//!
//! * `routeBuild` `{did, endpoint, facet?, ttlSeconds?, lastSeq, now}` with
//!   `seedB64` gives `{record, seq, expires}`. With `publicKeyB64` instead, for
//!   a key held elsewhere, it gives `{unsigned, signingInput, seq, expires}`.
//!   The record's number is `now` in microseconds, and always above `lastSeq`.
//! * `routeFinish` `{unsigned, signatureB64, now}` gives `{record, seq,
//!   expires}`, only when the signature verifies.
//! * `routeVerify` `{record, now}` gives `{valid: true, did, endpoint, facet,
//!   seq, expires, nonce}` or `{valid: false, reason}`.
//! * `routeAccept` `{record, did, facet?, highestSeq, now}` gives `{endpoint,
//!   seq, expires, highestSeq}` or `{refused}`. For a sender that looked a DID
//!   up: the record must verify, name this DID and facet, use `https`, and
//!   carry a number not below the highest one this sender has taken.
//! * `routeAnnounce` `{record, held, floor, requireHttps?, now}` gives `{key,
//!   facet, size, seq, expires, record, heldExpired, heldFloor}` or
//!   `{refused, status}`. For a lookup service: whether it may keep the
//!   record. `held` is what it holds for that DID and facet (`{seq, expires,
//!   storedAt}`) and `floor` the number a dropped record left behind.
//! * `routeFloor` `{seq, expires, storedAt, now}` gives `{expired, floor}`:
//!   whether a held record has ended, and the number the service must keep
//!   in its place, until when.
//! * `fingerprint` `{did}` gives `{fingerprint}`, the name a record is looked
//!   up by: SHA-256 of the DID, in hex.
//! * `address` `{did, facet?}` gives `{address}` (`udna://did/facet`), and
//!   `{address}` gives `{did, facet}`.
//! * `inbox` `{did}` gives `{inbox}`, the `https` inbox of a `did:web`, or
//!   `{inbox: null, reason}`.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::rule_text::hex;

/// The `type` a route record carries.
pub const ROUTE_RECORD_TYPE: &str = "UdnaRouteRecord";
/// The lane Vouch Protocol messages travel on.
pub const DEFAULT_FACET: &str = "vouch.message";
/// How long a record lives when the caller does not say, in seconds.
pub const DEFAULT_TTL_SECONDS: i64 = 3600;
/// The longest a record may live from the time it is made, in seconds.
pub const MAX_TTL_SECONDS: i64 = 24 * 3600;
/// The clock difference allowed on top of [`MAX_TTL_SECONDS`], in seconds.
pub const SKEW_SECONDS: i64 = 60;
/// The longest endpoint a lookup service keeps, in characters.
pub const MAX_ENDPOINT_LENGTH: usize = 2048;
/// The longest facet a lookup service keeps, in characters.
pub const MAX_FACET_LENGTH: usize = 64;
/// The longest nonce a lookup service keeps, in characters.
pub const MAX_NONCE_LENGTH: usize = 64;
/// What each held record counts toward a service's byte limit, on top of the
/// bytes of its fields.
pub const RECORD_OVERHEAD_BYTES: u64 = 512;
/// The longest record text read, in bytes.
pub const MAX_RECORD_BYTES: usize = 16 * 1024;
/// Where a `did:web` agent takes envelopes, on its own domain.
pub const WELL_KNOWN_INBOX: &str = "/.well-known/vouch/inbox";
/// The scheme of an agent's address.
pub const UDNA_SCHEME: &str = "udna";

/// The highest record number: numbers are below 2^63.
const MAX_SEQ: u64 = i64::MAX as u64;
const US_PER_SECOND: i128 = 1_000_000;
/// 9999-12-31T23:59:59Z, the last whole second a protocol time can name.
const LAST_SECOND: i64 = 253_402_300_799;
const BUILD_MEMBERS: &[&str] = &[
    "fn",
    "seedB64",
    "publicKeyB64",
    "did",
    "endpoint",
    "facet",
    "ttlSeconds",
    "lastSeq",
    "now",
];
const RECORD_MEMBERS: &[&str] = &[
    "type",
    "did",
    "endpoint",
    "facet",
    "expires",
    "nonce",
    "seq",
    "signature",
];

/// A route record as read from its text.
struct Record {
    did: String,
    endpoint: String,
    facet: String,
    expires: String,
    nonce: String,
    signature: Option<String>,
    seq: u64,
}

impl Record {
    /// What the signature covers: every member but the signature. The number
    /// is left out when it is 0, as in records made before there were
    /// numbers.
    fn unsigned(&self) -> Value {
        let mut body = Map::new();
        body.insert("type".into(), json!(ROUTE_RECORD_TYPE));
        body.insert("did".into(), json!(self.did));
        body.insert("endpoint".into(), json!(self.endpoint));
        body.insert("facet".into(), json!(self.facet));
        body.insert("expires".into(), json!(self.expires));
        body.insert("nonce".into(), json!(self.nonce));
        if self.seq != 0 {
            body.insert("seq".into(), json!(self.seq));
        }
        Value::Object(body)
    }

    /// The record as it is sent and stored.
    fn wire_text(&self) -> String {
        let mut body = self.unsigned();
        if let (Some(signature), Value::Object(members)) = (&self.signature, &mut body) {
            members.insert("signature".into(), json!(signature));
        }
        body.to_string()
    }

    /// Why a lookup service would not keep the record for its size, if so.
    fn size_problem(&self) -> Option<String> {
        let too_long = |what: &str, text: &str, limit: usize| {
            (text.chars().count() > limit)
                .then(|| format!("the {what} is longer than {limit} characters"))
        };
        too_long("endpoint", &self.endpoint, MAX_ENDPOINT_LENGTH)
            .or_else(|| too_long("facet", &self.facet, MAX_FACET_LENGTH))
            .or_else(|| too_long("nonce", &self.nonce, MAX_NONCE_LENGTH))
    }

    /// What one held record counts toward a lookup service's byte limit.
    fn size(&self) -> u64 {
        let fields = [
            &self.did,
            &self.endpoint,
            &self.facet,
            &self.expires,
            &self.nonce,
        ];
        let text: usize = fields.iter().map(|f| f.len()).sum::<usize>()
            + self.signature.as_ref().map_or(0, String::len);
        RECORD_OVERHEAD_BYTES + text as u64
    }

    /// Whether the record is signed by the key inside its DID, has not ended
    /// at `now_us`, and ends no more than a day (and a minute) after it.
    fn verify(&self, now_us: i128) -> core::result::Result<(), String> {
        let Some(signature) = self.signature.as_deref() else {
            return Err("the route record is not signed".into());
        };
        let Some(signature_text) = signature.strip_prefix('z') else {
            return Err("the route record's signature is not base58 text".into());
        };
        if !self.did.starts_with("did:key:") {
            return Err("only a did:key can sign a route record".into());
        }
        let Some(ends) = protocol_us(&self.expires) else {
            return Err("the route record has no end time that can be read".into());
        };
        if now_us >= ends {
            return Err("the route record has ended".into());
        }
        if ends - now_us > i128::from(MAX_TTL_SECONDS + SKEW_SECONDS) * US_PER_SECOND {
            return Err("the route record ends more than a day from now".into());
        }
        let Ok(key) = crate::keys::did_key_to_ed25519(&self.did) else {
            return Err("the route record's DID holds no Ed25519 key".into());
        };
        let Ok(signature) = crate::multikey::decode_base58_bounded(signature_text) else {
            return Err("the route record's signature is not base58 text".into());
        };
        let message = crate::jcs::canonicalize(&self.unsigned());
        match crate::keys::verify(&key, &message, &signature) {
            Ok(true) => Ok(()),
            _ => Err("the route record's signature does not match its DID".into()),
        }
    }
}

/// Read a record from its text. Every refusal is a reason, never an error:
/// the text comes from someone else.
fn read_record(text: &str) -> core::result::Result<Record, String> {
    let value = crate::authority_state::parse_json_no_duplicates(text)
        .map_err(|_| "the route record is not JSON that can be read one way".to_string())?;
    let Value::Object(members) = value else {
        return Err("a route record is a JSON object".into());
    };
    if let Some(name) = members
        .keys()
        .find(|name| !RECORD_MEMBERS.contains(&name.as_str()))
    {
        return Err(format!(
            "the route record holds a member it does not know: {}",
            shown(name)
        ));
    }
    if members
        .get("type")
        .is_some_and(|kind| kind.as_str() != Some(ROUTE_RECORD_TYPE))
    {
        return Err(format!("a route record's type is {ROUTE_RECORD_TYPE}"));
    }
    let text = |name: &str, default: Option<&str>| match (members.get(name), default) {
        (Some(Value::String(s)), _) => Ok(s.clone()),
        (None, Some(d)) => Ok(d.to_string()),
        (None, None) => Err(format!("the route record has no {name}")),
        (Some(_), _) => Err(format!("the route record's {name} must be text")),
    };
    let did = text("did", None)?;
    let endpoint = text("endpoint", None)?;
    let facet = text("facet", Some(DEFAULT_FACET))?;
    let expires = text("expires", Some(""))?;
    let nonce = text("nonce", Some(""))?;
    let signature = match members.get("signature") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err("the route record's signature must be text".into()),
    };
    let seq = match members.get("seq") {
        None => 0,
        Some(v) => whole_number(v).ok_or_else(|| {
            "the route record's seq must be a whole number below 2^63".to_string()
        })?,
    };
    Ok(Record {
        did,
        endpoint,
        facet,
        expires,
        nonce,
        signature,
        seq,
    })
}

/// A whole number from 0 to 2^63 - 1, written without a fraction or an
/// exponent.
fn whole_number(value: &Value) -> Option<u64> {
    value.as_u64().filter(|n| *n <= MAX_SEQ)
}

/// A short, escaped form of a text from outside, for a reason.
fn shown(text: &str) -> String {
    let short: String = text.chars().take(40).collect();
    Value::String(short).to_string()
}

/// A protocol time in whole microseconds since 1970, rounded down as Python's
/// `datetime` keeps it. `None` when the text does not follow the grammar.
pub(crate) fn protocol_us(text: &str) -> Option<i128> {
    crate::time::parse_protocol_time_ns(text)
        .ok()
        .map(|ns| ns.div_euclid(1000))
}

/// The request's `now`, in microseconds.
pub(crate) fn now_us(request: &Value) -> Result<i128> {
    request
        .get("now")
        .and_then(Value::as_str)
        .and_then(protocol_us)
        .ok_or_else(|| CoreError::Json("\"now\" must be a protocol time".into()))
}

/// A time in microseconds, rounded up to a whole second, as protocol text.
/// Past the year 9999 it is the last second of that year.
fn whole_second_up(us: i128) -> String {
    let mut seconds = us.div_euclid(US_PER_SECOND);
    if us.rem_euclid(US_PER_SECOND) != 0 {
        seconds += 1;
    }
    let seconds = i64::try_from(seconds)
        .unwrap_or(LAST_SECOND)
        .min(LAST_SECOND);
    crate::time::epoch_seconds_to_iso(seconds)
}

fn text_member<'a>(request: &'a Value, name: &str) -> Result<&'a str> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be text")))
}

fn optional_text<'a>(request: &'a Value, name: &str, default: &'a str) -> Result<&'a str> {
    match request.get(name) {
        None => Ok(default),
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(CoreError::Json(format!("\"{name}\" must be text"))),
    }
}

/// A member that is a whole number from 0 to 2^63 - 1, or null. It must be
/// there.
fn number_or_null(request: &Value, name: &str) -> Result<Option<u64>> {
    match request.get(name) {
        Some(Value::Null) => Ok(None),
        Some(v) => whole_number(v).map(Some).ok_or_else(|| {
            CoreError::Json(format!(
                "\"{name}\" must be a whole number from 0 below 2^63, or null"
            ))
        }),
        None => Err(CoreError::Json(format!(
            "\"{name}\" is required (a number, or null)"
        ))),
    }
}

/// A member of the request that holds bytes in standard base64.
fn bytes_member(request: &Value, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let members = request
        .as_object()
        .ok_or_else(|| CoreError::Json("the request must be an object".into()))?;
    crate::rule_text::bytes_member(members, name)
}

/// Whether `endpoint` is an `https://` address (the scheme in any letter
/// case) that names a host, written in printable ASCII with no space.
fn is_https(endpoint: &str) -> bool {
    let scheme = endpoint
        .get(..8)
        .is_some_and(|start| start.eq_ignore_ascii_case("https://"));
    let host = endpoint
        .get(8..)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or("");
    scheme && !host.is_empty() && endpoint.bytes().all(|b| (0x21..0x7f).contains(&b))
}

/// The record text a lookup service or a sender reads, or the reason it is
/// not read: it is longer than [`MAX_RECORD_BYTES`] bytes.
fn bounded_record(request: &Value) -> Result<core::result::Result<&str, String>> {
    let text = text_member(request, "record")?;
    if text.len() > MAX_RECORD_BYTES {
        return Ok(Err(format!(
            "the route record is longer than {MAX_RECORD_BYTES} bytes"
        )));
    }
    Ok(Ok(text))
}

/// A signed record, with a number above the last one.
pub(crate) fn route_build_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, BUILD_MEMBERS)?;
    let did = text_member(request, "did")?;
    let endpoint = text_member(request, "endpoint")?;
    let facet = optional_text(request, "facet", DEFAULT_FACET)?;
    let ttl = match request.get("ttlSeconds") {
        None => DEFAULT_TTL_SECONDS,
        Some(v) => v
            .as_i64()
            .filter(|t| (1..=MAX_TTL_SECONDS).contains(t))
            .ok_or_else(|| {
                CoreError::Json(format!(
                    "\"ttlSeconds\" must be a whole number from 1 to {MAX_TTL_SECONDS}"
                ))
            })?,
    };
    let last = request
        .get("lastSeq")
        .and_then(whole_number)
        .ok_or_else(|| {
            CoreError::Json("\"lastSeq\" must be a whole number from 0 below 2^63".into())
        })?;
    let now = now_us(request)?;

    let members = request
        .as_object()
        .ok_or_else(|| CoreError::Json("the request must be an object".into()))?;
    let seed = match request.get("seedB64") {
        Some(_) => Some(crate::rule_text::seed_member(members, "seedB64")?),
        None => None,
    };
    let public_key = match (&seed, request.get("publicKeyB64")) {
        (Some(_), Some(_)) => {
            return Err(CoreError::Json(
                "give \"seedB64\" or \"publicKeyB64\", not both".into(),
            ))
        }
        (Some(seed), None) => crate::keys::Ed25519KeyPair::from_seed_slice(&seed[..])?
            .public_key()
            .to_vec(),
        (None, Some(_)) => {
            let key = bytes_member(request, "publicKeyB64")?;
            crate::keys::strict_verifying_key(&key)?;
            key.to_vec()
        }
        (None, None) => {
            return Err(CoreError::Json(
                "\"seedB64\" or \"publicKeyB64\" is required".into(),
            ))
        }
    };
    if crate::keys::ed25519_to_did_key(&public_key)? != did {
        return Err(CoreError::Json(
            "\"did\" must be the did:key of the signing key".into(),
        ));
    }

    let seq = now.max(i128::from(last) + 1);
    if seq > i128::from(MAX_SEQ) {
        return Err(CoreError::Json(
            "no record number is left above \"lastSeq\"".into(),
        ));
    }
    let ends = now + i128::from(ttl) * US_PER_SECOND;
    if ends > i128::from(LAST_SECOND) * US_PER_SECOND {
        return Err(CoreError::Json(
            "a record made now would end after the year 9999".into(),
        ));
    }
    let mut nonce = [0u8; 12];
    crate::random::fill(&mut nonce)
        .map_err(|e| CoreError::Crypto(format!("no random bytes for the nonce: {e}")))?;
    let mut record = Record {
        did: did.to_string(),
        endpoint: endpoint.to_string(),
        facet: facet.to_string(),
        expires: whole_second_up(ends),
        nonce: hex(&nonce),
        signature: None,
        seq: seq as u64,
    };
    if let Some(problem) = record.size_problem() {
        return Err(CoreError::Json(problem));
    }
    let message = crate::jcs::canonicalize(&record.unsigned());
    let Some(seed) = seed else {
        return Ok(json!({
            "unsigned": record.unsigned().to_string(),
            "signingInput": STANDARD.encode(&message),
            "seq": record.seq,
            "expires": record.expires,
        }));
    };
    let signature = crate::keys::Ed25519KeyPair::from_seed_slice(&seed[..])?.sign(&message);
    record.signature = Some(format!("z{}", bs58::encode(signature).into_string()));
    Ok(json!({
        "record": record.wire_text(),
        "seq": record.seq,
        "expires": record.expires,
    }))
}

/// Put a signature made elsewhere on a record, once it verifies.
pub(crate) fn route_finish_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, &["fn", "unsigned", "signatureB64", "now"])?;
    let text = text_member(request, "unsigned")?;
    let signature = bytes_member(request, "signatureB64")?;
    let now = now_us(request)?;
    let mut record = read_record(text).map_err(CoreError::Json)?;
    if record.signature.is_some() {
        return Err(CoreError::Json(
            "\"unsigned\" must not hold a signature".into(),
        ));
    }
    if let Some(problem) = record.size_problem() {
        return Err(CoreError::Json(problem));
    }
    record.signature = Some(format!("z{}", bs58::encode(&signature[..]).into_string()));
    record.verify(now).map_err(CoreError::Json)?;
    Ok(json!({
        "record": record.wire_text(),
        "seq": record.seq,
        "expires": record.expires,
    }))
}

/// Whether a record is signed by the agent it names.
pub(crate) fn route_verify_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, &["fn", "record", "now"])?;
    let text = bounded_record(request)?;
    let now = now_us(request)?;
    let checked = text
        .and_then(read_record)
        .and_then(|record| record.verify(now).map(|()| record));
    Ok(match checked {
        Ok(record) => json!({
            "valid": true,
            "did": record.did,
            "endpoint": record.endpoint,
            "facet": record.facet,
            "seq": record.seq,
            "expires": record.expires,
            "nonce": record.nonce,
        }),
        Err(reason) => json!({"valid": false, "reason": reason}),
    })
}

/// Whether to use a record: signed, for this agent, in date, and not older
/// than one already seen.
pub(crate) fn route_accept_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(
        request,
        &["fn", "record", "did", "facet", "highestSeq", "now"],
    )?;
    let text = bounded_record(request)?;
    let did = text_member(request, "did")?;
    let facet = optional_text(request, "facet", DEFAULT_FACET)?;
    let highest = number_or_null(request, "highestSeq")?;
    let now = now_us(request)?;
    let decided = text.and_then(|text| {
        let record = read_record(text)?;
        if let Some(problem) = record.size_problem() {
            return Err(problem);
        }
        record.verify(now)?;
        if record.did != did {
            return Err("the route record is for another DID".into());
        }
        if record.facet != facet {
            return Err("the route record is for another facet".into());
        }
        if !is_https(&record.endpoint) {
            return Err("the route record's endpoint is not an https:// URL".into());
        }
        if record.seq == 0 {
            return Err("the route record has no number".into());
        }
        if highest.is_some_and(|h| record.seq < h) {
            return Err("the route record is older than one already taken".into());
        }
        Ok(record)
    });
    Ok(match decided {
        Ok(record) => json!({
            "endpoint": record.endpoint,
            "seq": record.seq,
            "expires": record.expires,
            "highestSeq": highest.map_or(record.seq, |h| h.max(record.seq)),
        }),
        Err(reason) => json!({ "refused": reason }),
    })
}

/// What a lookup service holds for one DID and facet.
struct Held {
    seq: u64,
    expires: String,
    stored_at: Option<i128>,
}

/// Read `seq`, `expires` and `storedAt` from `source`. `label` goes in front
/// of each name in an error.
fn read_held(source: &Value, label: &str) -> Result<Held> {
    let seq = source
        .get("seq")
        .and_then(whole_number)
        .ok_or_else(|| CoreError::Json(format!("\"{label}seq\" must be a whole number")))?;
    let expires = source
        .get("expires")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("\"{label}expires\" must be text")))?;
    let stored_at = match source.get("storedAt") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_str().and_then(protocol_us).ok_or_else(|| {
            CoreError::Json(format!("\"{label}storedAt\" must be a protocol time"))
        })?),
    };
    Ok(Held {
        seq,
        expires: expires.to_string(),
        stored_at,
    })
}

/// Whether a held record has ended at `now`, and if so the number a lookup
/// service keeps in its place, and until when. A record signed before the
/// held one ends at most a day and a minute after the held one was signed,
/// and the held one was signed no later than the service stored it or than
/// it ends. After that time no older record can still be in date, so no
/// number is needed.
fn floor_of(held: &Held, now: i128) -> (bool, Value) {
    let ends = protocol_us(&held.expires);
    if ends.is_some_and(|ends| now < ends) {
        return (false, Value::Null);
    }
    let ends = ends.unwrap_or(now);
    let signed_by = held.stored_at.map_or(ends, |stored| stored.min(ends));
    let until = signed_by + i128::from(MAX_TTL_SECONDS + SKEW_SECONDS) * US_PER_SECOND;
    if until > now {
        (
            true,
            json!({"seq": held.seq, "until": whole_second_up(until)}),
        )
    } else {
        (true, Value::Null)
    }
}

/// Whether a lookup service may keep a record.
pub(crate) fn route_announce_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(
        request,
        &["fn", "record", "held", "floor", "requireHttps", "now"],
    )?;
    let text = bounded_record(request)?;
    let held = match request.get("held") {
        None => return Err(CoreError::Json("\"held\" is required (or null)".into())),
        Some(Value::Null) => None,
        Some(held) => {
            object(held, &["seq", "expires", "storedAt"])
                .map_err(|_| CoreError::Json("\"held\" takes seq, expires and storedAt".into()))?;
            Some(read_held(held, "held.")?)
        }
    };
    let floor = number_or_null(request, "floor")?;
    let require_https = match request.get("requireHttps") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(CoreError::Json(
                "\"requireHttps\" must be true or false".into(),
            ))
        }
    };
    let now = now_us(request)?;
    let text = match text {
        Ok(text) => text,
        Err(reason) => return Ok(json!({"refused": reason, "status": 413})),
    };
    let lowest = held.as_ref().map(|h| h.seq).max(floor);
    let decided = read_record(text).and_then(|record| {
        if require_https && !is_https(&record.endpoint) {
            return Err("the endpoint must be an https:// URL".into());
        }
        if let Some(problem) = record.size_problem() {
            return Err(format!("the route record is too large: {problem}"));
        }
        record.verify(now)?;
        if record.seq == 0 {
            return Err("the route record has no number".into());
        }
        if lowest.is_some_and(|lowest| record.seq <= lowest) {
            return Err("the route record is not newer than the one held".into());
        }
        Ok(record)
    });
    let record = match decided {
        Ok(record) => record,
        Err(reason) => return Ok(json!({"refused": reason, "status": 400})),
    };
    let (held_expired, held_floor) = held
        .as_ref()
        .map_or((false, Value::Null), |held| floor_of(held, now));
    Ok(json!({
        "key": fingerprint(&record.did),
        "facet": record.facet,
        "size": record.size(),
        "seq": record.seq,
        "expires": record.expires,
        "record": record.wire_text(),
        "heldExpired": held_expired,
        "heldFloor": held_floor,
    }))
}

/// The lowest number a lookup service still takes for an agent.
pub(crate) fn route_floor_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, &["fn", "seq", "expires", "storedAt", "now"])?;
    let held = read_held(request, "")?;
    let (expired, floor) = floor_of(&held, now_us(request)?);
    Ok(json!({"expired": expired, "floor": floor}))
}

fn fingerprint(did: &str) -> String {
    hex(&Sha256::digest(did.as_bytes()))
}

/// The name a record is looked up by.
pub(crate) fn fingerprint_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, &["fn", "did"])?;
    Ok(json!({"fingerprint": fingerprint(text_member(request, "did")?)}))
}

/// An agent's `udna://` address.
pub(crate) fn address_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, &["fn", "did", "facet", "address"])?;
    if request.get("address").is_some() {
        if request.get("did").is_some() || request.get("facet").is_some() {
            return Err(CoreError::Json(
                "give \"address\" alone, or \"did\" and \"facet\"".into(),
            ));
        }
        let address = text_member(request, "address")?;
        let body = address
            .strip_prefix("udna://")
            .ok_or_else(|| CoreError::Json("an address starts with udna://".into()))?;
        let (did, facet) = body.rsplit_once('/').unwrap_or((body, DEFAULT_FACET));
        if did.is_empty() {
            return Err(CoreError::Json("the address names no DID".into()));
        }
        return Ok(json!({"did": did, "facet": facet}));
    }
    let did = text_member(request, "did")?;
    if did.is_empty() {
        return Err(CoreError::Json("an address needs a DID".into()));
    }
    let facet = match request.get("facet") {
        None => DEFAULT_FACET,
        Some(Value::Null) => "",
        Some(Value::String(s)) => s,
        Some(_) => return Err(CoreError::Json("\"facet\" must be text or null".into())),
    };
    let address = if facet.is_empty() {
        format!("{UDNA_SCHEME}://{did}")
    } else {
        format!("{UDNA_SCHEME}://{did}/{facet}")
    };
    Ok(json!({ "address": address }))
}

/// The address of an agent's inbox.
pub(crate) fn inbox_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, &["fn", "did"])?;
    let did = text_member(request, "did")?;
    if !did.starts_with("did:web:") {
        return Ok(json!({
            "inbox": null,
            "reason": "only a did:web has an inbox on its own domain",
        }));
    }
    Ok(match crate::did_web::parse_did_web(did) {
        Ok(web) => {
            let authority = match web.port {
                Some(port) => format!("{}:{port}", web.host),
                None => web.host,
            };
            json!({"inbox": format!("https://{authority}{WELL_KNOWN_INBOX}")})
        }
        Err(e) => json!({"inbox": null, "reason": e.to_string()}),
    })
}
