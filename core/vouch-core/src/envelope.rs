//! A sealed envelope for sending a credential from one agent to another.
//!
//! The envelope carries three parts, each kept as it is: the signed
//! credential (`payload`), any attestations that hold the sender to account,
//! and provenance notes. Its seal is a SHA-256 digest of those three parts in
//! their canonical form (RFC 8785), so the seal does not change when the
//! envelope is written with other spacing or member order on the way.
//!
//! The seal catches an envelope damaged on the way. It does not say who sent
//! it: anyone who can change the parts can also work out a new digest. What
//! says who sent it is the signature inside the credential, which the
//! receiver checks on its own. So `from` is a label, and `fromMatchesIssuer`
//! only says whether that label is the credential's issuer.
//!
//! The rules are the same as Python's `vouch.profiles.transport.envelope`,
//! and never looser:
//!
//! * `envelopeSeal` `{to, from, payload, attestations?, provenance?, now}`
//!   gives `{wire, contentDigest, envelopeId, created}`. `payload` is the
//!   credential as JSON text; `attestations` and `provenance` are JSON text or
//!   the value itself.
//! * `envelopeOpen` `{wire}` gives `{to, from, payload, attestations,
//!   provenance, created, envelopeId, contentType, contentDigest, sealed,
//!   fromMatchesIssuer}`, with the three parts as JSON text. An envelope that
//!   came with no digest opens with `sealed` false. One that cannot be read,
//!   or whose parts do not match its digest, gives `{refused, altered}`;
//!   `altered` is true for the second.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// The envelope format this core reads and writes.
pub const ENVELOPE_VERSION: &str = "1.0";
/// The media type of a sealed envelope.
pub const ENVELOPE_CONTENT_TYPE: &str = "application/vouch-envelope+json";

/// JSON text read strictly: a name twice in one object, a number with no
/// exact reading, or nesting past the reader's limit is refused.
fn parse(text: &str) -> core::result::Result<Value, String> {
    crate::authority_state::parse_json_no_duplicates(text)
        .map_err(|_| "it is not JSON that can be read one way".to_string())
}

/// A part of a request that is JSON text or the value itself.
fn text_or_value(request: &Value, name: &str, empty: Value) -> Result<Value> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(empty),
        Some(Value::String(text)) => {
            parse(text).map_err(|why| CoreError::Json(format!("\"{name}\": {why}")))
        }
        Some(value) => Ok(value.clone()),
    }
}

fn is_list_of_objects(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().all(Value::is_object))
}

/// The seal: `sha256:` and the hex SHA-256 of the canonical three parts.
fn content_digest(payload: &Value, attestations: &Value, provenance: &Value) -> String {
    let cargo = json!({
        "payload": payload,
        "attestations": attestations,
        "provenance": provenance,
    });
    let digest = Sha256::digest(crate::jcs::canonicalize(&cargo));
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    out
}

/// Byte by byte, in the same time whatever the first difference.
fn same_text(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |seen, (x, y)| seen | (x ^ y))
            == 0
}

/// A random `urn:uuid:` (version 4).
fn new_envelope_id() -> Result<String> {
    let mut b = [0u8; 16];
    crate::random::fill(&mut b)
        .map_err(|e| CoreError::Crypto(format!("no random bytes for the envelope id: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut id = String::from("urn:uuid:");
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        id.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        id.push(char::from(b"0123456789abcdef"[usize::from(byte & 15)]));
    }
    Ok(id)
}

/// The DID that issued a credential, when it names one.
fn issuer_of(payload: &Value) -> Option<&str> {
    match payload.get("issuer")? {
        Value::String(did) => Some(did),
        Value::Object(issuer) => issuer.get("id").and_then(Value::as_str),
        _ => None,
    }
}

/// `{"to", "from", "payload", "attestations", "provenance", "now"}` to
/// `{"wire"}`.
pub(crate) fn envelope_seal_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(
        request,
        &[
            "fn",
            "to",
            "from",
            "payload",
            "attestations",
            "provenance",
            "now",
        ],
    )?;
    let label = |name: &str| -> Result<String> {
        match request.get(name) {
            Some(Value::String(did)) if !did.is_empty() => Ok(did.clone()),
            _ => Err(CoreError::Json(format!("\"{name}\" must be a DID"))),
        }
    };
    let to = label("to")?;
    let from = label("from")?;
    let payload = match request.get("payload") {
        Some(Value::String(text)) => {
            parse(text).map_err(|why| CoreError::Json(format!("\"payload\": {why}")))?
        }
        _ => {
            return Err(CoreError::Json(
                "\"payload\" must be the credential as JSON text".into(),
            ))
        }
    };
    if !payload.is_object() {
        return Err(CoreError::Json("\"payload\" must be a JSON object".into()));
    }
    let attestations = text_or_value(request, "attestations", json!([]))?;
    if !is_list_of_objects(&attestations) {
        return Err(CoreError::Json(
            "\"attestations\" must be a list of JSON objects".into(),
        ));
    }
    let provenance = text_or_value(request, "provenance", json!({}))?;
    if !provenance.is_object() {
        return Err(CoreError::Json(
            "\"provenance\" must be a JSON object".into(),
        ));
    }
    let now = crate::route::now_us(request)?;
    let created = crate::time::epoch_seconds_to_iso(
        i64::try_from(now.div_euclid(1_000_000))
            .map_err(|_| CoreError::Json("\"now\" must be a protocol time".into()))?,
    );
    let digest = content_digest(&payload, &attestations, &provenance);
    let envelope_id = new_envelope_id()?;
    let mut wire = Map::new();
    wire.insert("vouch_envelope".into(), json!(ENVELOPE_VERSION));
    wire.insert("envelope_id".into(), json!(envelope_id));
    wire.insert("to".into(), json!(to));
    wire.insert("from".into(), json!(from));
    wire.insert("created".into(), json!(created));
    wire.insert("content_type".into(), json!(ENVELOPE_CONTENT_TYPE));
    wire.insert("content_digest".into(), json!(digest));
    wire.insert("payload".into(), payload);
    wire.insert("attestations".into(), attestations);
    wire.insert("provenance".into(), provenance);
    Ok(json!({
        "wire": Value::Object(wire).to_string(),
        "contentDigest": digest,
        "envelopeId": envelope_id,
        "created": created,
    }))
}

/// The envelope's `to` or `from`: text that is not empty.
fn label<'a>(
    data: &'a Map<String, Value>,
    name: &str,
) -> core::result::Result<&'a str, (String, bool)> {
    match data.get(name) {
        Some(Value::String(did)) if !did.is_empty() => Ok(did),
        _ => Err((format!("the envelope's \"{name}\" must be a DID"), false)),
    }
}

/// Read an envelope's wire text. A refusal is `(reason, altered)`.
fn open(text: &str) -> core::result::Result<Value, (String, bool)> {
    let malformed = |why: &str| (why.to_string(), false);
    let data = parse(text).map_err(|why| (format!("the envelope: {why}"), false))?;
    let Value::Object(data) = data else {
        return Err(malformed("an envelope is a JSON object"));
    };
    if data.get("vouch_envelope").and_then(Value::as_str) != Some(ENVELOPE_VERSION) {
        return Err(malformed("unsupported envelope version"));
    }
    let to = label(&data, "to")?;
    let from = label(&data, "from")?;
    let Some(payload) = data.get("payload").filter(|p| p.is_object()) else {
        return Err(malformed(
            "the envelope's \"payload\" must be a JSON object",
        ));
    };
    let empty_list = json!([]);
    let attestations = data.get("attestations").unwrap_or(&empty_list);
    if !is_list_of_objects(attestations) {
        return Err(malformed(
            "the envelope's \"attestations\" must be a list of JSON objects",
        ));
    }
    let empty_object = json!({});
    let provenance = data.get("provenance").unwrap_or(&empty_object);
    if !provenance.is_object() {
        return Err(malformed(
            "the envelope's \"provenance\" must be a JSON object",
        ));
    }
    let mut texts = [None, None, None];
    for (slot, name) in texts
        .iter_mut()
        .zip(["created", "envelope_id", "content_type"])
    {
        match data.get(name) {
            None => {}
            Some(Value::String(s)) => *slot = Some(s.as_str()),
            Some(_) => return Err((format!("the envelope's \"{name}\" must be text"), false)),
        }
    }
    let [created, envelope_id, content_type] = texts;
    let stamped = match data.get("content_digest") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(malformed("the envelope's \"content_digest\" must be text")),
    };
    let digest = content_digest(payload, attestations, provenance);
    if let Some(stamped) = stamped {
        if !same_text(&digest, stamped) {
            return Err((
                "the envelope's parts were changed on the way: they do not match its digest".into(),
                true,
            ));
        }
    }
    Ok(json!({
        "to": to,
        "from": from,
        "payload": payload.to_string(),
        "attestations": attestations.to_string(),
        "provenance": provenance.to_string(),
        "created": created,
        "envelopeId": envelope_id,
        "contentType": content_type.unwrap_or(ENVELOPE_CONTENT_TYPE),
        "contentDigest": stamped,
        "sealed": stamped.is_some(),
        "fromMatchesIssuer": issuer_of(payload) == Some(from),
    }))
}

/// `{"wire"}` to what is in it, and whether the seal is whole.
pub(crate) fn envelope_open_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    object(request, &["fn", "wire"])?;
    let text = request
        .get("wire")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("\"wire\" must be the envelope as JSON text".into()))?;
    Ok(match open(text) {
        Ok(opened) => opened,
        Err((reason, altered)) => json!({"refused": reason, "altered": altered}),
    })
}
