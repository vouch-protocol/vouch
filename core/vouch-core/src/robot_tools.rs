//! The guard for a robot's tools (Gemini Robotics-ER 2 function calls), as
//! one JSON entry that every Vouch Protocol SDK calls.
//!
//! A model such as Gemini Robotics-ER 2 asks for a robot tool with a function
//! call. Before the tool reaches the hardware, the guard checks the call
//! against the robot's signed grant (a `RobotToolGrant`: a tool grant and a
//! work-area grant, both signed by an operator the robot trusts):
//!
//! 1. no trusted emergency stop is out for this robot, and its heartbeat is
//!    fresh (when the host reads one);
//! 2. the tool is one the grant names, the grant holds now (the robot signs
//!    the call under it and the core verifies that signed call) and neither
//!    grant has been revoked;
//! 3. the point the call moves to is inside the signed work area, and force,
//!    speed, zone and time of day fit the physical limits it carries;
//! 4. the grant's call rate is not used up, and the call was not replaced;
//! 5. a tool that needs a person waits for a signed approval of this exact
//!    call (a digest of the robot, tool, arguments, place, grant, call id, a
//!    fresh one-time value and the end of the wait).
//!
//! The host (the language SDK) keeps what changes from call to call: the
//! times of the calls that ran, the approvals already used, the last call
//! that ran and the audit trail. It reads its own sensors and functions (the
//! robot's position, stops, heartbeat, status lists, the image-point
//! resolver, the person's answer) and hands what they returned to these
//! rules. Every decision, refusal code and refusal sentence comes from here,
//! so every SDK gives the same answer. Nothing here reads a clock, a file or
//! the network: `nowMs` is the host's clock.
//!
//! `{"fn": name, ...}` to a JSON answer. The names are `start`, `check`,
//! `allowed`, `approvalRequest`, `approval`, `sameAsLast`, `gate`, `repeat`, `refusal`,
//! `record`, `signedRecord`, `motorCheck`, `peerMessage`, `readPeer` and
//! `issueGrant`.
//! See each function below.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::rule_request::{refused, rule_name, unknown_rule, with_secrets};

/// The `type` of the object that carries a robot's two signed grants.
pub const ROBOT_GRANT_TYPE: &str = "RobotToolGrant";
/// The `type` of a signed message from one robot to another.
pub const ROBOT_PEER_MESSAGE_TYPE: &str = "RobotPeerMessage";
/// How long a signed order for a hand-off tool holds, in seconds.
pub const ORDER_SECONDS: i64 = 300;
/// The member of a hand-off order that holds the narrower limits its motor
/// commands must fit, when another tool needs a person's approval.
const HAND_OFF_LIMITS: &str = "handOffLimits";
/// Each limit a hand-off order can narrow: the tool's amount and the limit's name.
const HAND_OFF_DIMENSIONS: [(&str, &str); 2] = [("force", "maxForceN"), ("speed", "maxSpeedMps")];
/// How old a robot-to-robot message may be when it arrives, in seconds.
pub const PEER_MESSAGE_SECONDS: i64 = 120;
/// How far ahead of the reader's clock a robot-to-robot message may be
/// signed, in seconds: the sender's clock may run a little fast.
const PEER_CLOCK_AHEAD_SECONDS: i64 = 5;
/// The words every refusal ends with, the same in every SDK.
pub const NOT_MOVED: &str = "The robot did not move, so plan another step.";

const ALLOWED: &str = "allowed";
const APPROVED: &str = "approved";
const REFUSED: &str = "refused";
const ALREADY_DONE: &str = "already_done";
const FAILED: &str = "failed";
const ACCEPTED: &str = "accepted";

/// The largest whole number every language reads exactly (2^53 - 1).
const MAX_EXACT: f64 = 9_007_199_254_740_991.0;
const POSITION_NAMES: [&str; 3] = ["x", "y", "z"];
const FORCE_NAME: &str = "force_n";
const SPEED_NAME: &str = "speed_mps";
const ZONE_NAME: &str = "zone";
const EMERGENCY_STOP: &str = "emergency_stop";
const STATUS_PURPOSE: &str = "revocation";
const GRACE_INTERVALS: i64 = 2;
const MAX_INTERVAL_SECONDS: i64 = 3600;
const MAX_APPROVAL_SECONDS: i64 = 900;

const RULES: &[&str] = &[
    "start",
    "check",
    "allowed",
    "approvalRequest",
    "approval",
    "sameAsLast",
    "gate",
    "repeat",
    "refusal",
    "record",
    "signedRecord",
    "motorCheck",
    "peerMessage",
    "readPeer",
    "issueGrant",
];

/// Every rule as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "start" => start(request),
        "check" => check(request),
        "allowed" => allowed(request),
        "approvalRequest" => approval_request(request),
        "approval" => approval(request),
        "sameAsLast" => same_as_last_json(request),
        "gate" => gate(request),
        "repeat" => repeat(request),
        "refusal" => refusal_json(request),
        "record" => record(request),
        "signedRecord" => signed_record(request),
        "motorCheck" => motor_check(request),
        "peerMessage" => peer_message(request),
        "readPeer" => read_peer(request),
        "issueGrant" => issue_grant(request),
        _ => unknown_rule(RULES),
    }
}

/// [`rules_json`] on the request's text. The request may hold the robot's
/// seed: the core wipes its copy.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn bad(text: impl Into<String>) -> CoreError {
    refused(text)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(&Sha256::digest(bytes))
}

/// SHA-256 (hex) of the JCS form of `value`, the same in every SDK.
fn sha256_jcs(value: &Value) -> String {
    sha256_hex(&crate::jcs::canonicalize(value))
}

fn obj(v: &Value) -> Option<&Map<String, Value>> {
    v.as_object()
}

fn text(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
}

fn req_obj(request: &Value) -> Result<&Map<String, Value>> {
    request
        .as_object()
        .ok_or_else(|| bad("the request must be a JSON object"))
}

/// A member that must be there (it may be null).
fn member<'a>(o: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    o.get(name)
        .ok_or_else(|| bad(format!("{name} is required")))
}

/// A member that is there and not null.
fn given<'a>(o: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    o.get(name).filter(|v| !v.is_null())
}

fn text_member<'a>(o: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    text(o.get(name)).ok_or_else(|| bad(format!("{name} must be text")))
}

/// The host's clock, whole milliseconds since 1970.
fn now_ms(o: &Map<String, Value>) -> Result<i64> {
    o.get("nowMs")
        .and_then(Value::as_i64)
        .filter(|ms| *ms >= 0 && (*ms as f64) <= MAX_EXACT)
        .ok_or_else(|| bad("nowMs must be whole milliseconds since 1970"))
}

/// Milliseconds since 1970 as a protocol time with milliseconds.
fn iso_ms(ms: i64) -> String {
    let base = crate::time::epoch_seconds_to_iso(ms.div_euclid(1000));
    let frac = ms.rem_euclid(1000);
    match base.strip_suffix('Z') {
        Some(head) => format!("{head}.{frac:03}Z"),
        None => base,
    }
}

/// Milliseconds since 1970 as a protocol time in whole seconds.
fn iso_seconds(ms: i64) -> String {
    crate::time::epoch_seconds_to_iso(ms.div_euclid(1000))
}

/// The local time of day, "HH:MM", at `ms` with the host's offset from UTC.
fn time_hm(ms: i64, offset_minutes: i64) -> String {
    let minutes = (ms.div_euclid(60_000) + offset_minutes).rem_euclid(24 * 60);
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// Whether physical limits have shift windows (times of day the robot may
/// work), which need the local time's offset from UTC. An empty list allows
/// nothing at any time, so it needs no offset.
pub(crate) fn has_shift_windows(scope: &Value) -> bool {
    match &scope["shiftWindows"] {
        Value::Null => false,
        Value::Array(w) => !w.is_empty(),
        _ => true,
    }
}

/// The host's offset from UTC for checking `scope`. Limits with shift
/// windows need it: without it the local time of day is not known, and UTC
/// is not a safe guess.
fn offset_for(o: &Map<String, Value>, scope: &Value) -> Result<i64> {
    if given(o, "utcOffsetMinutes").is_none() && has_shift_windows(scope) {
        return Err(bad(
            "the work area's limits have shift windows, so give utcOffsetMinutes \
             (the local time's offset from UTC in minutes)",
        ));
    }
    offset_minutes(o)
}

fn offset_minutes(o: &Map<String, Value>) -> Result<i64> {
    match given(o, "utcOffsetMinutes") {
        None => Ok(0),
        Some(v) => v
            .as_i64()
            .filter(|m| m.abs() <= 24 * 60)
            .ok_or_else(|| bad("utcOffsetMinutes must be whole minutes")),
    }
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    crate::random::fill(&mut buf).map_err(|_| bad("no random source"))?;
    Ok(to_hex(&buf))
}

fn multikey_ed25519(s: &str) -> Option<Vec<u8>> {
    match crate::multikey::decode(s) {
        Ok(d) if d.algorithm == "Ed25519" => Some(d.raw_key),
        _ => None,
    }
}

/// The 32 raw bytes of an Ed25519 public key: a Multikey (`z...`), base64 or
/// base64url text of the 32 bytes, or a JWK (an object, or its JSON text).
fn raw_key(v: &Value) -> Option<Vec<u8>> {
    let raw = match v {
        Value::String(s) if s.trim_start().starts_with('{') => {
            return match serde_json::from_str::<Value>(s) {
                Ok(jwk @ Value::Object(_)) => raw_key(&jwk),
                _ => None,
            };
        }
        // A Multikey starts with z, and so does one base64url key in 64: a
        // text that is no Ed25519 Multikey is read as base64.
        Value::String(s) if s.starts_with('z') && s.len() > 40 && multikey_ed25519(s).is_some() => {
            multikey_ed25519(s)
        }
        Value::String(s) => {
            let trimmed = s.trim_end_matches('=');
            URL_SAFE_NO_PAD
                .decode(trimmed)
                .ok()
                .or_else(|| STANDARD.decode(s).ok())
        }
        Value::Object(jwk) => {
            if text(jwk.get("kty")) != Some("OKP") || text(jwk.get("crv")) != Some("Ed25519") {
                return None;
            }
            URL_SAFE_NO_PAD
                .decode(text(jwk.get("x"))?.trim_end_matches('='))
                .ok()
        }
        _ => None,
    }?;
    (raw.len() == 32).then_some(raw)
}

fn b64u(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

/// The keys of a `{did: key}` map: each DID's Ed25519 key (base64url) and,
/// when its pin names one, its ML-DSA key (a Multikey).
struct Pins {
    ed: Map<String, Value>,
    mldsa: Map<String, Value>,
}

/// One key of a map: an Ed25519 key, or a pin as a policy's `trust.keys`
/// has it, `{"ed25519": key, "mldsa": Multikey}`. Robot credentials carry
/// two proofs, Ed25519 and ML-DSA, and a check needs the signer's ML-DSA key
/// from its pin to accept them.
fn pin_of(key: &Value, did: &str, what: &str) -> Result<(Vec<u8>, Option<Value>)> {
    let not_ed25519 = || bad(format!("{what}: the key for {did} is not an Ed25519 key"));
    let Some(pin) = key
        .as_object()
        .filter(|p| p.contains_key("ed25519") || p.contains_key("mldsa"))
    else {
        return Ok((raw_key(key).ok_or_else(not_ed25519)?, None));
    };
    if pin.keys().any(|k| k != "ed25519" && k != "mldsa")
        || matches!(pin.get("ed25519"), None | Some(Value::Null))
    {
        return Err(bad(format!(
            "{what}: the pin of {did} names \"ed25519\" and \"mldsa\" keys only, \
             and always its Ed25519 key"
        )));
    }
    let ed25519 = raw_key(&pin["ed25519"]).ok_or_else(not_ed25519)?;
    let mldsa = match pin.get("mldsa") {
        None | Some(Value::Null) => None,
        Some(m) if crate::decision::mldsa_key_from_json(m).is_some() => Some(m.clone()),
        Some(_) => {
            return Err(bad(format!(
                "{what}: the mldsa key for {did} is not an ML-DSA Multikey"
            )))
        }
    };
    Ok((ed25519, mldsa))
}

/// A `{did: key or pin}` map: every key read, or an error naming the map.
fn key_map(v: Option<&Value>, what: &str) -> Result<Pins> {
    let Some(m) = v.and_then(Value::as_object) else {
        return Err(bad(format!("{what} must map each DID to its public key")));
    };
    let mut pins = Pins {
        ed: Map::new(),
        mldsa: Map::new(),
    };
    for (did, key) in m {
        let (ed25519, mldsa) = pin_of(key, did, what)?;
        pins.ed.insert(did.clone(), Value::String(b64u(&ed25519)));
        if let Some(mldsa) = mldsa {
            pins.mldsa.insert(did.clone(), mldsa);
        }
    }
    Ok(pins)
}

/// `postQuantum` of a request: true when left out. With false, the robot
/// signs with its Ed25519 key alone, and a signer pinned by its Ed25519 key
/// alone is accepted. A pinned ML-DSA key still needs its proof.
fn post_quantum(o: &Map<String, Value>) -> Result<bool> {
    match o.get("postQuantum") {
        None | Some(Value::Null) => Ok(true),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(bad("postQuantum must be true or false")),
    }
}

/// The words the host logs when a guard or a motor check runs with
/// `postQuantum` false, or null.
fn opt_out_warning(both: bool, what: &str) -> Value {
    if both {
        return Value::Null;
    }
    Value::String(format!(
        "{what} runs with postQuantum: false: the robot signs with its Ed25519 key alone, \
         and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key \
         still needs its proof."
    ))
}

/// The ML-DSA key pair a signer gives beside its seed (`mldsaSecretKey` and
/// `mldsaPublicKey`, standard base64, as an identity holds them), needed
/// unless the request's `postQuantum` is false. None with the opt-out.
fn signer_mldsa(
    o: &Map<String, Value>,
    signer: Option<&Value>,
) -> Result<Option<crate::pq::MlDsaKeyPair>> {
    let mut how = Map::new();
    if let Some(s) = signer.and_then(Value::as_object) {
        for k in ["mldsaSecretKey", "mldsaPublicKey"] {
            if let Some(v) = s.get(k) {
                how.insert(k.into(), v.clone());
            }
        }
    }
    if let Some(v) = o.get("postQuantum") {
        how.insert("postQuantum".into(), v.clone());
    }
    let mut how = Value::Object(how);
    let pair = crate::hybrid::record_signer(&how, true);
    crate::jcs::wipe_strings(&mut how);
    pair
}

/// `{did: ML-DSA Multikey}` of a signer's key pair, or empty with none.
fn own_mldsa(did: &str, pair: Option<&crate::pq::MlDsaKeyPair>) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    if let Some(pair) = pair {
        let mk = crate::multikey::encode_mldsa_public(&pair.public_key())?;
        out.insert(did.to_string(), Value::String(mk));
    }
    Ok(out)
}

/// A credential issued with the Ed25519 seed and, when given, the ML-DSA
/// key pair: two proofs, or the Ed25519 proof alone with the opt-out.
fn issue(
    request: &crate::issuance::IssueRequest,
    seed: &[u8],
    mldsa: Option<&crate::pq::MlDsaKeyPair>,
) -> Result<Value> {
    match mldsa {
        Some(pair) => crate::issuance::issue_credential_dual(request, seed, pair),
        None => crate::issuance::issue_credential(request, seed),
    }
}

/// The signer members a robotics builder takes in its params: the ML-DSA
/// key pair, or `postQuantum` false.
fn signer_params(params: &mut Value, o: &Map<String, Value>, signer: Option<&Value>) {
    let both = !matches!(o.get("postQuantum"), Some(Value::Bool(false)));
    if !both {
        params["postQuantum"] = Value::Bool(false);
        return;
    }
    for k in ["mldsaSecretKey", "mldsaPublicKey"] {
        if let Some(v) = signer.and_then(|s| s.get(k)) {
            params[k] = v.clone();
        }
    }
}

/// A check's request with the post-quantum rule beside its params.
fn with_rule(mut request: Value, mldsa: Map<String, Value>, both: bool) -> Value {
    request["mldsaKeys"] = Value::Object(mldsa);
    request["requirePostQuantum"] = Value::Bool(both);
    request
}

/// Two ML-DSA key maps as one.
fn joined(a: &Map<String, Value>, b: &Map<String, Value>) -> Map<String, Value> {
    let mut out = a.clone();
    for (k, v) in b {
        out.insert(k.clone(), v.clone());
    }
    out
}

/// The issuer of a credential: its text, or the `id` of an issuer object.
fn issuer_of(credential: &Value) -> Option<&str> {
    match credential.get("issuer") {
        Some(Value::String(s)) => Some(s),
        Some(Value::Object(o)) => text(o.get("id")),
        _ => None,
    }
}

/// The keys of `keys` for the credentials' issuers, as a `publicKeys` map.
fn keys_for(keys: &Map<String, Value>, credentials: &[&Value]) -> Value {
    let mut out = Map::new();
    for c in credentials {
        if let Some(did) = issuer_of(c) {
            if let Some(k) = keys.get(did) {
                out.insert(did.to_string(), k.clone());
            }
        }
    }
    Value::Object(out)
}

/// Run a robotics facade where any refusal is a plain "no": None.
fn facade(name: &str, mut request: Value, now: &str) -> Option<Value> {
    let text = Zeroizing::new(crate::jcs::exact_json_text(&request));
    crate::jcs::wipe_strings(&mut request);
    let answer = crate::robotics_call::call(name, &text, now).ok()?;
    serde_json::from_str(&answer).ok()
}

/// Run a robotics facade that builds: its error is the caller's error.
/// The request may hold a seed: its text is written into a buffer of
/// exactly its size, and its strings are wiped once it is text.
fn build(name: &str, mut request: Value, now: &str) -> Result<Value> {
    let text = Zeroizing::new(crate::jcs::exact_json_text(&request));
    crate::jcs::wipe_strings(&mut request);
    let answer = crate::robotics_call::call(name, &text, now)?;
    serde_json::from_str(&answer).map_err(|e| bad(format!("json: {e}")))
}

fn finite(v: &Value) -> bool {
    matches!(v, Value::Number(_))
}

fn number_of(v: &Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite())
}

fn f64_value(f: f64) -> Value {
    Number::from_f64(f).map_or(Value::Null, Value::Number)
}

/// A whole number written past 2^53 - 1 is read as every language reads it:
/// a float.
fn exact_number(n: &Number) -> Value {
    if let Some(i) = n.as_i64() {
        if (i.unsigned_abs() as f64) > MAX_EXACT {
            return f64_value(i as f64);
        }
    } else if let Some(u) = n.as_u64() {
        if (u as f64) > MAX_EXACT {
            return f64_value(u as f64);
        }
    }
    Value::Number(n.clone())
}

/// `value` as plain JSON, every whole number exact in every language.
fn plain_json(value: &Value) -> Value {
    match value {
        Value::Number(n) => exact_number(n),
        Value::Array(items) => Value::Array(items.iter().map(plain_json).collect()),
        Value::Object(m) => {
            Value::Object(m.iter().map(|(k, v)| (k.clone(), plain_json(v))).collect())
        }
        other => other.clone(),
    }
}

/// `value` with every object's members in sorted order, so its compact text
/// is the same in every SDK.
fn sorted(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), sorted(&m[k])))
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------
// Refusals and decisions
// ---------------------------------------------------------------------------

fn why(code: &str) -> Option<&'static str> {
    Some(match code {
        "unknown_tool" => "it is not one of this robot's tools",
        "stopped" => "an emergency stop is in force for this robot",
        "stale_heartbeat" => "the robot's heartbeat is missing or too old",
        "tool_not_granted" => "the robot's signed grant does not cover this tool",
        "grant_not_verified" => {
            "the robot's signed grant does not hold now (it may have ended, \
             or it is not signed by someone the robot trusts)"
        }
        "revoked" => "the robot's signed grant has been revoked",
        "status_unknown" => "the robot's grant could not be checked for revocation",
        "area_not_verified" => {
            "the robot's signed work area does not hold now (it may have ended, \
             or it is not signed by someone the robot trusts)"
        }
        "no_resolver" => {
            "its arguments are image points and there is no way to turn them into a place in \
             the room"
        }
        "bad_resolution" => "its image points could not be turned into a place in the room",
        "outside_area" => "the point is outside the robot's allowed work area",
        "rate_limited" => "the robot's grant allows no more calls right now",
        "no_approval" => "no person approved it in time",
        "approval_not_valid" => "the approval does not hold for this exact call",
        "superseded" => "a newer instruction replaced it",
        "not_recorded" => "its record could not be written",
        _ => return None,
    })
}

/// The plain sentence for a refusal code, the same in every SDK.
pub fn refusal_words(tool: &str, code: &str, detail: &str) -> Result<String> {
    let reason = match code {
        "bad_arguments" => detail.to_string(),
        "over_limits" => format!("it is past the robot's physical limits ({detail})"),
        other => why(other)
            .ok_or_else(|| bad(format!("{other} is not a refusal code")))?
            .to_string(),
    };
    Ok(format!(
        "Vouch Protocol refused {tool}: {reason}. {NOT_MOVED}"
    ))
}

/// One decision: what the host records and what the model hears.
struct Decision {
    tool: String,
    decision: &'static str,
    reasons: Vec<String>,
    words: String,
    approvers: Vec<String>,
    call_id: String,
    arguments: Value,
}

impl Decision {
    fn refused(tool: &str, call_id: &str, code: &str, detail: &str, arguments: &Value) -> Self {
        Decision {
            tool: tool.into(),
            decision: REFUSED,
            reasons: vec![code.into()],
            words: refusal_words(tool, code, detail).unwrap_or_default(),
            approvers: Vec::new(),
            call_id: call_id.into(),
            arguments: arguments.clone(),
        }
    }

    fn json(&self) -> Value {
        json!({
            "tool": self.tool,
            "decision": self.decision,
            "reasons": self.reasons,
            "words": self.words,
            "approvers": self.approvers,
            "callId": self.call_id,
            "arguments": self.arguments,
        })
    }
}

/// A refusal as the answer to a check.
fn refusal_answer(d: Decision) -> Value {
    json!({"next": "done", "ok": false, "decision": d.json()})
}

/// `refusal` `{tool, code, detail?, callId, arguments?}` to `{"decision"}`:
/// a refusal the host decides (the call was replaced, nobody answered in
/// time, its record could not be written, an unknown tool).
fn refusal_json(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let tool = text_member(o, "tool")?;
    let code = text_member(o, "code")?;
    let detail = text(o.get("detail")).unwrap_or("");
    refusal_words(tool, code, detail)?;
    let cid = text(o.get("callId")).unwrap_or("");
    let args = o.get("arguments").cloned().unwrap_or(Value::Null);
    Ok(json!({"decision": Decision::refused(tool, cid, code, detail, &args).json()}))
}

// ---------------------------------------------------------------------------
// Tools: what each argument means physically
// ---------------------------------------------------------------------------

/// A force or speed: an argument name, a fixed number, or argument names
/// whose values are the parts of a vector.
fn amount_spec(v: Option<&Value>, name: &str, what: &str) -> Result<Value> {
    match v {
        None | Some(Value::Null) => Ok(Value::Null),
        Some(Value::String(s)) if !s.is_empty() => Ok(Value::String(s.clone())),
        Some(Value::Array(parts)) => {
            if parts.is_empty()
                || !parts
                    .iter()
                    .all(|p| p.as_str().is_some_and(|s| !s.is_empty()))
            {
                return Err(bad(format!(
                    "{name}: {what} must name the arguments that are its parts"
                )));
            }
            Ok(Value::Array(parts.clone()))
        }
        Some(Value::Number(n)) => Ok(Value::Number(n.clone())),
        Some(_) => Err(bad(format!(
            "{name}: a fixed {what} must be a finite number"
        ))),
    }
}

/// One tool as the host describes it, with what it left out read from its
/// argument names: `x`, `y`, `z` for the point, `force_n`, `speed_mps` and
/// `zone`. Errors name what is wrong.
fn tool_spec(t: &Value) -> Result<Value> {
    let t = obj(t).ok_or_else(|| bad("each tool must be an object with a name"))?;
    let name = text(t.get("name"))
        .filter(|n| !n.is_empty())
        .ok_or_else(|| bad("tool names must be present"))?;
    let params = match t.get("parameters") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(bad(format!("{name}: parameters must map names to kinds"))),
    };
    for (p, kind) in &params {
        if !kind.is_string() {
            return Err(bad(format!("{name}: the kind of {p} must be text")));
        }
    }
    let defaults = match t.get("defaults") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(bad(format!("{name}: defaults must map names to values"))),
    };
    for d in defaults.keys() {
        if !params.contains_key(d) {
            return Err(bad(format!("{name} has no argument {d:?}")));
        }
    }
    let said = match t.get("robotTool") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(bad(format!("{name}: robotTool must be an object"))),
    };
    let flag = |k: &str| -> Result<bool> {
        match said.get(k) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(bad(format!("{name}: {k} must be true or false"))),
        }
    };
    let needs_approval = flag("needsApproval")?;
    let image_points = flag("imagePoints")?;
    let instruction = match said.get("instruction") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => {
            return Err(bad(
                "instruction must name the argument that holds the instruction",
            ))
        }
    };
    let position = match said.get("position") {
        None | Some(Value::Null) => None,
        Some(Value::Array(p))
            if p.len() == 3 && p.iter().all(|n| n.as_str().is_some_and(|s| !s.is_empty())) =>
        {
            Some(p.clone())
        }
        Some(_) => {
            return Err(bad(
                "position must name three arguments, for example [\"x\", \"y\", \"z\"]",
            ))
        }
    };
    let reads_point = !image_points && instruction.is_none();
    let position = position.or_else(|| {
        (reads_point && POSITION_NAMES.iter().all(|n| params.contains_key(*n)))
            .then(|| POSITION_NAMES.iter().map(|n| Value::from(*n)).collect())
    });
    let mut force = amount_spec(said.get("force"), name, "force")?;
    if force.is_null() && params.contains_key(FORCE_NAME) {
        force = FORCE_NAME.into();
    }
    let mut speed = amount_spec(said.get("speed"), name, "speed")?;
    if speed.is_null() && params.contains_key(SPEED_NAME) {
        speed = SPEED_NAME.into();
    }
    let zone = match said.get("zone") {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        None | Some(Value::Null) => params.contains_key(ZONE_NAME).then(|| ZONE_NAME.into()),
        Some(_) => return Err(bad(format!("{name}: zone must name an argument"))),
    };
    let mut names: Vec<String> = position
        .iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    for v in [&force, &speed] {
        match v {
            Value::String(s) => names.push(s.clone()),
            Value::Array(parts) => {
                names.extend(parts.iter().filter_map(|p| p.as_str().map(String::from)))
            }
            _ => {}
        }
    }
    names.extend(zone.iter().cloned());
    names.extend(instruction.iter().cloned());
    for n in &names {
        if !params.contains_key(n) {
            return Err(bad(format!("{name} has no argument {n:?}")));
        }
    }
    if image_points && instruction.is_some() {
        return Err(bad(format!(
            "{name} cannot both take image points and an instruction"
        )));
    }
    Ok(json!({
        "name": name,
        "parameters": params,
        "defaults": plain_json(&Value::Object(defaults)),
        "robotTool": {
            "position": position,
            "force": force,
            "speed": speed,
            "zone": zone,
            "needsApproval": needs_approval,
            "imagePoints": image_points,
            "instruction": instruction,
        },
    }))
}

/// The Gemini function declaration for a tool, the same as Google's Gen AI
/// SDK writes for the Python function: `{"name", "description"?,
/// "parameters": {"type": "OBJECT", "properties": {name: {"type",
/// "default"?}}, "required"}}`. A kind it does not know gets no type, and a
/// default of null counts as none, as the Gen AI SDK writes them.
fn declaration(spec: &Value, description: Option<&str>) -> Value {
    let empty = Map::new();
    let params = spec["parameters"].as_object().unwrap_or(&empty);
    let defaults = spec["defaults"].as_object().unwrap_or(&empty);
    let mut properties = Map::new();
    let mut required: Vec<Value> = Vec::new();
    for (name, kind) in params {
        let mut p = Map::new();
        let kind = kind.as_str().unwrap_or_default();
        if ["number", "integer", "boolean", "string", "array", "object"].contains(&kind) {
            p.insert("type".into(), kind.to_uppercase().into());
        }
        match defaults.get(name).filter(|d| !d.is_null()) {
            Some(d) => {
                p.insert("default".into(), d.clone());
            }
            None => required.push(name.clone().into()),
        }
        properties.insert(name.clone(), Value::Object(p));
    }
    let mut out = json!({
        "name": spec["name"],
        "parameters": {"type": "OBJECT", "properties": properties, "required": required},
    });
    if let Some(d) = description {
        out["description"] = d.into();
    }
    out
}

/// The grant's two credentials, or an error saying what a grant is.
fn grant_parts(grant: &Value) -> Result<(&Value, &Value)> {
    let g = obj(grant)
        .filter(|g| text(g.get("type")) == Some(ROBOT_GRANT_TYPE))
        .ok_or_else(|| {
            bad(format!(
                "grant must be a {ROBOT_GRANT_TYPE} from issue_robot_grant"
            ))
        })?;
    match (g.get("toolGrant"), g.get("areaGrant")) {
        (Some(t @ Value::Object(_)), Some(a @ Value::Object(_))) => Ok((t, a)),
        _ => Err(bad("grant must hold a toolGrant and an areaGrant")),
    }
}

fn intent_of(tool_grant: &Value) -> Option<&Map<String, Value>> {
    tool_grant
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(Value::as_object)
}

/// The tools the operator's grant says need a person's approval (the
/// `needsApproval` list in the tool grant's intent), or an error when the
/// list cannot be read. A grant with no list names none.
fn approval_tools(tool_grant: &Value) -> Result<Vec<String>> {
    let unreadable = || bad("the grant's needsApproval must list tool names");
    match intent_of(tool_grant).and_then(|i| i.get("needsApproval")) {
        None => Ok(Vec::new()),
        Some(Value::Array(list)) => list
            .iter()
            .map(|n| match n.as_str() {
                Some(name) if !name.is_empty() => Ok(name.to_string()),
                _ => Err(unreadable()),
            })
            .collect(),
        Some(_) => Err(unreadable()),
    }
}

/// The status list URLs a credential names, sorted, or None when its status
/// cannot be read (`Some(empty)`: it names no status).
fn status_urls(credential: &Value) -> Option<Vec<String>> {
    let entries = match credential.get("credentialStatus") {
        None | Some(Value::Null) => return Some(Vec::new()),
        Some(Value::Array(e)) => e.clone(),
        Some(e) => vec![e.clone()],
    };
    let mut urls: Vec<String> = Vec::new();
    for e in &entries {
        let url = text(e.get("statusListCredential")).filter(|u| !u.is_empty())?;
        if !urls.iter().any(|u| u == url) {
            urls.push(url.into());
        }
    }
    if urls.is_empty() {
        return None;
    }
    urls.sort();
    Some(urls)
}

fn robot_did(o: &Map<String, Value>) -> Result<&str> {
    o.get("robot")
        .and_then(|r| text(r.get("did")))
        .filter(|d| !d.is_empty())
        .ok_or_else(|| bad("robot must give the robot's did"))
}

fn robot_seed(o: &Map<String, Value>) -> Result<Zeroizing<Vec<u8>>> {
    let seed = o
        .get("robot")
        .and_then(|r| text(r.get("seed")))
        .ok_or_else(|| bad("robot must give the robot's seed (standard base64)"))?;
    let raw = Zeroizing::new(
        STANDARD
            .decode(seed)
            .map_err(|_| bad("robot.seed must be standard base64"))?,
    );
    if raw.len() != 32 {
        return Err(bad("robot.seed must be 32 bytes"));
    }
    Ok(raw)
}

/// The robot's public key from its seed; the DID must be the seed's did:key
/// or any DID the host names for it.
fn robot_public(seed: &[u8]) -> Result<Vec<u8>> {
    let kp = crate::keys::Ed25519KeyPair::from_seed_slice(seed)?;
    Ok(kp.public_key().to_vec())
}

/// `start` `{robot: {did, mldsaPublicKey}, grant, trust, tools, where,
/// approve, approvers, threshold, approvalTimeoutSeconds, stops,
/// stopAuthorities, fleet, repeatWindowSeconds, postQuantum}` to `{"tools",
/// "declarations", "resource", "grantDigest", "statusUrls", "warning"}`, or
/// an error that says what to fix. `trust`, `approvers`, `stopAuthorities`
/// (and `peers` in `readPeer`) map each DID to a pin, `{"ed25519": key,
/// "mldsa": Multikey}`, or to an Ed25519 key alone. Every credential the
/// robot reads and signs carries two proofs, Ed25519 and ML-DSA, so the
/// robot gives its ML-DSA key pair (`mldsaPublicKey` here, and
/// `mldsaSecretKey` too where it signs). `postQuantum` false is the
/// opt-out: the robot signs with its Ed25519 key alone, and a signer pinned
/// by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs
/// its proof. `warning` is then the sentence the host logs, null otherwise.
/// An emergency stop counts with its Ed25519 proof alone.
/// `approvalTimeoutSeconds` is at most [`ORDER_SECONDS`]: the robot signs
/// the call before it waits, and that signed call must still hold when the
/// person answers.
/// `declarations` are the tools' Gemini function declarations; a tool may
/// carry a `description` for its declaration. Run once, when the
/// guard is made. `where`, `approve` and `stops` say whether the host was
/// given those functions.
fn start(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    robot_did(o)?;
    let both = post_quantum(o)?;
    let robot_mldsa = o.get("robot").and_then(|r| r.get("mldsaPublicKey"));
    if both && matches!(robot_mldsa, None | Some(Value::Null)) {
        return Err(bad(crate::hybrid::NO_POST_QUANTUM_KEY));
    }
    let grant = member(o, "grant")?;
    let (tool_grant, area_grant) = grant_parts(grant)?;
    match o.get("trust") {
        Some(Value::Object(m)) if !m.is_empty() => {
            key_map(o.get("trust"), "trust")?;
        }
        _ => {
            return Err(bad(
                "trust must map each DID you trust to issue grants to its key",
            ))
        }
    }
    let tools = o
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("tools must be a list of the robot's tools"))?;
    let mut specs: Vec<Value> = Vec::new();
    let mut declarations: Vec<Value> = Vec::new();
    for t in tools {
        let spec = tool_spec(t)?;
        let name = spec["name"].as_str().unwrap_or_default();
        if specs.iter().any(|s| s["name"] == name) {
            return Err(bad(format!(
                "tool names must be unique and present, got {name:?}"
            )));
        }
        let description = match t.get("description") {
            None | Some(Value::Null) => None,
            Some(Value::String(d)) => Some(d.as_str()),
            Some(_) => return Err(bad(format!("{name}: description must be text"))),
        };
        declarations.push(declaration(&spec, description));
        specs.push(spec);
    }
    let threshold = match given(o, "threshold") {
        None => 1,
        Some(v) => v
            .as_i64()
            .filter(|t| *t >= 1)
            .ok_or_else(|| bad("threshold must be a whole number of at least 1"))?,
    };
    // An explicit null is refused too, so a timeout that became null on the
    // way (a number that is not finite) is never read as "use the default".
    match o.get("approvalTimeoutSeconds").map(number_of) {
        None => {}
        Some(Some(s)) if s > 0.0 && s <= ORDER_SECONDS as f64 => {}
        Some(Some(s)) if s > ORDER_SECONDS as f64 => {
            return Err(bad(format!(
                "approval_timeout_seconds must be at most {ORDER_SECONDS} seconds, \
                 how long the robot's signed call holds"
            )))
        }
        Some(_) => {
            return Err(bad(
                "approval_timeout_seconds must be a positive number of seconds",
            ))
        }
    }
    match given(o, "repeatWindowSeconds") {
        None => {}
        Some(v) if number_of(v).is_some_and(|s| s >= 0.0) => {}
        Some(_) => {
            return Err(bad(
                "repeat_window_seconds must be a number of seconds, zero or more",
            ))
        }
    }
    let flag = |k: &str| o.get(k).and_then(Value::as_bool).unwrap_or(false);
    if let Some(fleet) = given(o, "fleet") {
        let ok = fleet
            .as_array()
            .is_some_and(|f| f.iter().all(|n| n.as_str().is_some_and(|s| !s.is_empty())));
        if !ok {
            return Err(bad(
                "fleet must be a list of names, for example [\"fleet:cell-1\"]",
            ));
        }
    }
    let authorities = given(o, "stopAuthorities")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    if flag("stops") != authorities {
        return Err(bad(
            "give stops (returns the emergency stops seen so far) together with \
             stopAuthorities (the DIDs and keys allowed to stop this robot)",
        ));
    }
    if authorities {
        key_map(o.get("stopAuthorities"), "stopAuthorities")?;
    }
    // A tool the operator's grant says needs a person's approval needs it
    // here too, whatever the tool list says.
    let listed = approval_tools(tool_grant)?;
    for spec in specs.iter_mut() {
        if listed
            .iter()
            .any(|n| spec["name"].as_str() == Some(n.as_str()))
        {
            spec["robotTool"]["needsApproval"] = Value::Bool(true);
        }
    }
    let approvers = given(o, "approvers").and_then(Value::as_object);
    if let Some(a) = approvers.filter(|a| !a.is_empty()) {
        key_map(Some(&Value::Object(a.clone())), "approvers")?;
    }
    if specs
        .iter()
        .any(|s| s["robotTool"]["needsApproval"] == true)
    {
        let count = approvers.map_or(0, Map::len);
        if !flag("approve") || count == 0 {
            return Err(bad(
                "a tool needs approval: give approve (asks a person) and approvers \
                 (the DIDs and keys of the people who may approve)",
            ));
        }
        if threshold as usize > count {
            return Err(bad("threshold is more than the number of approvers"));
        }
    }
    narrow_hand_offs(&mut specs, area_grant, &listed)?;
    for s in &specs {
        let rt = &s["robotTool"];
        if rt["position"].is_null()
            && rt["imagePoints"] != true
            && rt["instruction"].is_null()
            && !flag("where")
        {
            return Err(bad(format!(
                "{} names no point to move to, so give where (a function that returns the \
                 robot's position [x, y, z] in meters)",
                s["name"].as_str().unwrap_or_default()
            )));
        }
    }
    let mut urls: Vec<String> = Vec::new();
    for c in [tool_grant, area_grant] {
        for u in status_urls(c).unwrap_or_default() {
            if !urls.contains(&u) {
                urls.push(u);
            }
        }
    }
    let resource = intent_of(tool_grant).and_then(|i| text(i.get("resource")));
    Ok(json!({
        "tools": specs,
        "declarations": declarations,
        "resource": resource,
        "grantDigest": sha256_jcs(tool_grant),
        "statusUrls": urls,
        "warning": opt_out_warning(both, "The robot tools guard"),
    }))
}

/// What a hand-off step may do when no person approves it: at most what the
/// tools that run without a person may do (`tools`), within the work area's
/// limits `scope`.
///
/// For each of force and speed, a tool's fixed amount counts, and a tool
/// that reads the amount from its arguments (or does not say) counts as the
/// work area's limit. The highest one is the hand-off limit. When the work
/// area has no limit there, and a tool may use any amount, there is no
/// hand-off limit for it either. Ties keep the earlier value, as the Python
/// reference does, so every SDK signs the same numbers.
fn hand_off_limits(tools: &[&Value], scope: &Value) -> Map<String, Value> {
    let mut limits = Map::new();
    let zero = Value::from(0);
    for (dim, key) in HAND_OFF_DIMENSIONS {
        let cap = scope
            .get(key)
            .filter(|v| number_of(v).is_some_and(|f| f >= 0.0));
        let mut top = Some(zero.clone());
        for spec in tools {
            let fixed = &spec["robotTool"][dim];
            let value = if let Some(f) = fixed.as_f64() {
                let mut value = if f >= 0.0 {
                    fixed.clone()
                } else {
                    zero.clone()
                };
                if let Some(c) = cap {
                    if value.as_f64() > c.as_f64() {
                        value = c.clone();
                    }
                }
                Some(value)
            } else {
                cap.cloned()
            };
            match (value, &top) {
                (None, _) => {
                    top = None;
                    break;
                }
                (Some(v), Some(t)) if v.as_f64() > t.as_f64() => top = Some(v),
                _ => {}
            }
        }
        if let Some(t) = top {
            limits.insert(key.into(), t);
        }
    }
    limits
}

/// Whether the hand-off limits keep a hand-off step from doing what the tool
/// `spec` (one that needs a person) does: the tool uses some force or speed
/// above zero that the hand-off limits hold at zero. A hand-off tool can ask
/// for anything in its instruction, so it is never held apart.
fn held_apart(spec: &Value, limits: &Map<String, Value>) -> bool {
    let rt = &spec["robotTool"];
    if rt["instruction"].is_string() {
        return false;
    }
    HAND_OFF_DIMENSIONS.iter().any(|(dim, key)| {
        let above_zero = match &rt[*dim] {
            Value::String(_) | Value::Array(_) => true,
            v => v.as_f64().is_some_and(|f| f > 0.0),
        };
        above_zero && limits.get(*key).and_then(Value::as_f64) == Some(0.0)
    })
}

/// When a tool needs a person's approval (here, or in the grant's
/// `needsApproval` list: `listed`), each hand-off tool that does not
/// gets the narrower limits its orders carry (`robotTool.handOffLimits`).
/// An error when those limits cannot keep a hand-off step from doing what a
/// tool that needs a person does: then the hand-off tool needs approval too.
fn narrow_hand_offs(specs: &mut [Value], area_grant: &Value, listed: &[String]) -> Result<()> {
    let gated = |s: &Value| s["robotTool"]["needsApproval"] == true;
    let hand_off = |s: &Value| s["robotTool"]["instruction"].is_string();
    let name = |s: &Value| s["name"].as_str().unwrap_or_default().to_string();
    // A hand-off order that waited for a person carries no limits, and the
    // controller accepts that only for a tool on the grant's list.
    let unlisted: Vec<String> = specs
        .iter()
        .filter(|s| !listed.is_empty() && hand_off(s) && gated(s) && !listed.contains(&name(s)))
        .map(name)
        .collect();
    if !unlisted.is_empty() {
        let names = unlisted.join(", ");
        let (verb, it, its) = if unlisted.len() == 1 {
            ("needs", "it", "its")
        } else {
            ("need", "them", "their")
        };
        return Err(bad(format!(
            "{names} {verb} a person's approval, and the grant's needsApproval leaves {it} \
             out, so the robot's controller would refuse {its} orders: add {names} to the \
             grant's needsApproval"
        )));
    }
    let names: Vec<String> = specs
        .iter()
        .filter(|s| hand_off(s) && !gated(s))
        .map(name)
        .collect();
    if names.is_empty() || !(!listed.is_empty() || specs.iter().any(gated)) {
        return Ok(());
    }
    let free: Vec<&Value> = specs.iter().filter(|s| !hand_off(s) && !gated(s)).collect();
    let limits = hand_off_limits(&free, &area_grant["credentialSubject"]["physicalScope"]);
    // This guard cannot tell what a tool on the grant's list that it does not
    // have does, so no limit keeps a hand-off step from it.
    let blocker = specs
        .iter()
        .find(|s| gated(s) && !held_apart(s, &limits))
        .map(name)
        .or_else(|| {
            listed
                .iter()
                .find(|n| !specs.iter().any(|s| &name(s) == *n))
                .cloned()
        });
    if let Some(t) = blocker {
        let verb = if names.len() == 1 { "hands" } else { "hand" };
        let names = names.join(", ");
        return Err(bad(format!(
            "{names} {verb} steps to the robot's controller with no person's approval, and \
             the robot's limits cannot keep those steps from doing what {t} needs approval \
             for, so mark {names} needsApproval: true"
        )));
    }
    for s in specs.iter_mut().filter(|s| hand_off(s) && !gated(s)) {
        s["robotTool"][HAND_OFF_LIMITS] = Value::Object(limits.clone());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reading the model's arguments
// ---------------------------------------------------------------------------

/// `^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`
fn is_number_text(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let int_digits = i - int_start;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if int_digits == 0 && i == frac_start {
            return false;
        }
    } else if int_digits == 0 {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == b.len()
}

/// `^[+-]?\d+$`
fn is_int_text(s: &str) -> bool {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit())
}

/// The value the tool gets, or the plain words that refuse it. The model may
/// send a number as text ("0.4"); that is read as a number. NaN, infinity and
/// text that is not a plain number are refused.
fn coerce(name: &str, kind: &str, value: &Value) -> core::result::Result<Value, String> {
    match kind {
        "number" => {
            let v = match value {
                Value::String(s) if is_number_text(s.trim()) => match s.trim().parse::<f64>() {
                    Ok(f) if f.is_finite() => f64_value(f),
                    _ => Value::Null,
                },
                other => other.clone(),
            };
            match &v {
                Value::Number(n) => Ok(exact_number(n)),
                _ => Err(format!("argument {name} is not a finite number")),
            }
        }
        "integer" => {
            let whole = |f: f64| -> core::result::Result<Value, String> {
                if f.abs() > MAX_EXACT {
                    return Err(format!("argument {name} is too large"));
                }
                Ok(Value::from(f as i64))
            };
            match value {
                Value::String(s) if is_int_text(s.trim()) => match s.trim().parse::<i128>() {
                    Ok(i) if (i.unsigned_abs() as f64) <= MAX_EXACT => Ok(Value::from(i as i64)),
                    _ => Err(format!("argument {name} is too large")),
                },
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        if (i.unsigned_abs() as f64) > MAX_EXACT {
                            return Err(format!("argument {name} is too large"));
                        }
                        Ok(Value::from(i))
                    } else if let Some(u) = n.as_u64() {
                        if (u as f64) > MAX_EXACT {
                            return Err(format!("argument {name} is too large"));
                        }
                        Ok(Value::from(u))
                    } else {
                        match n.as_f64() {
                            Some(f) if f.is_finite() && f.fract() == 0.0 => whole(f),
                            _ => Err(format!("argument {name} is not a whole number")),
                        }
                    }
                }
                _ => Err(format!("argument {name} is not a whole number")),
            }
        }
        "boolean" => match value {
            Value::Bool(b) => Ok(Value::Bool(*b)),
            Value::String(s) => match s.trim().to_lowercase().as_str() {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                _ => Err(format!("argument {name} is not true or false")),
            },
            _ => Err(format!("argument {name} is not true or false")),
        },
        "string" => match value {
            Value::String(s) => Ok(Value::String(s.clone())),
            _ => Err(format!("argument {name} is not text")),
        },
        _ => Ok(plain_json(value)),
    }
}

/// Every argument the tool gets: those the model sent, read by kind, and the
/// defaults it left out. The words that refuse them otherwise.
fn read_arguments(tool: &Value, arguments: &Value) -> core::result::Result<Value, String> {
    let empty = Map::new();
    let given = match arguments {
        Value::Null => &empty,
        Value::Object(m) => m,
        _ => return Err("the arguments are not an object".into()),
    };
    let params = tool["parameters"].as_object().unwrap_or(&empty);
    let defaults = tool["defaults"].as_object().unwrap_or(&empty);
    let mut keys: Vec<&String> = given.keys().collect();
    keys.sort();
    let mut out = Map::new();
    for key in keys {
        let Some(kind) = params.get(key) else {
            return Err(format!("argument {key} is not one of its arguments"));
        };
        out.insert(
            key.clone(),
            coerce(key, kind.as_str().unwrap_or(""), &given[key])?,
        );
    }
    for pname in params.keys() {
        if out.contains_key(pname) {
            continue;
        }
        match defaults.get(pname) {
            // The default is what the tool will use, so it is what is checked.
            Some(d) => {
                out.insert(pname.clone(), plain_json(d));
            }
            None => return Err(format!("argument {pname} is missing")),
        }
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// Stops, heartbeat, revocation
// ---------------------------------------------------------------------------

/// Whether `entry` has the parts every signed stop has.
fn readable_stop(entry: &Value) -> bool {
    let Some(e) = obj(entry) else { return false };
    let truthy = |v: Option<&Value>| match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        _ => true,
    };
    if !truthy(e.get("issuer")) || !truthy(e.get("proof")) {
        return false;
    }
    let Some(s) = e.get("credentialSubject").and_then(Value::as_object) else {
        return false;
    };
    s.get("id").is_some_and(Value::is_string) && s.get("command").is_some_and(Value::is_string)
}

/// True when a trusted emergency stop names one of `targets`, or when the
/// stops cannot be read. `seen` is what the host's stop function returned (a
/// list of stops); anything else counts as a stop.
fn stop_in_force(
    seen: &Value,
    authorities: &Map<String, Value>,
    targets: &[String],
    now: &str,
) -> bool {
    let Some(list) = seen.as_array() else {
        return true;
    };
    let mut trusted: Vec<&String> = authorities.keys().collect();
    trusted.sort();
    for credential in list {
        if !readable_stop(credential) {
            return true;
        }
        let Some(issuer) = issuer_of(credential) else {
            continue;
        };
        let Some(key) = authorities.get(issuer) else {
            // A stop nobody trusted signed is ignored.
            continue;
        };
        let Some(raw) = raw_key(key) else { continue };
        // A stop fails safe: one signed by a trusted authority's Ed25519
        // key is honored, with or without its ML-DSA proof.
        let subject = facade(
            "verify_killswitch_credential",
            json!({
                "credential": credential,
                "publicKey": STANDARD.encode(raw),
                "issuerDid": issuer,
                "trustedAuthorities": trusted,
                "requirePostQuantum": false,
            }),
            now,
        );
        let Some(s) = subject.as_ref().and_then(Value::as_object) else {
            continue;
        };
        if text(s.get("command")) == Some(EMERGENCY_STOP)
            && text(s.get("id")).is_some_and(|id| targets.iter().any(|t| t == id))
        {
            return true;
        }
    }
    false
}

/// Whether the robot's latest heartbeat (what the host's function returned)
/// is signed by the robot and fresh. `own` is the robot's ML-DSA key (empty
/// with the opt-out).
fn heartbeat_live(
    beat: &Value,
    robot: &str,
    robot_key: &[u8],
    own: &Map<String, Value>,
    both: bool,
    now: &str,
) -> bool {
    if !beat.is_object() || issuer_of(beat) != Some(robot) {
        return false;
    }
    let verified = facade(
        "verify_robot_heartbeat",
        with_rule(
            json!({"credential": beat, "robotPublicKey": STANDARD.encode(robot_key), "issuerDid": robot}),
            own.clone(),
            both,
        ),
        now,
    );
    if !verified.as_ref().is_some_and(Value::is_object) {
        return false;
    }
    facade(
        "is_live_params",
        json!({"params": {
            "credential": beat,
            "intervalSeconds": null,
            "graceIntervals": GRACE_INTERVALS,
            "maxIntervalSeconds": MAX_INTERVAL_SECONDS,
        }}),
        now,
    ) == Some(Value::Bool(true))
}

/// None when none of `credentials` is revoked; `revoked`, or
/// `status_unknown` when a status cannot be read (fail closed). `lists` is
/// what the host's status fetch returned for each URL (None: no fetch). A
/// list from a DID with a pinned ML-DSA key is checked with both keys.
fn revocation_code(
    credentials: &[&Value],
    trust: &Pins,
    lists: Option<&Map<String, Value>>,
    now: &str,
) -> Option<&'static str> {
    for credential in credentials {
        if !credential.is_object() {
            return Some("status_unknown");
        }
        if matches!(credential.get("credentialStatus"), None | Some(Value::Null)) {
            continue;
        }
        let Some(lists) = lists else {
            return Some("status_unknown");
        };
        let Some(urls) = status_urls(credential) else {
            return Some("status_unknown");
        };
        for url in urls {
            let Some(list) = lists.get(&url).filter(|l| l.is_object()) else {
                return Some("status_unknown");
            };
            let answer = facade(
                "check_credential_status_signed",
                with_rule(
                    json!({"params": {
                        "credential": credential,
                        "statusList": list,
                        "statusPurpose": STATUS_PURPOSE,
                        "publicKeys": keys_for(&trust.ed, &[list]),
                    }}),
                    trust.mldsa.clone(),
                    false,
                ),
                now,
            );
            match answer.as_ref().and_then(|a| a.get("result")) {
                Some(Value::Bool(true)) => return Some("revoked"),
                Some(Value::Bool(false)) => {}
                _ => return Some("status_unknown"),
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// The signed call
// ---------------------------------------------------------------------------

/// Sign this call under the tool grant. `Err(code)`: `tool_not_granted` when
/// the grant leaves the tool out, `grant_not_verified` otherwise.
#[allow(clippy::too_many_arguments)]
fn sign_call(
    seed: &[u8],
    mldsa: Option<&crate::pq::MlDsaKeyPair>,
    robot: &str,
    tool_grant: &Value,
    area_grant: &Value,
    tool: &Value,
    args: &Value,
    cid: &str,
    now_ms: i64,
) -> core::result::Result<Value, &'static str> {
    let resource = intent_of(tool_grant)
        .and_then(|i| text(i.get("resource")))
        .ok_or("grant_not_verified")?;
    let name = tool["name"].as_str().unwrap_or_default();
    let mut intent = json!({
        "action": name,
        "target": robot,
        "resource": resource,
        "argumentsSha256": sha256_jcs(args),
        "callId": cid,
    });
    if let Some(field) = tool["robotTool"]["instruction"].as_str() {
        intent["instruction"] = args.get(field).cloned().unwrap_or(Value::Null);
        intent["areaGrant"] = area_grant.clone();
        if let Some(limits) = tool["robotTool"].get(HAND_OFF_LIMITS) {
            intent[HAND_OFF_LIMITS] = limits.clone();
        }
    }
    let request = crate::issuance::IssueRequest {
        issuer_did: robot.into(),
        intent,
        now: iso_seconds(now_ms),
        valid_seconds: Some(ORDER_SECONDS),
        parent_credential: Some(tool_grant.clone()),
        ..Default::default()
    };
    match issue(&request, seed, mldsa) {
        Ok(c) => Ok(c),
        Err(e) if e.to_string().contains("'action'") => Err("tool_not_granted"),
        Err(_) => Err("grant_not_verified"),
    }
}

/// Whether a credential the robot signed under a grant verifies now, under
/// a grant from someone in `trust`. `own` is the robot's ML-DSA key (empty
/// with the opt-out, or for a robot whose pin names none).
fn signed_call_holds(
    credential: &Value,
    robot: &str,
    robot_key: &[u8],
    own: &Map<String, Value>,
    trust: &Pins,
    both: bool,
    now: &str,
) -> bool {
    if issuer_of(credential) != Some(robot) {
        return false;
    }
    let Ok(robot_mk) = crate::multikey::encode_ed25519_public(robot_key) else {
        return false;
    };
    let mut roots = Map::new();
    for (did, key) in &trust.ed {
        let Some(raw) = raw_key(key) else {
            return false;
        };
        let Ok(mk) = crate::multikey::encode_ed25519_public(&raw) else {
            return false;
        };
        roots.insert(did.clone(), Value::String(mk));
    }
    let answer = crate::decision::decide_json(&json!({
        "credential": credential,
        "now": now,
        "trustedRoot": roots,
        "resolvedKeys": {robot: robot_mk},
        "mldsaKeys": joined(&trust.mldsa, own),
        "requirePostQuantum": both,
        // The caller must be this one robot, by a key that is its own.
        "callersByName": if both { vec![robot] } else { vec![] },
        "checkStatus": false,
    }));
    matches!(answer, Ok(a) if a["valid"] == true)
}

// ---------------------------------------------------------------------------
// The area and the physical limits
// ---------------------------------------------------------------------------

/// The work area's subject, when the area grant verifies now for this robot.
fn area_subject(
    area_grant: &Value,
    trust: &Pins,
    both: bool,
    robot: &str,
    now: &str,
) -> Option<Value> {
    let subject = facade(
        "verify_geoscoped_grant",
        with_rule(
            json!({"params": {
                "credential": area_grant,
                "publicKeys": keys_for(&trust.ed, &[area_grant]),
                "parentRegion": null,
            }}),
            trust.mldsa.clone(),
            both,
        ),
        now,
    )?;
    (subject.is_object() && text(subject.get("id")) == Some(robot)).then_some(subject)
}

fn permits(subject: &Value, point: &[Value], now: &str) -> bool {
    point.len() == 3
        && point.iter().all(finite)
        && facade(
            "geoscope_permits",
            json!({"params": {"subject": subject, "position": point}}),
            now,
        ) == Some(Value::Bool(true))
}

/// A force or speed for the limits: an argument, the size of a vector of
/// arguments, or a fixed number.
fn amount(spec: &Value, args: &Value) -> Value {
    match spec {
        Value::String(name) => args.get(name).cloned().unwrap_or(Value::Null),
        Value::Array(parts) => {
            let mut sum = 0.0;
            for p in parts {
                match p.as_str().and_then(|n| args.get(n)) {
                    Some(Value::Number(n)) => {
                        let f = n.as_f64().unwrap_or(f64::NAN);
                        sum += f * f;
                    }
                    _ => return Value::String("NaN".into()),
                }
            }
            if !sum.is_finite() {
                // Too large to square: there is a value, and no limit fits it.
                return Value::String("NaN".into());
            }
            f64_value(sum.sqrt())
        }
        other => other.clone(),
    }
}

/// What the scope check finds: an empty list when the action fits.
fn physical_problems(
    scope: &Value,
    force: &Value,
    speed: &Value,
    near: &Value,
    zone: &Value,
    hm: &str,
    now: &str,
) -> Vec<String> {
    let fail = |text: &str| vec![text.to_string()];
    if !scope.is_object() {
        return fail("scope_malformed: not an object");
    }
    match facade("scope_problems", json!({"params": {"scope": scope}}), now) {
        Some(Value::Array(p)) if p.is_empty() => {}
        Some(Value::Array(p)) => {
            return p
                .iter()
                .map(|r| r.as_str().unwrap_or_default().to_string())
                .collect()
        }
        _ => return fail("scope_malformed: a value is not JSON"),
    }
    let mut reasons = Vec::new();
    for (name, value) in [("force_n", force), ("speed_mps", speed)] {
        let ok = match value {
            Value::Null => true,
            Value::Number(n) => n.as_f64().is_some_and(|f| f.is_finite() && f >= 0.0),
            _ => false,
        };
        if !ok {
            reasons.push(format!(
                "action_malformed: {name} is not a finite non-negative number"
            ));
        }
    }
    if !reasons.is_empty() {
        return reasons;
    }
    let zone = match zone {
        Value::Null | Value::String(_) => zone.clone(),
        other => return fail(&format!("zone_not_allowed: {other}")),
    };
    match facade(
        "check_physical_action_scope",
        json!({"scope": scope, "action": {
            "forceN": force,
            "speedMps": speed,
            "nearHumans": near,
            "zone": zone,
            "timeHm": hm,
        }}),
        now,
    ) {
        Some(a) if a["ok"] == true => Vec::new(),
        Some(a) => {
            let r: Vec<String> = a["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|r| r.as_str().unwrap_or_default().to_string())
                .collect();
            if r.is_empty() {
                fail("action_malformed: the limits could not be checked")
            } else {
                r
            }
        }
        None => fail("action_malformed: the limits could not be checked"),
    }
}

/// What the image-point resolver returned, as world values: `{"point":
/// [x, y, z], "forceN"?, "speedMps"?}`. None when it gives no real place.
fn world_of(got: &Value) -> Option<Value> {
    let w = got.as_object()?;
    let point = w.get("point")?.as_array().filter(|p| p.len() == 3)?;
    let mut out = Map::new();
    let nums: Option<Vec<Value>> = point.iter().map(|v| number_of(v).map(f64_value)).collect();
    out.insert("point".into(), Value::Array(nums?));
    for key in ["forceN", "speedMps"] {
        if let Some(v) = w.get(key) {
            out.insert(key.into(), f64_value(number_of(v)?));
        }
    }
    Some(Value::Object(out))
}

// ---------------------------------------------------------------------------
// check: one call
// ---------------------------------------------------------------------------

/// `check` reads one function call and runs every standing check on it.
///
/// Request: `{robot: {did, seed, mldsaSecretKey, mldsaPublicKey}, grant,
/// trust, name, tool (from start, or null for a name the robot has no tool
/// for), arguments, callId, nowMs, utcOffsetMinutes?, postQuantum?}` (the
/// offset is needed when the work area's limits have shift windows) and
/// what the host read just now:
///
/// - `stops` (left out: no stop function; else what it returned, `false`
///   when it failed), `stopAuthorities`, `fleet`;
/// - `heartbeat` (left out: no heartbeat function; null: none or failed);
/// - `statusLists` `{url: list | null}` (left out: no status fetch);
/// - `where` (left out: no function; null when it failed), `nearHumans`,
///   `zone`;
/// - `resolver` (whether there is one) and `world` (what it returned, null
///   when it failed; left out: not asked yet);
/// - `signed` and `world` from an earlier answer, when the call waited and
///   is checked again.
///
/// Answers `{"next": "resolve", "callId", "arguments", "signed"}` (ask the
/// resolver with these arguments, then check again with `world`, `signed`
/// and `callId`), or `{"next": "done", "ok": true, "callId", "arguments",
/// "signed", "order", "world", "repeatKey"}`, or `{"next": "done", "ok":
/// false, "decision"}`. With no `callId`, the core makes one.
fn check(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let robot = robot_did(o)?;
    let (tool_grant, area_grant) = grant_parts(member(o, "grant")?)?;
    let trust = key_map(o.get("trust"), "trust")?;
    let ms = now_ms(o)?;
    let now = iso_ms(ms);
    let cid = text(o.get("callId"))
        .filter(|c| !c.is_empty())
        .map(String::from)
        .unwrap_or(random_hex(8)?);
    let raw_args = o.get("arguments").cloned().unwrap_or(Value::Null);
    let tool = match given(o, "tool") {
        Some(t) => t,
        None => {
            let shown = text(o.get("name"))
                .filter(|n| !n.is_empty())
                .unwrap_or("a tool");
            return Ok(refusal_answer(Decision::refused(
                shown,
                &cid,
                "unknown_tool",
                "",
                &raw_args,
            )));
        }
    };
    let name = text_member(
        tool.as_object()
            .ok_or_else(|| bad("tool must be an object"))?,
        "name",
    )?;
    let args = match read_arguments(tool, &raw_args) {
        Ok(a) => a,
        Err(words) => {
            return Ok(refusal_answer(Decision::refused(
                name,
                &cid,
                "bad_arguments",
                &words,
                &raw_args,
            )))
        }
    };
    let no = |code: &str| refusal_answer(Decision::refused(name, &cid, code, "", &args));

    // 1. No emergency stop for this robot, and its heartbeat is fresh.
    if let Some(seen) = o.get("stops") {
        let authorities = match given(o, "stopAuthorities") {
            Some(_) => key_map(o.get("stopAuthorities"), "stopAuthorities")?.ed,
            None => Map::new(),
        };
        let mut targets = vec![robot.to_string()];
        for f in given(o, "fleet")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(f) = f.as_str() {
                targets.push(f.into());
            }
        }
        if stop_in_force(seen, &authorities, &targets, &now) {
            return Ok(no("stopped"));
        }
    }
    let seed = robot_seed(o)?;
    let robot_key = robot_public(&seed)?;
    let both = post_quantum(o)?;
    let mldsa = signer_mldsa(o, o.get("robot"))?;
    let own = own_mldsa(robot, mldsa.as_ref())?;
    if let Some(beat) = o.get("heartbeat") {
        if !heartbeat_live(beat, robot, &robot_key, &own, both, &now) {
            return Ok(no("stale_heartbeat"));
        }
    }

    // 2. The tool is in the signed grant, which holds now and is not revoked.
    let signed = match given(o, "signed") {
        Some(s) => {
            // A call checked again must be the call that was signed: the
            // same tool, the same arguments and the same call id.
            let intent = s
                .get("credentialSubject")
                .and_then(|c| c.get("intent"))
                .and_then(Value::as_object);
            let bound = intent.is_some_and(|i| {
                text(i.get("action")) == Some(name)
                    && text(i.get("argumentsSha256")) == Some(sha256_jcs(&args).as_str())
                    && text(i.get("callId")) == Some(cid.as_str())
            });
            if !bound || !signed_call_holds(s, robot, &robot_key, &own, &trust, both, &now) {
                return Ok(no("grant_not_verified"));
            }
            s.clone()
        }
        None => match sign_call(
            &seed,
            mldsa.as_ref(),
            robot,
            tool_grant,
            area_grant,
            tool,
            &args,
            &cid,
            ms,
        ) {
            Ok(s) if signed_call_holds(&s, robot, &robot_key, &own, &trust, both, &now) => s,
            Ok(_) => return Ok(no("grant_not_verified")),
            Err(code) => return Ok(no(code)),
        },
    };
    let lists = o.get("statusLists").and_then(Value::as_object);
    if let Some(code) = revocation_code(&[tool_grant, area_grant], &trust, lists, &now) {
        return Ok(no(code));
    }
    let rt = &tool["robotTool"];
    let order = if rt["instruction"].is_string() {
        signed.clone()
    } else {
        Value::Null
    };

    // 3. The point and the physical limits, from the signed work area.
    let Some(subject) = area_subject(area_grant, &trust, both, robot, &now) else {
        return Ok(no("area_not_verified"));
    };
    let done = |world: &Value| {
        let mut body = json!({"tool": name, "arguments": args});
        if !world.is_null() {
            body["world"] = world.clone();
        }
        json!({
            "next": "done",
            "ok": true,
            "callId": cid,
            "arguments": args,
            "signed": signed,
            "order": order,
            "world": world,
            "repeatKey": sha256_jcs(&body),
        })
    };
    if !order.is_null() {
        // The robot's own controller checks each motor command against the
        // signed order (motorCheck); there is no point here.
        return Ok(done(&Value::Null));
    }
    let mut world = Value::Null;
    let point: Vec<Value> = if rt["imagePoints"] == true {
        if o.get("resolver").and_then(Value::as_bool) != Some(true) {
            return Ok(no("no_resolver"));
        }
        let Some(got) = o.get("world") else {
            return Ok(json!({
                "next": "resolve",
                "callId": cid,
                "arguments": args,
                "signed": signed,
            }));
        };
        match world_of(got) {
            Some(w) => world = w,
            None => return Ok(no("bad_resolution")),
        }
        world["point"].as_array().cloned().unwrap_or_default()
    } else if let Some(names) = rt["position"].as_array() {
        names
            .iter()
            .map(|n| {
                n.as_str()
                    .and_then(|n| args.get(n))
                    .cloned()
                    .unwrap_or(Value::Null)
            })
            .collect()
    } else {
        match given(o, "where").and_then(Value::as_array) {
            Some(p) => p
                .iter()
                .map(|v| number_of(v).map_or(Value::Null, f64_value))
                .collect(),
            None => Vec::new(),
        }
    };
    if !permits(&subject, &point, &now) {
        return Ok(no("outside_area"));
    }
    let Some(scope) = given(
        &subject.as_object().cloned().unwrap_or_default(),
        "physicalScope",
    )
    .cloned() else {
        return Ok(done(&world));
    };
    // No answer, or an answer that is not true or false, counts as a person near.
    let near = match o.get("nearHumans") {
        Some(Value::Bool(b)) => Value::Bool(*b),
        _ => Value::Null,
    };
    let mut zone = rt["zone"]
        .as_str()
        .and_then(|z| args.get(z))
        .cloned()
        .unwrap_or(Value::Null);
    if zone.is_null() {
        zone = o.get("zone").cloned().unwrap_or(Value::Null);
    }
    let force = world
        .get("forceN")
        .cloned()
        .unwrap_or_else(|| amount(&rt["force"], &args));
    let speed = world
        .get("speedMps")
        .cloned()
        .unwrap_or_else(|| amount(&rt["speed"], &args));
    let hm = time_hm(ms, offset_for(o, &scope)?);
    let problems = physical_problems(&scope, &force, &speed, &near, &zone, &hm, &now);
    if !problems.is_empty() {
        let detail = problems.join("; ");
        let mut d = Decision::refused(name, &cid, "over_limits", &detail, &args);
        d.reasons.extend(problems);
        return Ok(refusal_answer(d));
    }
    Ok(done(&world))
}

// ---------------------------------------------------------------------------
// A person's approval
// ---------------------------------------------------------------------------

/// `approvalRequest` `{robot: {did}, grant, tool, arguments, world, callId,
/// nowMs, timeoutSeconds}` to the request a person is shown: `{"tool",
/// "arguments", "actionId", "robotDid", "callId", "expires", "world"}`. The
/// action id is a digest of the robot, the tool, the arguments, the place in
/// the room, the grant, the call id, a fresh one-time value and the end of
/// the wait: an approval holds for this one call only.
fn approval_request(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let robot = robot_did(o)?;
    let (tool_grant, _) = grant_parts(member(o, "grant")?)?;
    let tool = text_member(o, "tool")?;
    let args = member(o, "arguments")?;
    let cid = text_member(o, "callId")?;
    let world = o.get("world").cloned().unwrap_or(Value::Null);
    let timeout = given(o, "timeoutSeconds")
        .and_then(number_of)
        .filter(|s| *s > 0.0)
        .ok_or_else(|| bad("timeoutSeconds must be a positive number of seconds"))?;
    let ms = now_ms(o)?;
    let expires = iso_seconds(ms + (timeout * 1000.0) as i64);
    let mut body = json!({
        "robot": robot,
        "tool": tool,
        "argumentsSha256": sha256_jcs(args),
        "grantSha256": sha256_jcs(tool_grant),
        "callId": cid,
        "nonce": random_hex(16)?,
        "expires": expires,
    });
    if !world.is_null() {
        body["worldSha256"] = sha256_jcs(&world).into();
    }
    Ok(json!({
        "tool": tool,
        "arguments": args,
        "actionId": format!("urn:vouch:robot-call:{}", sha256_jcs(&body)),
        "robotDid": robot,
        "callId": cid,
        "expires": expires,
        "world": world,
    }))
}

/// `approval` `{robot: {did}, actionId, tool, callId, arguments, answer
/// (what the approve function returned; null for none, a failure or the
/// end of the wait), used (whether this action id was already used),
/// approvers, threshold, expires (from approvalRequest), nowMs,
/// postQuantum?}` to `{"ok": true, "approvers"}` (mark the action id used)
/// or `{"ok": false, "decision"}`. An answer after `expires` is refused as no approval.
fn approval(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let robot = robot_did(o)?;
    let action_id = text_member(o, "actionId")?;
    let tool = text_member(o, "tool")?;
    let cid = text(o.get("callId")).unwrap_or("");
    let args = o.get("arguments").cloned().unwrap_or(Value::Null);
    let no = |code: &str| json!({"ok": false, "decision": Decision::refused(tool, cid, code, "", &args).json()});
    let ms = now_ms(o)?;
    let expires = crate::time::parse_protocol_time_ns(text_member(o, "expires")?)
        .map_err(|_| bad("expires must be the time the wait ends"))?;
    if i128::from(ms) * 1_000_000 > expires {
        return Ok(no("no_approval"));
    }
    let approvals = match o.get("answer") {
        Some(a @ Value::Object(_)) => vec![a.clone()],
        Some(Value::Array(a)) if !a.is_empty() => a.clone(),
        _ => return Ok(no("no_approval")),
    };
    if o.get("used").and_then(Value::as_bool) != Some(false) {
        return Ok(no("approval_not_valid"));
    }
    let keys = key_map(o.get("approvers"), "approvers")?;
    let both = post_quantum(o)?;
    let threshold = given(o, "threshold").and_then(Value::as_i64).unwrap_or(1);
    let mut set: Vec<&String> = keys.ed.keys().collect();
    set.sort();
    let answer = facade(
        "verify_action_authorization",
        with_rule(
            json!({"params": {
                "approvals": approvals,
                "actionId": action_id,
                "robotDid": robot,
                "approverKeys": keys.ed,
                "threshold": threshold,
                "approverSet": set,
                "maxApprovalSeconds": MAX_APPROVAL_SECONDS,
            }}),
            keys.mldsa.clone(),
            both,
        ),
        &iso_ms(ms),
    );
    match answer {
        Some(a) if a["authorized"] == true => {
            let mut who: Vec<String> = a["approvers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|w| w.as_str().map(String::from))
                .collect();
            who.sort();
            Ok(json!({"ok": true, "approvers": who}))
        }
        _ => Ok(no("approval_not_valid")),
    }
}

// ---------------------------------------------------------------------------
// The last check before the robot moves, and "already done"
// ---------------------------------------------------------------------------

/// Whether the last call that ran is this same call, still running or done
/// well within the window. `last` is `{key, callId, done, ok, finishedMs}`.
fn same_as_last(o: &Map<String, Value>, ms: i64) -> bool {
    let window = given(o, "repeatWindowSeconds")
        .and_then(number_of)
        .unwrap_or(0.0);
    let Some(last) = given(o, "lastRun") else {
        return false;
    };
    if window <= 0.0
        || last.get("key") != o.get("key")
        || !o.get("key").is_some_and(Value::is_string)
    {
        return false;
    }
    if last["done"] == true {
        let finished = last["finishedMs"].as_f64().unwrap_or(f64::NEG_INFINITY);
        if last["ok"] != true || (ms as f64 - finished) / 1000.0 > window {
            return false;
        }
    }
    true
}

/// `sameAsLast` `{key, lastRun, repeatWindowSeconds, nowMs}` to `{"same"}`.
fn same_as_last_json(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    Ok(json!({"same": same_as_last(o, now_ms(o)?)}))
}

/// `gate` `{grant, tool, callId, arguments, replaced, key, lastRun,
/// repeatWindowSeconds, usedMs, nowMs}`: the last check, made under the
/// host's lock together with marking the call as running. Answers
/// `{"next": "run", "usedMs"}` (keep these call times; the call runs),
/// `{"next": "repeat"}` (answer from the last run) or `{"next": "done",
/// "decision"}` (refused: replaced, or the rate is used up).
fn gate(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let ms = now_ms(o)?;
    let (tool_grant, _) = grant_parts(member(o, "grant")?)?;
    let tool = text_member(o, "tool")?;
    let cid = text(o.get("callId")).unwrap_or("");
    let args = o.get("arguments").cloned().unwrap_or(Value::Null);
    let no = |code: &str| json!({"next": "done", "decision": Decision::refused(tool, cid, code, "", &args).json()});
    if o.get("replaced").and_then(Value::as_bool) != Some(false) {
        return Ok(no("superseded"));
    }
    if same_as_last(o, ms) {
        return Ok(json!({"next": "repeat"}));
    }
    let used = o.get("usedMs").cloned().unwrap_or(json!([]));
    let Some(rate) = intent_of(tool_grant).and_then(|i| given(i, "rate")) else {
        return Ok(json!({"next": "run", "usedMs": used}));
    };
    // Counted in the core, the same in every SDK. A rate that cannot be read
    // allows nothing.
    let answer = crate::call_rate::take_json(&json!({
        "fn": "rate.take", "rate": rate, "usedMs": used, "atMs": ms,
    }));
    match answer {
        Ok(a) if a["allowed"] == true => Ok(json!({"next": "run", "usedMs": a["usedMs"]})),
        _ => Ok(no("rate_limited")),
    }
}

/// `repeat` `{tool, callId, arguments, lastRun: {callId, ok, finishedMs}}`:
/// the answer to a call that already ran. `{"decision", "note"}`: the note
/// says when it was done and for which call; the host answers `{"output":
/// {"repeat": note, "firstResult": <what the first run returned>}}`. When the
/// first run failed, the decision is a refusal (superseded).
fn repeat(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let tool = text_member(o, "tool")?;
    let cid = text(o.get("callId")).unwrap_or("");
    let args = o.get("arguments").cloned().unwrap_or(Value::Null);
    let last = member(o, "lastRun")?;
    if last["ok"] != true {
        return Ok(
            json!({"decision": Decision::refused(tool, cid, "superseded", "", &args).json()}),
        );
    }
    let finished = last["finishedMs"].as_i64().unwrap_or(0);
    let note = format!(
        "already done at {} for call {}; not run again",
        iso_seconds(finished),
        last["callId"].as_str().unwrap_or("")
    );
    let d = Decision {
        tool: tool.into(),
        decision: ALREADY_DONE,
        reasons: Vec::new(),
        words: String::new(),
        approvers: Vec::new(),
        call_id: cid.into(),
        arguments: args,
    };
    Ok(json!({"decision": d.json(), "note": note}))
}

/// `{"decision": "allowed" | "approved", ...}` for a call that may run.
fn allowed_decision(tool: &str, cid: &str, args: &Value, approvers: &[String]) -> Value {
    Decision {
        tool: tool.into(),
        decision: if approvers.is_empty() {
            ALLOWED
        } else {
            APPROVED
        },
        reasons: Vec::new(),
        words: String::new(),
        approvers: approvers.to_vec(),
        call_id: cid.into(),
        arguments: args.clone(),
    }
    .json()
}

// ---------------------------------------------------------------------------
// The record
// ---------------------------------------------------------------------------

/// `record` `{robot: {did}, resource, nowMs, state, decision, world?,
/// orderId?}` or `{robot, nowMs, state, peer: {sender, decision,
/// textSha256}}` to `{"line", "state", "entry"}`: one entry of the robot's
/// hash-chained audit trail. The host appends `line` to its trail text and
/// keeps `state` for the next entry. `decision` is a decision from any
/// answer, or `{tool, decision: "allowed" | "approved", callId, arguments,
/// approvers}` for a call that runs, or `{tool, decision: "failed", callId,
/// words}` for a tool that failed.
fn record(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let robot = robot_did(o)?;
    let ms = now_ms(o)?;
    let state = o.get("state").cloned().unwrap_or(Value::Null);
    let entry = if let Some(peer) = given(o, "peer") {
        let p = peer
            .as_object()
            .ok_or_else(|| bad("peer must be an object"))?;
        let decision = text_member(p, "decision")?;
        if decision != ACCEPTED && decision != REFUSED {
            return Err(bad("peer.decision must be accepted or refused"));
        }
        json!({
            "timestamp": iso_ms(ms),
            "action": "peer_message",
            "actor": robot,
            "resource": p.get("sender").filter(|s| s.is_string()).cloned().unwrap_or(Value::Null),
            "decision": decision,
            "metadata": {"textSha256": text_member(p, "textSha256")?},
        })
    } else {
        let d = member(o, "decision")?
            .as_object()
            .ok_or_else(|| bad("decision must be an object"))?;
        let tool = text_member(d, "tool")?;
        let decision = text_member(d, "decision")?;
        let cid = text(d.get("callId")).unwrap_or("");
        let words = text(d.get("words")).unwrap_or("");
        let resource = o
            .get("resource")
            .filter(|r| r.is_string())
            .cloned()
            .unwrap_or(Value::Null);
        let metadata = if decision == FAILED {
            json!({"callId": cid, "why": words})
        } else {
            if ![ALLOWED, APPROVED, REFUSED, ALREADY_DONE].contains(&decision) {
                return Err(bad("decision.decision is not a decision"));
            }
            let args = d.get("arguments").cloned().unwrap_or(Value::Null);
            let mut m = json!({
                "callId": cid,
                "arguments": sorted(&args).to_string(),
                "reasons": d.get("reasons").cloned().unwrap_or(json!([])),
            });
            if !words.is_empty() {
                m["why"] = words.into();
            }
            if let Some(a) = d
                .get("approvers")
                .and_then(Value::as_array)
                .filter(|a| !a.is_empty())
            {
                m["approvers"] = Value::Array(a.clone());
            }
            if let Some(w) = given(o, "world") {
                m["world"] = sorted(w).to_string().into();
            }
            if let Some(id) = given(o, "orderId") {
                m["orderId"] = id.clone();
            }
            m
        };
        json!({
            "timestamp": iso_ms(ms),
            "action": tool,
            "actor": robot,
            "resource": resource,
            "decision": decision,
            "metadata": metadata,
        })
    };
    let mut answer = crate::accountability_json::rules_json(&json!({
        "fn": "trailAppend", "state": state, "entry": entry,
    }))?;
    answer["entry"] = entry;
    Ok(answer)
}

/// `signedRecord` `{robot: {did, seed}, text, nowMs}` to the whole trail
/// signed by the robot: `{"export"}` (a `VouchAuditTrailExport`), with
/// `"document"` (its text) and `"state"`.
fn signed_record(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let robot = robot_did(o)?;
    let seed = robot_seed(o)?;
    let text_ = text_member(o, "text")?;
    let ms = now_ms(o)?;
    let mut export_request = json!({
        "fn": "signedExport",
        "text": text_,
        "signer": {"did": robot, "created": iso_seconds(ms), "seed": STANDARD.encode(&*seed)},
    });
    let signer = o.get("robot").and_then(Value::as_object);
    for name in ["mldsaSecretKey", "mldsaPublicKey"] {
        if let Some(key) = signer.and_then(|r| r.get(name)) {
            export_request["signer"][name] = key.clone();
        }
    }
    if let Some(both) = o.get("postQuantum") {
        export_request["signer"]["postQuantum"] = both.clone();
    }
    let answer = crate::accountability_json::rules_json(&export_request);
    crate::jcs::wipe_strings(&mut export_request);
    let mut answer = answer?;
    let export = serde_json::from_str::<Value>(answer["document"].as_str().unwrap_or_default())
        .map_err(|e| bad(format!("json: {e}")))?;
    answer["export"] = export;
    Ok(answer)
}

// ---------------------------------------------------------------------------
// A motor command, on the robot's side
// ---------------------------------------------------------------------------

/// `motorCheck` checks one motor command against a signed order, in the
/// robot's own controller, for a plan from a hand-off tool.
///
/// Request: `{order, robot (its DID), robotKey?, trust, point, forceN?,
/// speedMps?, nearHumans?, zone?, nowMs, utcOffsetMinutes?, stops?,
/// stopAuthorities?, fleet?, statusFetch, statusLists?, postQuantum?}`. The
/// offset is needed when the work area's limits have shift windows. The
/// order and the grants carry two proofs, Ed25519 and ML-DSA, and both must
/// hold, so each key in `trust` is a pin, `{"ed25519": key, "mldsa":
/// Multikey}`. `robotKey` is the robot's pin. A did:key robot carries its
/// Ed25519 key in its DID, and its pin still names its ML-DSA key. For any
/// other robot (did:web, for example) the command is refused with
/// `robot_key_needed` when `robotKey` is left out, and a key that does not
/// match gives `order_not_verified`. The host takes it from the
/// controller's own configuration, never from the order or a message: it
/// is what ties the order to the robot. It only checks the robot's own
/// signature and never lets the robot start a grant. `postQuantum` false
/// is the opt-out: an order or grant signed with the Ed25519 key alone is
/// accepted when its signer's pin names no ML-DSA key. Answers `{"next":
/// "fetch", "urls"}` (fetch these status lists, then ask again with
/// `statusLists` `{url: list | null}`) or `{"next": "done", "ok",
/// "reasons", "instruction", "warning"}`, where `warning` is the sentence
/// the host logs for the opt-out (null otherwise). Send the command only
/// when `ok` is true.
fn motor_check(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let robot = text_member(o, "robot")?;
    let trust = key_map(o.get("trust"), "trust")?;
    let both = post_quantum(o)?;
    let warning = opt_out_warning(both, "The motor check");
    let ms = now_ms(o)?;
    let now = iso_ms(ms);
    let answer = |ok: bool, reasons: Vec<String>, instruction: &str| {
        json!({"next": "done", "ok": ok, "reasons": reasons, "instruction": instruction,
               "warning": warning})
    };
    let no = |code: &str, instruction: &str| answer(false, vec![code.to_string()], instruction);
    if let Some(seen) = o.get("stops") {
        let authorities = key_map(o.get("stopAuthorities"), "stopAuthorities")?.ed;
        let mut targets = vec![robot.to_string()];
        for f in given(o, "fleet")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(f) = f.as_str() {
                targets.push(f.into());
            }
        }
        if stop_in_force(seen, &authorities, &targets, &now) {
            return Ok(no("stopped", ""));
        }
    }
    let order = member(o, "order")?;
    if !order.is_object() || issuer_of(order) != Some(robot) {
        return Ok(no("order_not_verified", ""));
    }
    // The robot's own key checks its signature on the order: a did:key
    // robot carries it in its DID, any other robot (did:web, for example)
    // needs it in `robotKey`. It never lets the robot start a grant: only
    // `trust` can.
    let (named_key, robot_mldsa) = match o.get("robotKey") {
        None | Some(Value::Null) => (None, None),
        Some(k) => match pin_of(k, robot, "robotKey") {
            Ok((raw, mldsa)) => (Some(raw), mldsa),
            Err(_) => return Ok(no("order_not_verified", "")),
        },
    };
    let mut own = Map::new();
    if let Some(mldsa) = robot_mldsa {
        own.insert(robot.to_string(), mldsa);
    }
    let robot_key = match (crate::keys::did_key_to_ed25519(robot).ok(), named_key) {
        (Some(own), Some(given)) if own.as_slice() != given.as_slice() => {
            return Ok(no("order_not_verified", ""));
        }
        (Some(own), _) => own.to_vec(),
        (None, Some(given)) => given,
        // A did:key that does not decode is a bad order, not a missing key.
        (None, None) if robot.starts_with("did:key:") => {
            return Ok(no("order_not_verified", ""));
        }
        (None, None) => return Ok(no("robot_key_needed", "")),
    };
    if !signed_call_holds(order, robot, &robot_key, &own, &trust, both, &now) {
        return Ok(no("order_not_verified", ""));
    }
    let subject = order.get("credentialSubject");
    let intent = subject.and_then(|s| s.get("intent"));
    let instruction = intent
        .and_then(|i| i.get("instruction"))
        .and_then(Value::as_str);
    let area_grant = intent
        .and_then(|i| i.get("areaGrant"))
        .filter(|a| a.is_object());
    let chain = subject
        .and_then(|s| s.get("delegationChain"))
        .and_then(Value::as_array);
    let grants: Vec<&Value> = chain
        .into_iter()
        .flatten()
        .filter_map(|link| link.get("parentCredential"))
        .collect();
    let (Some(instruction), Some(area_grant), Some(chain)) = (instruction, area_grant, chain)
    else {
        return Ok(no("order_not_verified", ""));
    };
    if grants.is_empty() || grants.len() != chain.len() || !grants.iter().all(|g| g.is_object()) {
        return Ok(no("order_not_verified", ""));
    }
    // A grant that names tools needing a person's approval holds every
    // hand-off order made under it to the hand-off limits, unless the
    // hand-off tool itself needs approval. An order without them was not
    // made by a guard that follows the grant.
    let action = intent.and_then(|i| i.get("action")).and_then(Value::as_str);
    let limited = intent.is_some_and(|i| i.get(HAND_OFF_LIMITS).is_some());
    for g in &grants {
        match approval_tools(g) {
            Err(_) => return Ok(no("order_not_verified", "")),
            Ok(listed) => {
                let gated = action.is_some_and(|a| listed.iter().any(|n| n == a));
                if !listed.is_empty() && !gated && !limited {
                    return Ok(no("order_not_verified", ""));
                }
            }
        }
    }
    let mut credentials = grants.clone();
    credentials.push(area_grant);
    let fetching = o.get("statusFetch").and_then(Value::as_bool) == Some(true);
    let lists = o.get("statusLists").and_then(Value::as_object);
    if fetching {
        let mut wanted: Vec<String> = Vec::new();
        for c in &credentials {
            for u in status_urls(c).unwrap_or_default() {
                if !wanted.contains(&u) && !lists.is_some_and(|l| l.contains_key(&u)) {
                    wanted.push(u);
                }
            }
        }
        if !wanted.is_empty() {
            return Ok(json!({"next": "fetch", "urls": wanted}));
        }
    }
    let lists = if fetching {
        Some(lists.cloned().unwrap_or_default())
    } else {
        None
    };
    if let Some(code) = revocation_code(&credentials, &trust, lists.as_ref(), &now) {
        return Ok(no(code, instruction));
    }
    let Some(area) = area_subject(area_grant, &trust, both, robot, &now) else {
        return Ok(no("area_not_verified", instruction));
    };
    let point: Vec<Value> = given(o, "point")
        .and_then(Value::as_array)
        .map(|p| {
            p.iter()
                .map(|v| number_of(v).map_or(Value::Null, f64_value))
                .collect()
        })
        .unwrap_or_default();
    if !permits(&area, &point, &now) {
        return Ok(no("outside_area", instruction));
    }
    let near = match o.get("nearHumans") {
        Some(Value::Bool(b)) => Value::Bool(*b),
        _ => Value::Null,
    };
    // The reasons a command breaks `limits`, each after `prefix`.
    let over = |limits: &Value, hm: &str, prefix: &str| -> Option<Vec<String>> {
        let problems = physical_problems(
            limits,
            o.get("forceN").unwrap_or(&Value::Null),
            o.get("speedMps").unwrap_or(&Value::Null),
            &near,
            o.get("zone").unwrap_or(&Value::Null),
            hm,
            &now,
        );
        if problems.is_empty() {
            return None;
        }
        let mut reasons = vec!["over_limits".to_string()];
        reasons.extend(problems.iter().map(|r| format!("{prefix}{r}")));
        Some(reasons)
    };
    if let Some(scope) = area.get("physicalScope").filter(|s| !s.is_null()) {
        if let Some(reasons) = over(scope, &time_hm(ms, offset_for(o, scope)?), "") {
            return Ok(answer(false, reasons, instruction));
        }
    }
    if let Some(limits) = intent.and_then(|i| i.get(HAND_OFF_LIMITS)) {
        // The robot signed narrower limits into the order: what its tools
        // that run without a person may do. They only narrow the work area's.
        let hm = time_hm(ms, offset_minutes(o)?);
        if let Some(reasons) = over(limits, &hm, "hand_off_limits: ") {
            return Ok(answer(false, reasons, instruction));
        }
    }
    Ok(answer(true, Vec::new(), instruction))
}

// ---------------------------------------------------------------------------
// Messages from one robot to another
// ---------------------------------------------------------------------------

fn peer_task_id(text_: &str, nonce: &str) -> String {
    format!(
        "urn:vouch:robot-message:{}",
        sha256_jcs(&json!({"text": text_, "nonce": nonce}))
    )
}

/// A peer message's signed time: UTC (`Z`), whole seconds or one to three
/// fraction digits. Every SDK reads that exactly, so each gives the same
/// answer; any other form is refused.
fn peer_time_ok(t: &str) -> bool {
    let b = t.as_bytes();
    match b.len() {
        20 => b[19] == b'Z',
        22..=24 => {
            b[19] == b'.'
                && b[b.len() - 1] == b'Z'
                && b[20..b.len() - 1].iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

/// Where a message already read is kept: 64 hex characters, the same in
/// every SDK.
fn peer_replay_key(robot: &str, sender: &str, task_id: &str) -> String {
    sha256_hex(format!("robot-message:{robot}:{sender}:{task_id}").as_bytes())
}

/// `peerMessage` `{sender: {did, seed, mldsaSecretKey, mldsaPublicKey}, to,
/// text, nowMs}` to a signed message from robot `sender` to the robot whose
/// DID is `to`: `{"type", "text", "nonce", "release"}`. The release is
/// signed by the sender with both proofs, Ed25519 and ML-DSA, and names a
/// digest of the text and a one-time value.
fn peer_message(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let to = text(o.get("to")).filter(|t| !t.is_empty());
    let msg = text(o.get("text")).filter(|t| !t.is_empty());
    let (Some(to), Some(msg)) = (to, msg) else {
        return Err(bad(
            "a peer message needs text and the receiving robot's DID",
        ));
    };
    let sender = o
        .get("sender")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("sender must give the sending robot's did and seed"))?;
    let did = text_member(sender, "did")?;
    let seed = text_member(sender, "seed")?;
    let ms = now_ms(o)?;
    let nonce = random_hex(16)?;
    let mut params = json!({
        "releaserDid": did,
        "taskId": peer_task_id(msg, &nonce),
        "toActor": to,
        "releasedAt": iso_seconds(ms),
    });
    signer_params(&mut params, o, o.get("sender"));
    let release = build(
        "build_release",
        json!({"releaserSeed": seed, "params": params}),
        &iso_ms(ms),
    )?;
    Ok(json!({
        "type": ROBOT_PEER_MESSAGE_TYPE,
        "text": msg,
        "nonce": nonce,
        "release": release,
    }))
}

/// `readPeer` `{robot: {did, seed, mldsaSecretKey, mldsaPublicKey}, peers,
/// message, nowMs, postQuantum?}` checks a signed
/// message from another robot. Answers `{"ok": true, "text", "sender",
/// "replayKey", "until", "textSha256"}` (mark `replayKey` in the replay store
/// until `until`, seconds since 1970: a key already there drops the message)
/// or `{"ok": false, "sender", "textSha256"}`. Either way the host records
/// it.
fn read_peer(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let robot = robot_did(o)?;
    let peers = match o.get("peers") {
        Some(Value::Object(m)) if !m.is_empty() => key_map(o.get("peers"), "peers")?,
        _ => {
            return Err(bad(
                "give peers (the DIDs and keys of robots that may message this one)",
            ))
        }
    };
    let message = o.get("message").cloned().unwrap_or(Value::Null);
    let msg_text = message.get("text").and_then(Value::as_str);
    let digest = sha256_jcs(&Value::String(msg_text.unwrap_or("").into()));
    let sender = message.get("release").and_then(issuer_of).map(String::from);
    let no = || json!({"ok": false, "sender": sender, "textSha256": digest});
    if text(message.get("type")) != Some(ROBOT_PEER_MESSAGE_TYPE) {
        return Ok(no());
    }
    let nonce = text(message.get("nonce")).filter(|n| !n.is_empty());
    let release = message.get("release").filter(|r| r.is_object());
    let (Some(msg_text), Some(nonce), Some(release), Some(sender_did)) =
        (msg_text, nonce, release, sender.as_deref())
    else {
        return Ok(no());
    };
    let Some(sender_key) = peers.ed.get(sender_did) else {
        return Ok(no());
    };
    let ms = now_ms(o)?;
    let now = iso_ms(ms);
    let task_id = peer_task_id(msg_text, nonce);
    let Some((valid_from, signed_at)) = text(release.get("validFrom"))
        .filter(|t| peer_time_ok(t))
        .and_then(|t| Some((t, crate::time::parse_protocol_time_ns(t).ok()?)))
    else {
        return Ok(no());
    };
    let age = (i128::from(ms) * 1_000_000 - signed_at) as f64 / 1e9;
    if age > PEER_MESSAGE_SECONDS as f64 || age < -(PEER_CLOCK_AHEAD_SECONDS as f64) {
        return Ok(no());
    }
    // The hand-over is checked at the later of now and the release's
    // validFrom, so a release signed up to PEER_CLOCK_AHEAD_SECONDS ahead
    // (just checked) is not refused as not yet valid. Moving the time later
    // never loosens an expiry: every validUntil is checked at or after now.
    let check_at = if signed_at > i128::from(ms) * 1_000_000 {
        valid_from.to_string()
    } else {
        now.clone()
    };
    let seed = robot_seed(o)?;
    let robot_key = robot_public(&seed)?;
    let both = post_quantum(o)?;
    let mldsa = signer_mldsa(o, o.get("robot"))?;
    let own = own_mldsa(robot, mldsa.as_ref())?;
    drop(mldsa);
    let mut params = json!({
        "taskId": task_id,
        "fromActor": sender_did,
        "toActor": robot,
        "condition": null,
        "handoffAt": iso_seconds(ms),
        "release": release,
        "prevHandoffId": null,
        "credentialId": format!("urn:uuid:{}", uuid_v4()?),
        "validUntil": iso_seconds(ms + PEER_MESSAGE_SECONDS * 1000),
    });
    signer_params(&mut params, o, o.get("robot"));
    let handoff = build(
        "build_handoff",
        json!({"receiverSeed": STANDARD.encode(&*seed), "params": params}),
        &now,
    );
    let Ok(handoff) = handoff else {
        return Ok(no());
    };
    // The sender's pinned ML-DSA key checks its release, the robot's own
    // key the hand-over it just signed.
    let mut sender_mldsa = Map::new();
    if let Some(k) = peers.mldsa.get(sender_did) {
        sender_mldsa.insert(sender_did.to_string(), k.clone());
    }
    let verified = facade(
        "verify_handoff_params",
        with_rule(
            json!({"publicKey": "", "params": {
                "credential": handoff,
                "publicKeys": {robot: b64u(&robot_key)},
                "taskId": task_id,
                "releaserKeys": {sender_did: sender_key},
                "requireRelease": true,
                "fromActor": sender_did,
            }}),
            joined(&sender_mldsa, &own),
            both,
        ),
        &check_at,
    );
    if !verified.as_ref().is_some_and(Value::is_object) {
        return Ok(no());
    }
    // Kept well past the two minutes a message is read in, and no longer.
    let until = (signed_at / 1_000_000_000) as f64 + 2.0 * PEER_MESSAGE_SECONDS as f64;
    Ok(json!({
        "ok": true,
        "text": msg_text,
        "sender": sender_did,
        "replayKey": peer_replay_key(robot, sender_did, &task_id),
        "until": until,
        "textSha256": digest,
    }))
}

fn uuid_v4() -> Result<String> {
    let mut b = [0u8; 16];
    crate::random::fill(&mut b).map_err(|_| bad("no random source"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = to_hex(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// `allowed` `{tool, callId, arguments, approvers?}` to `{"decision"}`: the
/// decision for a call that passed every check and runs now (`approved`
/// when people approved it), so every SDK records the same decision.
fn allowed(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let tool = text_member(o, "tool")?;
    let cid = text(o.get("callId")).unwrap_or("");
    let args = o.get("arguments").cloned().unwrap_or(Value::Null);
    let approvers: Vec<String> = given(o, "approvers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str().map(String::from))
        .collect();
    Ok(json!({"decision": allowed_decision(tool, cid, &args, &approvers)}))
}

// ---------------------------------------------------------------------------
// Issuing a robot's grant
// ---------------------------------------------------------------------------

/// A fresh `urn:uuid:` id (a version 4 UUID).
fn fresh_urn_uuid() -> Result<String> {
    let mut b = [0u8; 16];
    crate::random::fill(&mut b).map_err(|_| bad("no random source"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = to_hex(&b);
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    ))
}

/// `issueGrant` `{operator: {did, seed, mldsaSecretKey, mldsaPublicKey},
/// robot, tools, area, validSeconds, limits?, rate?, needsApproval?, resource?, grantId?,
/// nowMs, postQuantum?}` to a `RobotToolGrant` signed by the operator with
/// both proofs, Ed25519 and ML-DSA: `{"type", "toolGrant", "areaGrant"}`.
/// `postQuantum` false signs both with the Ed25519 key alone, which a robot
/// accepts only when its guard runs with `postQuantum` false too.
///
/// - `toolGrant`: a delegation grant naming the tools the robot may call
///   (its actions), on `resource` (default `robot/<robot DID>`), with the
///   call `rate` when given (for example `{"limit": 30, "window": "PT1M"}`),
///   and the tools that need a person's approval when `needsApproval` lists
///   them (for example `["grip"]`): every guard under the grant asks for it;
/// - `areaGrant`: a geoscoped grant with the work area `area` (a box,
///   sphere or altitude band in meters) and the physical `limits` when given
///   (`maxForceN`, `maxSpeedMps`, `maxSpeedNearHumansMps`, `allowedZones`,
///   `shiftWindows`).
///
/// Both end `validSeconds` after `nowMs`. Any robot DID works, did:web
/// included.
fn issue_grant(request: &Value) -> Result<Value> {
    let o = req_obj(request)?;
    let operator = o
        .get("operator")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("operator must give the operator's did and seed"))?;
    let operator_did = text_member(operator, "did")?;
    let seed = Zeroizing::new(
        STANDARD
            .decode(text_member(operator, "seed")?)
            .map_err(|_| bad("operator.seed must be standard base64"))?,
    );
    if seed.len() != 32 {
        return Err(bad("operator.seed must be 32 bytes"));
    }
    let robot = text_member(o, "robot")?;
    if robot.is_empty() {
        return Err(bad("robot must be the robot's DID"));
    }
    post_quantum(o)?;
    let mldsa = signer_mldsa(o, o.get("operator"))?;
    let names: Vec<&str> = match o.get("tools").and_then(Value::as_array) {
        Some(list) => list.iter().filter_map(Value::as_str).collect(),
        None => Vec::new(),
    };
    let listed = o.get("tools").and_then(Value::as_array).map_or(0, Vec::len);
    if names.is_empty() || names.len() != listed || names.iter().any(|n| n.is_empty()) {
        return Err(bad("tools must name at least one tool"));
    }
    let seconds = match o.get("validSeconds") {
        Some(Value::Number(n)) => n.as_i64().filter(|s| *s > 0),
        _ => None,
    }
    .ok_or_else(|| bad("validSeconds must be a positive whole number of seconds"))?;
    let ms = now_ms(o)?;
    let resource = match o.get("resource") {
        None | Some(Value::Null) => format!("robot/{robot}"),
        Some(Value::String(r)) if !r.is_empty() => r.clone(),
        Some(_) => return Err(bad("resource must be text")),
    };
    let action = if names.len() == 1 {
        Value::from(names[0])
    } else {
        Value::from(names.clone())
    };
    let mut intent = json!({
        "action": action,
        "target": robot,
        "resource": resource,
        "delegatee": robot,
    });
    if let Some(rate) = o.get("rate").filter(|r| !r.is_null()) {
        crate::call_rate::take_json(&json!({
            "fn": "rate.take", "rate": rate, "usedMs": [], "atMs": 0,
        }))
        .map_err(|e| {
            bad(format!(
                "rate must look like {{\"limit\": 30, \"window\": \"PT1M\"}}: {e}"
            ))
        })?;
        intent["rate"] = rate.clone();
    }
    match o.get("needsApproval") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            let mut gated: Vec<&str> = Vec::new();
            for n in list {
                match n.as_str() {
                    Some(name) if names.contains(&name) && !gated.contains(&name) => {
                        gated.push(name)
                    }
                    _ => {
                        return Err(bad(format!(
                            "needsApproval must list tools the grant names, once each, got {n}"
                        )))
                    }
                }
            }
            if !gated.is_empty() {
                intent["needsApproval"] = Value::from(gated);
            }
        }
        Some(_) => {
            return Err(bad(
                "needsApproval must list the tools that need a person's approval, \
                 for example [\"grip\"]",
            ))
        }
    }
    let tool_grant = issue(
        &crate::issuance::IssueRequest {
            issuer_did: operator_did.into(),
            intent,
            now: iso_seconds(ms),
            valid_seconds: Some(seconds),
            ..Default::default()
        },
        &seed,
        mldsa.as_ref(),
    )?;
    drop(mldsa);
    let grant_id = match o.get("grantId") {
        None | Some(Value::Null) => fresh_urn_uuid()?,
        Some(Value::String(g)) if !g.is_empty() => g.clone(),
        Some(_) => return Err(bad("grantId must be text")),
    };
    let mut params = json!({
        "issuerDid": operator_did,
        "holderDid": robot,
        "grantId": grant_id,
        "region": member(o, "area")?,
        "created": iso_seconds(ms),
        "validSeconds": seconds,
    });
    if let Some(limits) = o.get("limits").filter(|l| !l.is_null()) {
        params["physicalScope"] = limits.clone();
    }
    signer_params(&mut params, o, o.get("operator"));
    let seed_b64 = Zeroizing::new(STANDARD.encode(&*seed));
    let area_grant = build(
        "build_geoscoped_grant",
        json!({"seed": &*seed_b64, "params": params}),
        &iso_ms(ms),
    )?;
    Ok(json!({
        "type": ROBOT_GRANT_TYPE,
        "toolGrant": tool_grant,
        "areaGrant": area_grant,
    }))
}

#[cfg(test)]
mod peer_time_tests {
    /// The shared vector test-vectors/robotics/peer-times.json: every SDK
    /// reads the same peer message times, to the same millisecond.
    #[test]
    fn peer_times_match_the_shared_vector() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/robotics/peer-times.json"
        ))
        .unwrap();
        let read = |t: &str| -> Option<i128> {
            if !super::peer_time_ok(t) {
                return None;
            }
            crate::time::parse_protocol_time_ns(t).ok()
        };
        for case in v["accept"].as_array().unwrap() {
            let t = case["time"].as_str().unwrap();
            let ms = case["ms"].as_i64().unwrap();
            assert_eq!(read(t), Some(i128::from(ms) * 1_000_000), "{t:?}");
        }
        for t in v["refuse"].as_array().unwrap() {
            let t = t.as_str().unwrap();
            assert_eq!(read(t), None, "{t:?}");
        }
    }
}
