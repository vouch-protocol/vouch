//! Heartbeat session lineage: the equivocation proof (Specification §11.10).
//!
//! An agent's heartbeat sessions form a chain. The first heartbeat of a
//! session (its opening) names the session it follows in its signed body:
//! `"predecessor": {"session": "<previous session id>"}`, or
//! `"predecessor": "genesis"` for the agent's first session.
//!
//! Two openings with the same subject, signed by the same key, that name the
//! same predecessor but carry different session ids prove the key is held
//! twice. A vitals service keeps both as an equivocation proof that anyone can
//! check with [`verify_equivocation_proof`]. Two heartbeats of one session
//! never are one: a resend, a re-dated resend, a resend without its audience,
//! or the next interval.
//!
//! This mirrors `vouch/lineage.py` (the reference) and shares the vector in
//! `test-vectors/heartbeat-equivocation/`. The vitals service's lineage registry
//! and the agent's lineage store live in the reference only.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

use crate::record_proof::{signature_problem, ProofRule, SecondProof};

pub const GENESIS: &str = "genesis";
pub const EQUIVOCATION_TYPE: &str = "VouchHeartbeatEquivocation";
pub const HEARTBEAT_PROTOCOL_VERSION: &str = "1.0";
pub const HEARTBEAT_REQUEST_TYPE: &str = "heartbeat_request";
/// The fields that ride beside a heartbeat's signed body.
pub const SIDECAR_FIELDS: [&str; 2] = ["authorityState", "lineage"];
pub const MAX_DID_LENGTH: usize = 1024;
pub const MAX_SESSION_ID_LENGTH: usize = 256;
pub const MAX_AUDIENCE: usize = 16;
pub const MAX_EARLIER_REVEALS: usize = 16;
pub const MAX_MERKLE_ROOT_LENGTH: usize = 128;
/// How many proofs [`proof_applies_to`] looks at.
pub const MAX_PROOFS_CHECKED: usize = 16;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub const EQUIVOCATION_PROVEN: &str = "equivocation_proven";

/// The verdict of [`verify_equivocation_proof`]: `valid` and the reason
/// (`equivocation_proven`, or why not), the same text in every binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationVerdict {
    pub valid: bool,
    pub reason: String,
}

fn no(reason: &str) -> EquivocationVerdict {
    EquivocationVerdict {
        valid: false,
        reason: reason.to_string(),
    }
}

/// Why a `predecessor` value is not well formed, or None.
pub fn predecessor_problem(value: &Value) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); value);
    if value.as_str() == Some(GENESIS) {
        return None;
    }
    let Some(obj) = value
        .as_object()
        .filter(|o| o.len() == 1 && o.contains_key("session"))
    else {
        return Some(r#"predecessor must be "genesis" or {"session": "<session id>"}"#.into());
    };
    match obj["session"].as_str() {
        Some(s) if !s.is_empty() && s.chars().count() <= MAX_SESSION_ID_LENGTH => None,
        _ => Some(format!(
            "predecessor.session must be a session id of 1 to {MAX_SESSION_ID_LENGTH} characters"
        )),
    }
}

/// A stable text for a well-formed predecessor.
pub fn predecessor_key(value: &Value) -> String {
    match value.as_str() {
        Some(GENESIS) => GENESIS.to_string(),
        _ => format!(
            "session:{}",
            value
                .get("session")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
    }
}

/// The heartbeat without the fields that ride outside its signed body.
pub fn strip_sidecars(heartbeat: &Map<String, Value>) -> Map<String, Value> {
    crate::nesting::deep_guard!(Map::new(); heartbeat);
    heartbeat
        .iter()
        .filter(|(k, _)| !SIDECAR_FIELDS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// A JSON whole number from 0 to 2^53 - 1 (`-0` reads as 0, as a JSON integer
/// does in the reference).
fn is_safe_uint(v: &Value) -> bool {
    let Value::Number(n) = v else {
        return false;
    };
    if let Some(u) = n.as_u64() {
        return u <= MAX_SAFE_INTEGER;
    }
    if n.as_i64().is_some() {
        return false;
    }
    matches!(n.as_f64(), Some(f) if f == 0.0 && f.is_sign_negative())
}

fn is_id_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')
}

/// DID syntax: "did:", a lowercase method name, ":", and a method-specific id
/// of letters, digits, ".", "-", "_", "%XX" and ":" (not ending in ":").
pub fn is_did_syntax(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("did:") else {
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
            b':' => i += 1,
            b'%' => {
                if i + 2 >= b.len()
                    || !b[i + 1].is_ascii_hexdigit()
                    || !b[i + 2].is_ascii_hexdigit()
                {
                    return false;
                }
                i += 3;
            }
            c if is_id_char(c) => i += 1,
            _ => return false,
        }
    }
    true
}

/// A canary commitment or reveal: "u" and 43 base64url characters in their
/// one canonical spelling (32 bytes).
/// Whether `v` is a session key: an Ed25519 public key as a Multikey.
pub fn is_session_key(v: &Value) -> bool {
    crate::nesting::deep_guard!(false; v);
    v.as_str()
        .filter(|s| s.starts_with("z6Mk") && s.len() <= 64)
        .and_then(|s| crate::multikey::decode(s).ok())
        .is_some_and(|k| k.algorithm == "Ed25519")
}

pub fn is_canary_value(v: &Value) -> bool {
    let Some(s) = v.as_str() else {
        return false;
    };
    let Some(body) = s.strip_prefix('u') else {
        return false;
    };
    if body.len() != 43
        || !body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return false;
    }
    match URL_SAFE_NO_PAD.decode(body) {
        Ok(raw) => raw.len() == 32 && URL_SAFE_NO_PAD.encode(&raw) == body,
        Err(_) => false,
    }
}

fn audience_ok(v: &Value) -> bool {
    let items: Vec<&Value> = match v {
        Value::String(_) => vec![v],
        Value::Array(a) => a.iter().collect(),
        _ => return false,
    };
    (1..=MAX_AUDIENCE).contains(&items.len())
        && items.iter().all(|i| {
            i.as_str()
                .is_some_and(|s| !s.is_empty() && s.chars().count() <= MAX_DID_LENGTH)
        })
}

fn is_authority_digest(s: &str) -> bool {
    s.len() == 47
        && s.starts_with("uEi")
        && s.bytes()
            .skip(3)
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// Why a heartbeat request (its signed body, sidecars left out) is not well
/// formed, or None: the reference's wire-format rules (§11.3), in its order.
pub fn heartbeat_request_problem(d: &Value) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); d);
    let Some(d) = d.as_object() else {
        return Some("heartbeat request must be a dict".into());
    };
    if d.get("version").and_then(Value::as_str) != Some(HEARTBEAT_PROTOCOL_VERSION) {
        return Some(format!("version must be '{HEARTBEAT_PROTOCOL_VERSION}'"));
    }
    if d.get("type").and_then(Value::as_str) != Some(HEARTBEAT_REQUEST_TYPE) {
        return Some(format!("type must be '{HEARTBEAT_REQUEST_TYPE}'"));
    }
    for required in [
        "subject_did",
        "session_id",
        "interval_index",
        "issued_at",
        "actionMerkleRoot",
        "canaryCommitment",
        "behavioralDigest",
    ] {
        if !d.contains_key(required) {
            return Some(format!("{required} is required"));
        }
    }
    for (name, limit) in [
        ("subject_did", MAX_DID_LENGTH),
        ("session_id", MAX_SESSION_ID_LENGTH),
    ] {
        match d[name].as_str() {
            Some(s) if !s.is_empty() => {
                if s.chars().count() > limit {
                    return Some(format!("{name} is longer than {limit} characters"));
                }
            }
            _ => return Some(format!("{name} must be a non-empty string")),
        }
    }
    if !is_did_syntax(d["subject_did"].as_str().unwrap_or_default()) {
        return Some("subject_did must be a DID".into());
    }
    if !is_safe_uint(&d["interval_index"]) {
        return Some("interval_index must be a whole number from 0 to 2^53 - 1".into());
    }
    if d.get("authorityEpoch").is_some_and(|e| !is_safe_uint(e)) {
        return Some("authorityEpoch must be a whole number from 0 to 2^53 - 1".into());
    }
    if d["actionMerkleRoot"]
        .as_str()
        .is_none_or(|s| s.chars().count() > MAX_MERKLE_ROOT_LENGTH)
    {
        return Some("actionMerkleRoot must be a multibase string".into());
    }
    if !is_canary_value(&d["canaryCommitment"]) {
        return Some("canaryCommitment must be a canary value".into());
    }
    if d.get("canaryReveal").is_some_and(|v| !is_canary_value(v)) {
        return Some("canaryReveal must be a canary value".into());
    }
    if let Some(earlier) = d.get("canaryEarlierReveals") {
        match earlier.as_array() {
            Some(list) if (1..=MAX_EARLIER_REVEALS).contains(&list.len()) => {
                if !list.iter().all(is_canary_value) {
                    return Some("canaryEarlierReveals item must be a canary value".into());
                }
            }
            _ => {
                return Some(format!(
                "canaryEarlierReveals must be a list of 1 to {MAX_EARLIER_REVEALS} canary values"
            ))
            }
        }
    }
    for name in ["restartCommitment", "predecessorReveal"] {
        if d.get(name).is_some_and(|v| !is_canary_value(v)) {
            return Some(format!("{name} must be a canary value"));
        }
    }
    if d.get("sessionKey").is_some_and(|k| !is_session_key(k)) {
        return Some("sessionKey must be an Ed25519 Multikey".into());
    }
    if let Some(key) = d.get("sessionMldsaKey") {
        if !d.contains_key("sessionKey") {
            return Some("sessionMldsaKey comes beside a sessionKey".into());
        }
        if !is_session_mldsa_key(key) {
            return Some("sessionMldsaKey must be an ML-DSA Multikey".into());
        }
    }
    if d.get("sessionEnd").is_some_and(|v| v != &Value::Bool(true)) {
        return Some("sessionEnd must be true".into());
    }
    let Some(digest) = d["behavioralDigest"].as_object() else {
        return Some("behavioralDigest must be an object".into());
    };
    for counter in ["apiCalls", "tokensConsumed"] {
        if digest.get(counter).is_some_and(|v| !is_safe_uint(v)) {
            return Some(format!(
                "behavioralDigest.{counter} must be a whole number from 0 to 2^53 - 1"
            ));
        }
    }
    if d.get("audience").is_some_and(|a| !audience_ok(a)) {
        return Some(format!(
            "audience must be a vitals service DID or a list of 1 to {MAX_AUDIENCE} of them"
        ));
    }
    if let Some(hashes) = d.get("actionLeafHashes") {
        if !hashes
            .as_array()
            .is_some_and(|l| l.iter().all(Value::is_string))
        {
            return Some("actionLeafHashes must be a list of multibase strings".into());
        }
    }
    let proof_ok = |p: &Value| match p {
        Value::Array(set) => set.len() == 2 && set.iter().all(Value::is_object),
        one => one.is_object(),
    };
    if d.get("proof").is_some_and(|p| !proof_ok(p)) {
        return Some("proof must be an object, or a list of two".into());
    }
    if let Some(v) = d.get("authorityStateDigest") {
        if !v.as_str().is_some_and(is_authority_digest) {
            return Some("authorityStateDigest must be a multibase SHA-256 digest".into());
        }
    }
    if let Some(p) = d.get("predecessor") {
        if let Some(problem) = predecessor_problem(p) {
            return Some(problem);
        }
    }
    let issued = d["issued_at"].as_str().unwrap_or_default();
    if crate::time::parse_protocol_time_ns(issued).is_err() {
        return Some("issued_at must be an ISO-8601 UTC timestamp".into());
    }
    None
}

/// Whether `value` is a session's ML-DSA public key: a "u" Multikey.
pub(crate) fn is_session_mldsa_key(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|t| t.starts_with('u') && t.len() <= 4096)
        && crate::decision::mldsa_key_from_json(value).is_some()
}

/// [`verify_equivocation_proof_with`] for both signatures and no ML-DSA key:
/// it never holds, and says what is missing.
pub fn verify_equivocation_proof(proof: &Value, public_key: &[u8]) -> EquivocationVerdict {
    crate::nesting::deep_guard!(EquivocationVerdict { valid: false, reason: crate::nesting::TOO_DEEP.into() }; proof);
    verify_equivocation_proof_with(proof, public_key, SecondProof::Required.with_key(None))
}

/// Check an equivocation proof against the agent's raw Ed25519 public key,
/// and its ML-DSA key as `rule` asks.
///
/// It holds when both heartbeats are well-formed heartbeats of `agent`, both
/// are signed by `public_key` for assertionMethod (a verification method of
/// the agent's DID), both are openings naming the same predecessor, and their
/// session ids differ. Two heartbeats of one session never prove anything.
///
/// Reasons, in the order they are checked: `proof_malformed:type`,
/// `proof_malformed:agent`, `proof_malformed:two heartbeats are needed`,
/// `proof_key_unusable`, then for each heartbeat `proof_malformed:heartbeat`,
/// `proof_subject_mismatch`, `proof_signature_invalid`,
/// (or `post_quantum_required`, `mldsa_key_missing`),
/// `proof_not_an_opening`, then `proof_predecessors_differ`,
/// `proof_same_session`, `proof_genesis_openings` (two openings that both
/// name "genesis" are what an honest agent sends when it starts again
/// without its lineage file); `equivocation_proven` when it holds.
pub fn verify_equivocation_proof_with(
    proof: &Value,
    public_key: &[u8],
    rule: ProofRule<'_>,
) -> EquivocationVerdict {
    crate::nesting::deep_guard!(EquivocationVerdict { valid: false, reason: crate::nesting::TOO_DEEP.into() }; proof);
    let Some(p) = proof
        .as_object()
        .filter(|p| p.get("type").and_then(Value::as_str) == Some(EQUIVOCATION_TYPE))
    else {
        return no("proof_malformed:type");
    };
    let Some(agent) = p
        .get("agent")
        .and_then(Value::as_str)
        .filter(|a| !a.is_empty())
    else {
        return no("proof_malformed:agent");
    };
    let Some(beats) = p
        .get("heartbeats")
        .and_then(Value::as_array)
        .filter(|b| b.len() == 2)
    else {
        return no("proof_malformed:two heartbeats are needed");
    };
    let Some(key) = <&[u8; 32]>::try_from(public_key)
        .ok()
        .filter(|k| crate::keys::strict_verifying_key(&k[..]).is_ok())
    else {
        return no("proof_key_unusable");
    };
    let mut openings: Vec<(String, String)> = Vec::with_capacity(2);
    for beat in beats {
        let Some(beat) = beat.as_object() else {
            return no("proof_malformed:heartbeat");
        };
        let signed = Value::Object(strip_sidecars(beat));
        if heartbeat_request_problem(&signed).is_some() {
            return no("proof_malformed:heartbeat");
        }
        if signed["subject_did"].as_str() != Some(agent) {
            return no("proof_subject_mismatch");
        }
        if let Some(sig) = signed.get("proof").and_then(Value::as_object) {
            let method_ok = sig
                .get("verificationMethod")
                .and_then(Value::as_str)
                .is_some_and(|m| crate::verification_method::ed25519_method_names(m, agent));
            if !method_ok
                || sig.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod")
            {
                return no("proof_signature_invalid");
            }
        }
        if let Some(problem) = signature_problem(&signed, agent, key, rule) {
            return no(problem.reason("proof_signature_invalid"));
        }
        let Some(pred) = signed.get("predecessor") else {
            return no("proof_not_an_opening");
        };
        openings.push((
            predecessor_key(pred),
            signed["session_id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        ));
    }
    if openings[0].0 != openings[1].0 {
        return no("proof_predecessors_differ");
    }
    if openings[0].1 == openings[1].1 {
        return no("proof_same_session");
    }
    if openings[0].0 == GENESIS {
        // Two "genesis" openings are what an honest agent sends when it
        // starts again without its lineage file: no proof of a second key.
        return no("proof_genesis_openings");
    }
    EquivocationVerdict {
        valid: true,
        reason: EQUIVOCATION_PROVEN.to_string(),
    }
}

/// An agent key given as text, for the bindings: a `did:key` DID (its key is
/// read from it) or the raw 32-byte Ed25519 key in base64. None when it is
/// neither.
pub fn public_key_from_text(key: &str) -> Option<Vec<u8>> {
    if key.starts_with("did:key:") {
        return crate::authority_state::did_key_ed25519(key);
    }
    use base64::engine::general_purpose::STANDARD;
    STANDARD.decode(key).ok().filter(|k| k.len() == 32)
}

/// [`verify_equivocation_proof_with`] with the Ed25519 key as text
/// ([`public_key_from_text`]).
pub fn verify_equivocation_proof_text_key_with(
    proof: &Value,
    public_key: &str,
    rule: ProofRule<'_>,
) -> EquivocationVerdict {
    crate::nesting::deep_guard!(EquivocationVerdict { valid: false, reason: crate::nesting::TOO_DEEP.into() }; proof);
    let key = public_key_from_text(public_key).unwrap_or_default();
    verify_equivocation_proof_with(proof, &key, rule)
}

/// [`verify_equivocation_proof`] with the key as text
/// ([`public_key_from_text`]): a key that is neither is `proof_key_unusable`,
/// after the proof's own shape is checked, as the reference orders it.
pub fn verify_equivocation_proof_text_key(proof: &Value, public_key: &str) -> EquivocationVerdict {
    crate::nesting::deep_guard!(EquivocationVerdict { valid: false, reason: crate::nesting::TOO_DEEP.into() }; proof);
    let key = public_key_from_text(public_key).unwrap_or_default();
    verify_equivocation_proof(proof, &key)
}

/// The verdict as JSON: {valid, reason}.
impl EquivocationVerdict {
    pub fn to_json(&self) -> Value {
        serde_json::json!({"valid": self.valid, "reason": self.reason})
    }
}

/// The first of `proofs` that holds for `did` under `public_key`, or None.
/// Proofs for other DIDs are skipped first; at most
/// [`MAX_PROOFS_CHECKED`] proofs that name `did` are checked, wherever they
/// sit in the list. A verifier that holds such a proof for a caller, or for
/// a DID in the caller's delegation chain, refuses the call
/// (`agent_equivocated`). It is evidence against an agent, so the Ed25519
/// signatures are enough: a second one that is missing or cannot be checked
/// never lets a copied key through.
pub fn proof_applies_to<'a>(
    proofs: &'a [Value],
    did: &str,
    public_key: &[u8],
) -> Option<&'a Value> {
    crate::nesting::deep_guard!(None; proofs);
    proofs
        .iter()
        .filter(|proof| proof.get("agent").and_then(Value::as_str) == Some(did))
        .take(MAX_PROOFS_CHECKED)
        .find(|proof| {
            let rule = SecondProof::Skipped.with_key(None);
            verify_equivocation_proof_with(proof, public_key, rule).valid
        })
}

/// The lineage rules a binding calls, as one JSON request: `{"fn", ...arguments}`
/// to `{"ok": result}`.
///
/// - `predecessorProblem` (`value`): why a `predecessor` is malformed, or null;
/// - `predecessorKey` (`value`): `"genesis"` or `"session:<id>"`;
/// - `heartbeatRequestProblem` (`value`): why a heartbeat request is
///   malformed, or null;
/// - `isDidSyntax` (`value`), `isCanaryValue` (`value`): true or false;
/// - `stripSidecars` (`heartbeat`): the heartbeat without the fields that
///   ride beside its signed body;
/// - `verifyEquivocationProof` (`proof`, `publicKey`: a did:key DID or the raw
///   key in base64, `mldsaPublicKey`? ("u" Multikey), `requirePostQuantum`?
///   (true)): `{valid, reason}`;
/// - `proofAppliesTo` (`proofs`, `did`, `publicKey`): the index of the first
///   proof that holds for `did`, or -1.
pub fn rules_json(request: &Value) -> crate::error::Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    use serde_json::json;
    let arg = |name: &str| request.get(name).unwrap_or(&Value::Null);
    let text = |name: &str| arg(name).as_str().unwrap_or("").to_string();
    let name = request.get("fn").and_then(Value::as_str).unwrap_or("");
    let ok = match name {
        "predecessorProblem" => json!(predecessor_problem(arg("value"))),
        "predecessorKey" => json!(predecessor_key(arg("value"))),
        "heartbeatRequestProblem" => json!(heartbeat_request_problem(arg("value"))),
        "isDidSyntax" => json!(arg("value").as_str().is_some_and(is_did_syntax)),
        "isCanaryValue" => json!(is_canary_value(arg("value"))),
        "stripSidecars" => match arg("heartbeat").as_object() {
            Some(m) => Value::Object(strip_sidecars(m)),
            None => arg("heartbeat").clone(),
        },
        "verifyEquivocationProof" => {
            let mldsa = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
            let second = SecondProof::from_json(request.get("requirePostQuantum"))?;
            let rule = second.with_key(mldsa.as_deref());
            verify_equivocation_proof_text_key_with(arg("proof"), &text("publicKey"), rule)
                .to_json()
        }
        "proofAppliesTo" => {
            let items: Vec<Value> = match arg("proofs") {
                Value::Array(a) => a.clone(),
                Value::Null => Vec::new(),
                other => vec![other.clone()],
            };
            let key = public_key_from_text(&text("publicKey")).unwrap_or_default();
            let found = proof_applies_to(&items, &text("did"), &key);
            json!(found
                .and_then(|p| items.iter().position(|q| core::ptr::eq(q, p)))
                .map_or(-1, |i| i as i64))
        }
        other => {
            return Err(crate::error::CoreError::Json(format!(
                "unknown lineage rule {:?}",
                other.chars().take(40).collect::<String>()
            )))
        }
    };
    Ok(json!({ "ok": ok }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_json_answers_every_rule_a_binding_calls() {
        use serde_json::json;
        let ok = |req: Value| rules_json(&req).unwrap()["ok"].clone();
        assert_eq!(
            ok(json!({"fn": "predecessorProblem", "value": "genesis"})),
            Value::Null
        );
        assert!(ok(json!({"fn": "predecessorProblem", "value": {"session": ""}})).is_string());
        assert_eq!(
            ok(json!({"fn": "predecessorKey", "value": {"session": "s1"}})),
            json!("session:s1")
        );
        assert_eq!(
            ok(json!({"fn": "isDidSyntax", "value": "did:web:example.com"})),
            json!(true)
        );
        assert_eq!(ok(json!({"fn": "isDidSyntax", "value": 7})), json!(false));
        assert_eq!(
            ok(json!({"fn": "isCanaryValue", "value": "nope"})),
            json!(false)
        );
        assert!(ok(json!({"fn": "heartbeatRequestProblem", "value": {}})).is_string());
        let stripped = ok(
            json!({"fn": "stripSidecars", "heartbeat": {"a": 1, "lineage": {}, "authorityState": "x"}}),
        );
        assert_eq!(stripped, json!({"a": 1}));
        let verdict =
            ok(json!({"fn": "verifyEquivocationProof", "proof": {"type": "x"}, "publicKey": ""}));
        assert_eq!(verdict["reason"], json!("proof_malformed:type"));
        assert_eq!(
            ok(json!({"fn": "proofAppliesTo", "proofs": [], "did": "did:key:z", "publicKey": ""})),
            json!(-1)
        );
        assert!(rules_json(&json!({"fn": "nope"})).is_err());
    }

    #[test]
    fn did_syntax_follows_the_reference() {
        for ok in [
            "did:key:z6Mk",
            "did:web:example.com",
            "did:web:example.com%3A8443:a:b",
            "did:a1:x",
            "did:web::x",
        ] {
            assert!(is_did_syntax(ok), "{ok}");
        }
        for bad in [
            "did:Web:x",
            "did:web:",
            "did:web:x:",
            "did::x",
            "did:web",
            "dad:web:x",
            "did:web:a%2",
            "did:web:a%zz",
            "did:web:a b",
            "did:web:é",
        ] {
            assert!(!is_did_syntax(bad), "{bad}");
        }
    }

    #[test]
    fn canary_values_are_canonical() {
        let ok = format!("u{}", "A".repeat(43));
        assert!(is_canary_value(&Value::String(ok)));
        // The last character carries two unused bits: they must be zero.
        assert!(!is_canary_value(&Value::String(format!(
            "u{}B",
            "A".repeat(42)
        ))));
        assert!(!is_canary_value(&Value::String(format!(
            "u{}",
            "A".repeat(42)
        ))));
        assert!(!is_canary_value(&Value::String(format!(
            "z{}",
            "A".repeat(43)
        ))));
        assert!(!is_canary_value(&serde_json::json!(5)));
    }

    #[test]
    fn predecessor_shapes() {
        use serde_json::json;
        assert!(predecessor_problem(&json!("genesis")).is_none());
        assert!(predecessor_problem(&json!({"session": "s"})).is_none());
        assert!(predecessor_problem(&json!({"session": ""})).is_some());
        assert!(predecessor_problem(&json!({"session": "s", "x": 1})).is_some());
        assert!(predecessor_problem(&json!(null)).is_some());
        assert!(predecessor_problem(&json!({"session": "s".repeat(257)})).is_some());
        assert_eq!(predecessor_key(&json!("genesis")), "genesis");
        assert_eq!(predecessor_key(&json!({"session": "s"})), "session:s");
    }
}
