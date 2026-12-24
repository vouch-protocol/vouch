//! The shape and the size of a heartbeat, its digests, and its signature
//! under the agent's key.
//!
//! A heartbeat is one JSON object (Specification 11.3). Its signed body is
//! everything but two members that ride beside it: `authorityState` and
//! `lineage`. Here are the parts the agent's side and the validator's side
//! share: whether a heartbeat is well formed and small enough, the digest of
//! what it reports, the short text kept of it as evidence, the action root,
//! and its signature under the agent's own key.
//!
//! This follows `vouch/heartbeat/session.py` and `validator.py` (the
//! reference). Nothing here reads a file, the clock or the network.

// The agent's and the validator's rules call these.
#![allow(dead_code)]

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::lineage::{self, strip_sidecars};
use crate::{merkle, proof_json};

/// The largest heartbeat a validator reads, in bytes.
pub const MAX_HEARTBEAT_BYTES: usize = 1024 * 1024;
/// The most actions one heartbeat reports. The rest wait for the next one.
pub const MAX_ACTIONS_PER_HEARTBEAT: usize = 10_000;
/// How many heartbeats a broken chain keeps as evidence.
pub const MAX_EVIDENCE_ITEMS: usize = 2;
/// The longest heartbeat kept as evidence, as JCS text in bytes.
pub const MAX_EVIDENCE_BYTES: usize = 4096;
/// How many earlier openings a new session links to.
pub const MAX_LINEAGE_LINKS: usize = 4;
/// The largest AuthorityState, as JCS text in bytes.
pub const MAX_AUTHORITY_STATE_BYTES: usize = 8192;
/// How deeply [`fits`] lets a value nest.
pub const FITS_DEPTH: usize = 8;

/// The refusal reasons of a heartbeat that is not well formed.
pub const SCHEMA_INVALID: &str = "schema_invalid";
pub const CANARY_CHAIN_ERROR: &str = "canary_chain_error";
/// The refusal reasons of a signature.
pub const SIGNATURE_MISSING: &str = "signature_missing";
pub const SIGNATURE_INVALID: &str = "signature_invalid";
pub const SIGNATURE_KEY_UNRESOLVED: &str = "signature_key_unresolved";
/// The refusals of a heartbeat text that cannot be read.
pub const BODY_TOO_LARGE: &str = "body_too_large";
pub const BODY_NOT_JSON: &str = "body_not_json";
pub const BODY_NOT_OBJECT: &str = "body_not_object";

/// Why a heartbeat is not well formed. A canary value that is not one has
/// its own reason, as in the reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShapeProblem {
    Schema(String),
    Canary(String),
}

impl ShapeProblem {
    /// The refusal reason: `schema_invalid:<why>` or `canary_chain_error:<why>`.
    pub fn reason(&self) -> String {
        match self {
            ShapeProblem::Schema(why) => format!("{SCHEMA_INVALID}:{why}"),
            ShapeProblem::Canary(why) => format!("{CANARY_CHAIN_ERROR}:{why}"),
        }
    }

    fn of(why: String) -> Self {
        // A canary value of the wrong form. A missing one is a schema problem.
        if why.starts_with("canary") && why.contains("canary value") {
            ShapeProblem::Canary(why)
        } else {
            ShapeProblem::Schema(why)
        }
    }
}

fn refuse(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The refusal of a heartbeat text that writes zero as a negative decimal.
pub const NEGATIVE_DECIMAL_ZERO: &str =
    "schema_invalid:a number writes zero as a negative decimal, such as -0.0";

/// A heartbeat as received: at most [`MAX_HEARTBEAT_BYTES`], JSON, and an
/// object. NaN and Infinity are not JSON. A name given twice in one object
/// keeps its last value, as the reference reads it.
///
/// A number such as `-0.0` is refused. Once read, it looks the same as the
/// whole number `-0`, and a count must be a whole number.
pub fn read_request(text: &str) -> core::result::Result<Map<String, Value>, &'static str> {
    if text.len() > MAX_HEARTBEAT_BYTES {
        return Err(BODY_TOO_LARGE);
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(_)) if writes_negative_decimal_zero(text) => Err(NEGATIVE_DECIMAL_ZERO),
        Ok(Value::Object(members)) => Ok(members),
        Ok(_) => Err(BODY_NOT_OBJECT),
        Err(_) => Err(BODY_NOT_JSON),
    }
}

/// True when JSON text holds a number that has a minus sign, a fraction or
/// an exponent, and the value zero, such as `-0.0` or `-1e-400`. Only for
/// text that reads as JSON.
fn writes_negative_decimal_zero(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut in_text = false;
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if in_text {
            match b {
                b'\\' => i += 1,
                b'"' => in_text = false,
                _ => {}
            }
        } else if b == b'"' {
            in_text = true;
        } else if b == b'-' {
            let start = i - 1;
            while i < bytes.len() && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                i += 1;
            }
            let number = &text[start..i];
            if number.contains(['.', 'e', 'E']) && number.parse::<f64>().is_ok_and(|f| f == 0.0) {
                return true;
            }
        }
    }
    false
}

/// True when a JSON value takes roughly at most `limit` bytes and nests at
/// most `depth` deep: each string its length in characters and 2, each other
/// scalar 8, each object 2 and each of its names its length and 4, each list
/// 2 and 1 for each item. It stops as soon as the budget runs out, so it
/// never walks a large value. This is the reference's `_fits`.
pub fn fits(value: &Value, limit: usize, depth: usize) -> bool {
    crate::nesting::deep_guard!(false; value);
    let mut budget = limit as i64;
    let mut pending: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((item, level)) = pending.pop() {
        if level > depth {
            return false;
        }
        match item {
            Value::String(s) => budget -= s.chars().count() as i64 + 2,
            Value::Null | Value::Bool(_) | Value::Number(_) => budget -= 8,
            Value::Object(members) => {
                budget -= 2;
                for (name, sub) in members {
                    budget -= name.chars().count() as i64 + 4;
                    if budget < 0 {
                        return false;
                    }
                    pending.push((sub, level + 1));
                }
            }
            Value::Array(items) => {
                budget -= 2;
                for sub in items {
                    budget -= 1;
                    if budget < 0 {
                        return false;
                    }
                    pending.push((sub, level + 1));
                }
            }
        }
        if budget < 0 {
            return false;
        }
    }
    true
}

/// Why the `authorityState` beside a heartbeat is not usable, or None.
fn authority_state_problem(d: &Map<String, Value>) -> Option<String> {
    let state = d.get("authorityState")?;
    (!(state.is_object() && fits(state, 2 * MAX_AUTHORITY_STATE_BYTES, FITS_DEPTH)))
        .then(|| "authorityState must be an object of at most 8 KiB".into())
}

/// Why the `lineage` beside a heartbeat is not usable, or None.
fn lineage_links_problem(d: &Map<String, Value>) -> Option<String> {
    let links = d.get("lineage")?;
    let most = MAX_LINEAGE_LINKS + 1;
    let Some(links) = links.as_array().filter(|l| (1..=most).contains(&l.len())) else {
        return Some(format!(
            "lineage must be a list of 1 to {most} signed openings"
        ));
    };
    let small = |link: &Value| link.is_object() && fits(link, 2 * MAX_EVIDENCE_BYTES, FITS_DEPTH);
    (!links.iter().all(small))
        .then(|| "lineage items must be signed openings of at most 4 KiB".into())
}

/// Why a heartbeat request, as received, is not well formed, or None.
///
/// The signed body follows the core's wire rules
/// ([`lineage::heartbeat_request_problem`]). The two members beside it are
/// checked where the reference checks them: `authorityState` after
/// `authorityStateDigest`, and `lineage` after `predecessor`. So the first
/// problem found is the reference's first problem. A bad canary value is a
/// [`ShapeProblem::Canary`]. The words can differ from the reference's: only
/// the reason before the `:` is the same in every language.
pub fn shape_problem(request: &Value) -> Option<ShapeProblem> {
    crate::nesting::deep_guard!(Some(ShapeProblem::Schema(crate::nesting::TOO_DEEP.into())); request);
    let Some(d) = request.as_object() else {
        return Some(ShapeProblem::Schema(
            "heartbeat request must be a dict".into(),
        ));
    };
    let found = lineage::heartbeat_request_problem(&Value::Object(strip_sidecars(d)));
    let about_predecessor = |why: &str| {
        d.get("predecessor")
            .and_then(lineage::predecessor_problem)
            .is_some_and(|p| p == why)
    };
    // The time is read last of all; "issued_at is required" comes early.
    let checked_later = |why: &str| why.starts_with("issued_at must be") || about_predecessor(why);
    match found {
        Some(why) if !checked_later(&why) => return Some(ShapeProblem::of(why)),
        _ => {}
    }
    if let Some(why) = authority_state_problem(d) {
        return Some(ShapeProblem::Schema(why));
    }
    if let Some(why) = found.as_deref().filter(|why| about_predecessor(why)) {
        return Some(ShapeProblem::Schema(why.to_string()));
    }
    if let Some(why) = lineage_links_problem(d) {
        return Some(ShapeProblem::Schema(why));
    }
    found.map(ShapeProblem::of)
}

/// A whole number of a well formed heartbeat (`-0` is 0).
fn whole(value: Option<&Value>) -> Option<u64> {
    let n = value?.as_number()?;
    n.as_u64().or_else(|| (n.as_f64() == Some(0.0)).then_some(0))
}

/// Why a well formed heartbeat does not fit its place in its session, or
/// None: a session's first heartbeat has nothing to reveal, and only that
/// one names the session it follows. The validator asks this after
/// [`shape_problem`]. (A proof of a copied key does not: it checks openings
/// on their own.)
pub fn first_heartbeat_problem(d: &Map<String, Value>) -> Option<&'static str> {
    crate::nesting::deep_guard!(None; d);
    if whole(d.get("interval_index")) == Some(0) {
        if d.contains_key("canaryReveal") || d.contains_key("canaryEarlierReveals") {
            return Some("a session's first heartbeat has no canary reveal");
        }
    } else if d.contains_key("predecessor") {
        return Some("only a session's first heartbeat names a predecessor");
    }
    None
}

/// The refusals of an action root.
pub const ACTION_LEAF_HASHES_MISSING: &str = "action_leaf_hashes_missing";
pub const ACTION_LEAF_HASHES_INVALID: &str = "action_leaf_hashes_invalid";
pub const ACTION_MERKLE_ROOT_MISMATCH: &str = "action_merkle_root_mismatch";

/// The root of an action tree over its leaf hashes, as `actionMerkleRoot`
/// carries it. Each leaf hash must be "u" and 43 base64url letters in its one
/// spelling; else None. No leaves give the hash of an empty leaf.
pub fn action_root(leaf_hashes: &[&str]) -> Option<String> {
    let hashes: Option<Vec<_>> = leaf_hashes.iter().map(|h| merkle::decode_hash(h)).collect();
    Some(merkle::encode_multibase(&merkle::action_root_from_leaf_hashes(&hashes?)))
}

/// Why a well formed heartbeat's `actionMerkleRoot` is not the root over its
/// `actionLeafHashes`, or None. A heartbeat without leaf hashes is refused
/// when `require_leaf_hashes` is set. Without the setting it passes, because
/// its root cannot be checked. Ask [`shape_problem`] first.
pub fn action_root_problem(d: &Map<String, Value>, require_leaf_hashes: bool) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(ACTION_LEAF_HASHES_INVALID); d);
    let Some(hashes) = d.get("actionLeafHashes") else {
        return require_leaf_hashes.then_some(ACTION_LEAF_HASHES_MISSING);
    };
    let texts: Option<Vec<&str>> = hashes
        .as_array()
        .and_then(|list| list.iter().map(Value::as_str).collect());
    let Some(expected) = texts.as_deref().and_then(action_root) else {
        return Some(ACTION_LEAF_HASHES_INVALID);
    };
    (d.get("actionMerkleRoot").and_then(Value::as_str) != Some(expected.as_str()))
        .then_some(ACTION_MERKLE_ROOT_MISMATCH)
}

/// The members of a well formed heartbeat that its content digest covers, as
/// the reference rebuilds them: its signed body without `issued_at`, with
/// only the members the protocol names (others are left out), and without
/// `audience` unless asked for.
fn content_members(d: &Map<String, Value>, include_audience: bool) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("version".into(), lineage::HEARTBEAT_PROTOCOL_VERSION.into());
    out.insert("type".into(), lineage::HEARTBEAT_REQUEST_TYPE.into());
    for name in ["subject_did", "session_id"] {
        out.insert(name.into(), d.get(name).cloned().unwrap_or(Value::Null));
    }
    out.insert(
        "interval_index".into(),
        whole(d.get("interval_index")).map_or(Value::Null, Value::from),
    );
    for name in ["actionMerkleRoot", "canaryCommitment", "behavioralDigest"] {
        out.insert(name.into(), d.get(name).cloned().unwrap_or(Value::Null));
    }
    for name in ["canaryReveal", "canaryEarlierReveals"] {
        if let Some(v) = d.get(name) {
            out.insert(name.into(), v.clone());
        }
    }
    if d.contains_key("authorityEpoch") {
        out.insert(
            "authorityEpoch".into(),
            whole(d.get("authorityEpoch")).map_or(Value::Null, Value::from),
        );
    }
    for name in ["actionLeafHashes", "audience", "authorityStateDigest", "predecessor"] {
        if name == "audience" && !include_audience {
            continue;
        }
        if let Some(v) = d.get(name) {
            out.insert(name.into(), v.clone());
        }
    }
    out
}

/// A digest of everything a well formed heartbeat reports except when it
/// was sent (`issued_at`) and its proof: two sends of one heartbeat have the
/// same digest. Without the audience, a resend signed again without it has
/// the digest of the first send. Lowercase hex of SHA-256 over JCS. Ask
/// [`shape_problem`] first.
pub fn content_digest(d: &Map<String, Value>, include_audience: bool) -> String {
    crate::nesting::deep_guard!(String::new(); d);
    let body = Value::Object(content_members(d, include_audience));
    Sha256::digest(crate::jcs::canonicalize(&body))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A heartbeat as it arrived (its sidecars left out) as JCS text, when that
/// is at most [`MAX_EVIDENCE_BYTES`] long; else None. A validator keeps it as
/// evidence of a broken chain.
pub fn evidence_text(request: &Value) -> Option<String> {
    crate::nesting::deep_guard!(None; request);
    let signed = Value::Object(strip_sidecars(request.as_object()?));
    if !fits(&signed, 2 * MAX_EVIDENCE_BYTES, FITS_DEPTH) {
        return None;
    }
    let text = crate::jcs::canonicalize(&signed);
    if text.len() > MAX_EVIDENCE_BYTES {
        return None;
    }
    String::from_utf8(text).ok()
}

/// The heartbeats a broken session keeps as evidence, read back: the first
/// [`MAX_EVIDENCE_ITEMS`] texts that are JSON objects of at most
/// [`MAX_EVIDENCE_BYTES`] characters. Anything else is passed over.
pub fn read_evidence(texts: &Value) -> Vec<Value> {
    crate::nesting::deep_guard!(Vec::new(); texts);
    let Some(texts) = texts.as_array() else {
        return Vec::new();
    };
    texts
        .iter()
        .take(MAX_EVIDENCE_ITEMS)
        .filter_map(Value::as_str)
        .filter(|t| t.chars().count() <= MAX_EVIDENCE_BYTES)
        .filter_map(|t| serde_json::from_str::<Value>(t).ok())
        .filter(Value::is_object)
        .collect()
}

/// Why a heartbeat's proof cannot be its agent's, found before any key is
/// looked for, or None: there is no proof (`signature_missing`), or it is not
/// for `assertionMethod`, or its `verificationMethod` is not one of the
/// published names of `subject_did`'s key (`signature_invalid`). For a
/// did:key agent the names are `<did>#<key>` and `<did>#key-1`.
pub fn signature_precheck(d: &Map<String, Value>, subject_did: &str) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(SIGNATURE_INVALID); d);
    let Some(proof) = d.get("proof").and_then(Value::as_object) else {
        return Some(SIGNATURE_MISSING);
    };
    // The rule reads only these two members, and only when they are text.
    let named: Map<String, Value> = ["cryptosuite", "verificationMethod"]
        .into_iter()
        .filter_map(|k| {
            proof
                .get(k)
                .filter(|v| v.is_string())
                .map(|v| (k.to_string(), v.clone()))
        })
        .collect();
    let purpose_ok = proof.get("proofPurpose").and_then(Value::as_str) == Some("assertionMethod");
    if !purpose_ok || !crate::verification_method::proof_method_names(&named, subject_did) {
        return Some(SIGNATURE_INVALID);
    }
    None
}

/// The Ed25519 key a `did:key` DID carries, when the strict Ed25519 rules
/// take it; else None (any other DID, or a key they refuse).
pub fn did_key_public_key(did: &str) -> Option<Vec<u8>> {
    if !did.starts_with("did:key:") {
        return None;
    }
    crate::authority_state::did_key_ed25519(did)
        .filter(|key| proof_json::ed25519_public_key_problem(key).is_none())
}

/// Whether a heartbeat's eddsa-jcs-2022 proof verifies under `public_key`.
/// The sidecars are not part of what is signed. A malformed proof, a key or
/// a signature the strict rules refuse: no.
pub fn signature_verifies(d: &Map<String, Value>, public_key: &[u8]) -> bool {
    crate::nesting::deep_guard!(false; d);
    let signed = Value::Object(strip_sidecars(d));
    matches!(proof_json::verify_eddsa(&signed, public_key), Ok(true))
}

/// Why a heartbeat's signature does not show that its agent sent it, or
/// None. `key` is the agent's key, None when it could not be found. The
/// order is the reference's: [`signature_precheck`], then the key, then the
/// signature itself.
pub fn signature_problem(
    d: &Map<String, Value>,
    subject_did: &str,
    key: Option<&[u8]>,
) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(SIGNATURE_INVALID); d);
    if let Some(reason) = signature_precheck(d, subject_did) {
        return Some(reason);
    }
    let Some(key) = key else {
        return Some(SIGNATURE_KEY_UNRESOLVED);
    };
    (!signature_verifies(d, key)).then_some(SIGNATURE_INVALID)
}

/// What the agent's key signs for a heartbeat `body` (its signed body, no
/// proof): the unsigned proof, and the 64 bytes to sign.
#[derive(Debug, Clone, PartialEq)]
pub struct ToSign {
    pub proof: Map<String, Value>,
    pub signing_input: [u8; 64],
}

/// The unsigned proof for `body` under `verification_method`, dated at the
/// body's `issued_at` in whole seconds, and the bytes to sign. The same proof
/// and bytes as the reference's `HeartbeatRequest.sign`.
pub fn prepare_signature(body: &Map<String, Value>, verification_method: &str) -> Result<ToSign> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    if body.contains_key("proof") || lineage::SIDECAR_FIELDS.iter().any(|f| body.contains_key(*f)) {
        return Err(refuse("the body to sign holds no proof, authorityState or lineage"));
    }
    let issued = body
        .get("issued_at")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse("the body to sign has no issued_at"))?;
    let seconds = crate::time::iso_to_epoch_seconds(issued)?;
    let mut proof = Map::new();
    proof.insert("type".into(), crate::data_integrity::PROOF_TYPE.into());
    proof.insert(
        "cryptosuite".into(),
        crate::data_integrity::CRYPTOSUITE_ID.into(),
    );
    proof.insert(
        "created".into(),
        crate::time::epoch_seconds_to_iso(seconds).into(),
    );
    proof.insert("verificationMethod".into(), verification_method.into());
    proof.insert("proofPurpose".into(), "assertionMethod".into());
    let document = Value::Object(body.clone());
    crate::data_integrity::add_document_context(&document, &mut proof);
    let signing_input = proof_json::hash_data(&document, &proof)?;
    Ok(ToSign {
        proof,
        signing_input,
    })
}

/// A signed heartbeat that is fit to send: it names its agent's key, and
/// its proof verifies under `public_key`, the agent's own key. So a signer
/// that used another key, or signed other bytes, is found before anything
/// is sent.
fn checked(signed: Map<String, Value>, public_key: &[u8]) -> Result<Map<String, Value>> {
    let subject = signed
        .get("subject_did")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if signature_precheck(&signed, subject).is_some() {
        return Err(refuse("the proof does not name the agent's key"));
    }
    if !signature_verifies(&signed, public_key) {
        return Err(refuse("the signature does not verify under the agent's key"));
    }
    Ok(signed)
}

/// `body` with the proof made from `signature`, the 64 bytes a signer gave
/// for [`prepare_signature`]'s signing input. The proof is made again from
/// the body here, so nothing the host held is trusted.
pub fn attach_signature(
    body: &Map<String, Value>,
    verification_method: &str,
    signature: &[u8],
    public_key: &[u8],
) -> Result<Map<String, Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    let prepared = prepare_signature(body, verification_method)?;
    let proof = proof_json::attach(&prepared.proof, signature)?;
    let mut signed = body.clone();
    signed.insert("proof".into(), proof);
    checked(signed, public_key)
}

/// A heartbeat a signer gave back whole: it must be `body` and a proof,
/// nothing more or less (compared in JCS form), and pass the same checks
/// as [`attach_signature`].
pub fn check_signed(
    signed: &Value,
    body: &Map<String, Value>,
    public_key: &[u8],
) -> Result<Map<String, Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); signed, body);
    let signed = signed
        .as_object()
        .ok_or_else(|| refuse("the signed heartbeat must be an object"))?;
    let mut rest = signed.clone();
    if rest.remove("proof").is_none() {
        return Err(refuse("the signed heartbeat has no proof"));
    }
    let same = crate::jcs::canonicalize(&Value::Object(rest))
        == crate::jcs::canonicalize(&Value::Object(body.clone()));
    if !same {
        return Err(refuse("the signer signed another heartbeat"));
    }
    checked(signed.clone(), public_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SEED: [u8; 32] = [7; 32];

    fn key() -> crate::keys::Ed25519KeyPair {
        crate::keys::Ed25519KeyPair::from_seed_slice(&SEED).unwrap()
    }

    fn did() -> String {
        let mk = crate::multikey::encode_ed25519_public(&key().public_key()).unwrap();
        format!("did:key:{mk}")
    }

    fn body() -> Map<String, Value> {
        let v = json!({
            "version": "1.0",
            "type": "heartbeat_request",
            "subject_did": did(),
            "session_id": "urn:uuid:00000000-0000-4000-8000-0000000000ab",
            "interval_index": 0,
            "issued_at": "2026-01-01T00:00:00Z",
            "actionMerkleRoot": "ubjQLnP-zepicpUTmu3gKLHiQHT-zNzh2hRGjBhevoB0",
            "canaryCommitment": "uUv5glHQ7_U-b5DIdmK3H4jwatiKwuoMOJx0e4cv9eFA",
            "behavioralDigest": {"apiCalls": 0, "tokensConsumed": 0,
                "resourcesAccessed": [], "intentDriftScore": 0.0},
            "actionLeafHashes": [],
            "audience": "did:web:validator.example.com",
            "predecessor": "genesis"
        });
        v.as_object().unwrap().clone()
    }

    fn signed() -> Map<String, Value> {
        let b = body();
        let method = crate::verification_method::ed25519_method(&did());
        let to_sign = prepare_signature(&b, &method).unwrap();
        let signature = key().sign(&to_sign.signing_input);
        attach_signature(&b, &method, &signature, &key().public_key()).unwrap()
    }

    #[test]
    fn a_signed_heartbeat_is_well_formed_and_verifies() {
        let s = signed();
        assert_eq!(shape_problem(&Value::Object(s.clone())), None);
        assert_eq!(first_heartbeat_problem(&s), None);
        let k = did_key_public_key(&did()).unwrap();
        assert_eq!(signature_problem(&s, &did(), Some(&k)), None);
        assert_eq!(
            signature_problem(&s, &did(), None),
            Some(SIGNATURE_KEY_UNRESOLVED)
        );
        assert_eq!(
            signature_problem(&s, &did(), Some(&[9; 32])),
            Some(SIGNATURE_INVALID)
        );
        // The sidecars ride outside what is signed.
        let mut with = s.clone();
        with.insert("lineage".into(), json!([{"a": 1}]));
        assert_eq!(signature_problem(&with, &did(), Some(&k)), None);
        // A changed body does not verify.
        let mut changed = s.clone();
        changed.insert("interval_index".into(), json!(1));
        assert_eq!(
            signature_problem(&changed, &did(), Some(&k)),
            Some(SIGNATURE_INVALID)
        );
    }

    #[test]
    fn only_the_published_names_of_the_key() {
        let mut s = signed();
        let proof = s.get_mut("proof").unwrap();
        proof["verificationMethod"] = json!(format!("{}#x", did()));
        assert_eq!(signature_precheck(&s, &did()), Some(SIGNATURE_INVALID));
        let mut s = signed();
        s.get_mut("proof").unwrap()["proofPurpose"] = json!("authentication");
        assert_eq!(signature_precheck(&s, &did()), Some(SIGNATURE_INVALID));
        let mut s = signed();
        s.remove("proof");
        assert_eq!(signature_precheck(&s, &did()), Some(SIGNATURE_MISSING));
    }

    #[test]
    fn a_signer_that_used_another_key_or_signed_other_bytes_is_found() {
        let b = body();
        let method = crate::verification_method::ed25519_method(&did());
        let to_sign = prepare_signature(&b, &method).unwrap();
        let other = crate::keys::Ed25519KeyPair::from_seed_slice(&[8; 32]).unwrap();
        let wrong = other.sign(&to_sign.signing_input);
        assert!(attach_signature(&b, &method, &wrong, &key().public_key()).is_err());
        let elsewhere = key().sign(b"something else");
        assert!(attach_signature(&b, &method, &elsewhere, &key().public_key()).is_err());
        assert!(attach_signature(&b, &method, &[0; 10], &key().public_key()).is_err());
        let not_ours = format!("{}#x", did());
        let s = key().sign(&prepare_signature(&b, &not_ours).unwrap().signing_input);
        assert!(attach_signature(&b, &not_ours, &s, &key().public_key()).is_err());
        // A whole signed heartbeat must be the body and a proof.
        let good = Value::Object(signed());
        assert!(check_signed(&good, &b, &key().public_key()).is_ok());
        let mut more = good.clone();
        more["x"] = json!(1);
        assert!(check_signed(&more, &b, &key().public_key()).is_err());
        let mut other_body = b.clone();
        other_body.insert("interval_index".into(), json!(1));
        assert!(check_signed(&good, &other_body, &key().public_key()).is_err());
        assert!(check_signed(&Value::Object(b.clone()), &b, &key().public_key()).is_err());
        // A proof already in the body is not signed over.
        assert!(prepare_signature(&signed(), &method).is_err());
    }

    #[test]
    fn the_sidecars_are_checked_in_the_reference_order() {
        let mut d = body();
        d.insert("authorityState".into(), json!("x"));
        d.insert("predecessor".into(), json!({"session": ""}));
        let p = shape_problem(&Value::Object(d.clone())).unwrap();
        assert_eq!(
            p,
            ShapeProblem::Schema("authorityState must be an object of at most 8 KiB".into())
        );
        d.remove("authorityState");
        d.insert("lineage".into(), json!([]));
        let p = shape_problem(&Value::Object(d.clone())).unwrap();
        assert!(matches!(p, ShapeProblem::Schema(ref w) if w.starts_with("predecessor")));
        d.insert("predecessor".into(), json!("genesis"));
        d.insert("issued_at".into(), json!("yesterday"));
        let p = shape_problem(&Value::Object(d.clone())).unwrap();
        assert_eq!(
            p,
            ShapeProblem::Schema("lineage must be a list of 1 to 5 signed openings".into())
        );
        d.insert("lineage".into(), json!([{"a": "x".repeat(9000)}]));
        assert_eq!(
            shape_problem(&Value::Object(d.clone())).unwrap().reason(),
            "schema_invalid:lineage items must be signed openings of at most 4 KiB"
        );
        d.remove("lineage");
        assert!(shape_problem(&Value::Object(d.clone()))
            .unwrap()
            .reason()
            .starts_with("schema_invalid:issued_at"));
        d.insert("canaryReveal".into(), json!(5));
        assert!(shape_problem(&Value::Object(d))
            .unwrap()
            .reason()
            .starts_with("canary_chain_error:"));
        // A missing canary value is a schema problem, as any missing member.
        let mut d = body();
        d.remove("canaryCommitment");
        assert_eq!(
            shape_problem(&Value::Object(d)).unwrap().reason(),
            "schema_invalid:canaryCommitment is required"
        );
        // A missing time comes early; only a time that does not read comes last.
        let mut d = body();
        d.remove("issued_at");
        d.insert("authorityState".into(), json!("x"));
        assert_eq!(
            shape_problem(&Value::Object(d)).unwrap().reason(),
            "schema_invalid:issued_at is required"
        );
    }

    #[test]
    fn a_first_heartbeat_reveals_nothing_and_only_it_names_a_predecessor() {
        let mut d = body();
        assert_eq!(first_heartbeat_problem(&d), None);
        d.insert("canaryEarlierReveals".into(), json!([]));
        assert!(first_heartbeat_problem(&d).is_some());
        let mut d = body();
        d.insert("interval_index".into(), json!(3));
        assert!(first_heartbeat_problem(&d).is_some());
        d.remove("predecessor");
        assert_eq!(first_heartbeat_problem(&d), None);
    }

    #[test]
    fn the_content_digest_leaves_out_the_date_the_proof_and_strangers() {
        let a = signed();
        let mut b = body();
        b.insert("issued_at".into(), json!("2026-01-01T00:00:07Z"));
        b.insert("unknown".into(), json!(1));
        b.insert("lineage".into(), json!([{}]));
        assert_eq!(content_digest(&a, true), content_digest(&b, true));
        b.remove("audience");
        assert_ne!(content_digest(&a, true), content_digest(&b, true));
        assert_eq!(content_digest(&a, false), content_digest(&b, false));
        let mut c = body();
        c.insert("interval_index".into(), json!(1));
        assert_ne!(content_digest(&a, true), content_digest(&c, true));
        assert_eq!(content_digest(&a, true).len(), 64);
    }

    #[test]
    fn the_action_root_is_the_root_over_the_leaf_hashes() {
        // test-vectors/merkle: no actions, and action-0 to action-2.
        assert_eq!(
            action_root(&[]).unwrap(),
            "ubjQLnP-zepicpUTmu3gKLHiQHT-zNzh2hRGjBhevoB0"
        );
        let leaves: Vec<String> = ["action-0", "action-1", "action-2"]
            .iter()
            .map(|a| merkle::encode_multibase(&merkle::hash_leaf(a.as_bytes())))
            .collect();
        let texts: Vec<&str> = leaves.iter().map(String::as_str).collect();
        let root = "uWRr_HGF9AXlDEptvMt2fGq4bjvQzl00rZf2ELCWl7ok";
        assert_eq!(action_root(&texts).unwrap(), root);

        let mut d = body();
        d.insert("actionLeafHashes".into(), json!(texts));
        d.insert("actionMerkleRoot".into(), json!(root));
        assert_eq!(action_root_problem(&d, true), None);
        // Another order, one leaf fewer, or one leaf twice: another root.
        for other in [
            json!([texts[1], texts[0], texts[2]]),
            json!([texts[0], texts[1]]),
            json!([texts[0], texts[1], texts[2], texts[2]]),
            json!([]),
        ] {
            d.insert("actionLeafHashes".into(), other);
            assert_eq!(action_root_problem(&d, true), Some(ACTION_MERKLE_ROOT_MISMATCH));
        }
        // A leaf hash in another spelling, or of another length.
        let padded = format!("{}=", texts[0]);
        let bits = format!("{}B", &texts[0][..43]);
        let short = &texts[0][..40];
        for bad in [padded.as_str(), bits.as_str(), short, "", "zAAAA", root.trim_start_matches('u')] {
            d.insert("actionLeafHashes".into(), json!([texts[0], bad]));
            assert_eq!(action_root_problem(&d, true), Some(ACTION_LEAF_HASHES_INVALID), "{bad}");
        }
        d.insert("actionLeafHashes".into(), json!("x"));
        assert_eq!(action_root_problem(&d, true), Some(ACTION_LEAF_HASHES_INVALID));
        d.remove("actionLeafHashes");
        assert_eq!(action_root_problem(&d, true), Some(ACTION_LEAF_HASHES_MISSING));
        assert_eq!(action_root_problem(&d, false), None);
    }

    #[test]
    fn fits_counts_as_the_reference_does() {
        assert!(fits(&json!("abc"), 5, 8));
        assert!(!fits(&json!("abc"), 4, 8));
        assert!(fits(&json!({"ab": 1}), 2 + 6 + 8, 8));
        assert!(!fits(&json!({"ab": 1}), 2 + 6 + 7, 8));
        assert!(fits(&json!([1, 2]), 2 + 2 + 16, 8));
        assert!(!fits(&json!([1, 2]), 2 + 2 + 15, 8));
        let mut deep = json!(1);
        for _ in 0..8 {
            deep = json!([deep]);
        }
        assert!(fits(&deep, 1000, 8));
        assert!(!fits(&json!([deep]), 1000, 8));
        assert!(fits(&json!("é"), 3, 8));
    }

    #[test]
    fn evidence_is_kept_only_when_small() {
        let s = Value::Object(signed());
        let text = evidence_text(&s).unwrap();
        assert!(text.len() <= MAX_EVIDENCE_BYTES);
        let back = read_evidence(&json!([text.clone(), "no", text, text]));
        assert_eq!(back.len(), 1);
        let mut big = signed();
        big.insert("x".into(), json!("y".repeat(5000)));
        assert!(evidence_text(&Value::Object(big)).is_none());
        assert!(evidence_text(&json!([])).is_none());
        assert!(read_evidence(&json!("x")).is_empty());
        assert!(read_evidence(&json!(["[]", "{}"])).len() == 1);
    }

    #[test]
    fn a_text_is_read_within_its_limits() {
        assert!(read_request("{}").is_ok());
        assert_eq!(read_request("[]"), Err(BODY_NOT_OBJECT));
        assert_eq!(read_request("{"), Err(BODY_NOT_JSON));
        assert_eq!(read_request("{\"a\": NaN}"), Err(BODY_NOT_JSON));
        let big = format!("{{\"a\": \"{}\"}}", "x".repeat(MAX_HEARTBEAT_BYTES));
        assert_eq!(read_request(&big), Err(BODY_TOO_LARGE));
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert_eq!(read_request(&format!("{{\"a\": {deep}}}")), Err(BODY_NOT_JSON));
        let twice = read_request("{\"a\": 1, \"a\": 2}").unwrap();
        assert_eq!(twice["a"], json!(2));
        // Zero written as a negative decimal reads like -0, so it is refused.
        for text in ["{\"a\": -0.0}", "{\"a\": [-0e5]}", "{\"a\": -1e-400}", "{\"a\": -0.000E+1}"] {
            assert_eq!(read_request(text), Err(NEGATIVE_DECIMAL_ZERO), "{text}");
        }
        for text in ["{\"a\": -0}", "{\"a\": -0.5}", "{\"a\": \"-0.0\"}", "{\"a\\\"-0.0\": 0.0}", "{\"a\": 1e-400}"] {
            assert!(read_request(text).is_ok(), "{text}");
        }
    }
}

#[cfg(test)]
mod python_check {
    //! The answers of the reference, over many random inputs. It needs a
    //! Python that can import the reference, so a normal run leaves it out.
    //! For example:
    //! `HEARTBEAT_PYTHON=python3 HEARTBEAT_REPO=<checkout> HEARTBEAT_ROUNDS=3000 HEARTBEAT_SEED=1 cargo test --lib python_check -- --ignored --nocapture`
    //!
    //! Where the reference answers and the core refuses, the core is counted
    //! as stricter. Every other difference fails the test.

    use super::*;
    use crate::{behavioral, canary, voucher_build};
    use base64::Engine as _;
    use serde_json::json;
    use std::collections::{BTreeMap, HashSet};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    const PYTHON: &str = r#"
import json, math, os, sys
from datetime import datetime, timedelta, timezone

root = os.path.realpath(os.environ["HEARTBEAT_REPO"])
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from vouch import credential as cr
from vouch.crypto import jcs
from vouch.heartbeat import behavioral as hb, canary as hc, session as hs, trust as ht, validator as hv

for name, module in list(sys.modules.items()):
    path = getattr(module, "__file__", None) or ""
    if name.startswith("vouch") and path and not os.path.realpath(path).startswith(root):
        sys.exit(f"{name} comes from {path}, not {root}")

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
held = {"key": None}
validator = hv.HeartbeatValidator(
    validator_did="did:web:validator.example.com", key_resolver=lambda did: held["key"]
)

def at(us):
    return EPOCH + timedelta(microseconds=us)

def text(value):
    return jcs.canonicalize(value).decode()

class Signer:
    def __init__(self, seed, method):
        self._raw_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
        self.method = method

    def verification_method_id(self):
        return self.method

def refuse_constant(name):
    raise ValueError(name)

def request(case):
    try:
        d = json.loads(case["text"], parse_constant=refuse_constant)
    except (ValueError, RecursionError):
        return {"read": "body_not_json"}
    if not isinstance(d, dict):
        return {"read": "body_not_object"}
    out = {"read": None, "evidence": hv._evidence_text(d), "shape": None}
    try:
        req = hs.HeartbeatRequest.from_dict(d)
        out["content"] = req.content_digest()
        out["chain"] = req.content_digest(include_audience=False)
    except hs._CanaryShapeError as e:
        out["shape"] = f"canary_chain_error:{e}"
    except hs.HeartbeatError as e:
        out["shape"] = f"schema_invalid:{e}"
    except (ValueError, TypeError, RecursionError):
        out["shape"] = "schema_invalid:the request cannot be canonicalized"
    if out["shape"] is None:
        out["first"] = hs.first_heartbeat_problem(req)
        held["key"] = case.get("resolverKey")
        out["signature"] = validator._check_signature(d, req.subject_did)
        validator.require_action_leaf_hashes = case["requireLeaves"]
        out["root"] = validator._check_action_root(req)
    return out

def sign(case):
    req = hs.HeartbeatRequest.from_dict(case["body"])
    req.sign(Signer(case["seed"], case["method"]))
    return {"body": req.unsigned_dict(), "proof": req.proof}

def voucher(case):
    a = case.get("authority")
    if a is not None:
        a = dict(a, valid_until=at(a["valid_until"]))
    v = cr.build_session_voucher(
        case["subject"], case["validators"], decay_lambda=case["lambda"],
        initial_trust=case["trust"], max_ttl_seconds=case["maxTtl"], scope=case["scope"],
        valid_seconds=case["validSeconds"], authority_epoch=case.get("epoch"),
        issued_at=at(case["issuedUs"]), voucher_id=case["id"], authority=a,
        session_id=case.get("session"),
    )
    return text(v)

def observe(case):
    v = hc.CanaryVerifier()
    steps = []
    for commitment, reveal in case["steps"]:
        try:
            steps.append(v.observe(commitment, reveal))
        except hc.CanaryChainError as e:
            steps.append(str(e))
    return {"steps": steps, "last": v.last_commitment, "expecting": v._expecting_reveal,
            "broken": v.broken}

def collect(case):
    scorer = {"mean": None, "max": hb.max_drift_scorer}.get(case["scorer"])
    if case["scorer"] == "ewma":
        scorer = hb.ewma_drift_scorer(case["alpha"])
    c = hb.BehavioralCollector(intent_drift_scorer=scorer)
    for kind, *event in case["events"]:
        if kind == "call":
            c.record_api_call("e", tokens=event[0], resource=event[1], drift=event[2])
        elif kind == "tokens":
            c.record_tokens(event[0])
        elif kind == "resource":
            c.record_resource_access(event[0])
        else:
            c.record_drift_sample(event[0])
    return text(c.digest())

def problem(check):
    try:
        check()
        return None
    except (hc.CanaryChainError, hb.BehavioralAttestationError) as e:
        return str(e)

def time_until(case):
    found = ht.time_until_threshold(case["voucher"], case["threshold"], at(case["fromUs"]))
    return None if found is None else found.total_seconds()

def answer(fn, case):
    try:
        value = fn(case)
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}
    if isinstance(value, float) and not math.isfinite(value):
        return {"error": f"not a finite number: {value}"}
    return {"value": value}

ops = {
    "request": request,
    "sign": sign,
    "observe": observe,
    "voucher": lambda c: answer(voucher, c),
    "collect": lambda c: answer(collect, c),
    "checkValue": lambda c: {"problem": problem(lambda: hc.check_canary_value(c["value"], "value"))},
    "checkDigest": lambda c: {"problem": problem(lambda: hb.validate_behavioral_digest(c["digest"], c["max"]))},
    "fits": lambda c: {"fits": hs._fits(c["value"], c["limit"])},
    "quorumId": lambda c: answer(lambda c: cr.quorum_voucher_id(c["digest"], c["dids"]), c),
    "halfLife": lambda c: answer(lambda c: ht.half_life_seconds(c["lambda"]), c),
    "timeUntil": lambda c: answer(time_until, c),
    "verifyReveal": lambda c: answer(lambda c: hc.verify_reveal(c["reveal"], c["commitment"]), c),
}
print(json.dumps(list(sys.version_info[:2])), flush=True)
for line in sys.stdin:
    case = json.loads(line)
    print(json.dumps(ops[case["op"]](case)), flush=True)
"#;

    /// A small random number generator, so that a seed gives the same run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
        }

        fn chance(&mut self, one_in: usize) -> bool {
            self.below(one_in) == 0
        }

        fn pick<T: Clone>(&mut self, from: &[T]) -> T {
            from[self.below(from.len())].clone()
        }

        fn bytes<const N: usize>(&mut self) -> [u8; N] {
            core::array::from_fn(|_| self.below(256) as u8)
        }
    }

    fn b64(raw: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    }

    fn pair(seed: usize) -> crate::keys::Ed25519KeyPair {
        crate::keys::Ed25519KeyPair::from_seed_slice(&[seed as u8 + 1; 32]).unwrap()
    }

    fn did_key(seed: usize) -> String {
        let mk = crate::multikey::encode_ed25519_public(&pair(seed).public_key()).unwrap();
        format!("did:key:{mk}")
    }

    fn canary_value(d: &mut Dice) -> String {
        format!("u{}", b64(&d.bytes::<32>()))
    }

    /// Values that are wrong in some way for most members.
    fn junk(d: &mut Dice) -> Value {
        d.pick(&[
            json!(null),
            json!(true),
            json!(0),
            json!(-1),
            json!(1.5),
            json!(""),
            json!("x"),
            json!([]),
            json!({}),
            json!(9_007_199_254_740_991u64),
            json!(9_007_199_254_740_992u64),
            json!("uAAAA"),
            json!([1, "a"]),
            json!({"session": "s"}),
            json!("genesis"),
            json!("did:web:validator.example.com"),
            json!(["did:web:validator.example.com", "did:web:other.example.com"]),
            json!(0.25),
            json!("u".repeat(44)),
        ])
    }

    /// A canary value that is wrong in some way.
    fn bad_canary(d: &mut Dice) -> Value {
        let good = canary_value(d);
        match d.below(6) {
            0 => json!(good[..43]),
            1 => json!(format!("{}=", &good[..43])),
            // The last letter carries two unused bits; here they are set.
            2 => json!(format!("{}B", &good[..43])),
            3 => json!(format!("z{}", &good[1..])),
            4 => json!(format!("{}+{}", &good[..20], &good[21..])),
            _ => junk(d),
        }
    }

    fn nested(d: &mut Dice, depth: usize) -> Value {
        if depth == 0 || d.chance(3) {
            return match d.below(5) {
                0 => json!("é".repeat(d.below(6))),
                1 => json!("x".repeat(d.below(40))),
                2 => json!(d.below(1000)),
                3 => json!(null),
                _ => json!(0.5),
            };
        }
        if d.chance(2) {
            Value::Array((0..d.below(5)).map(|_| nested(d, depth - 1)).collect())
        } else {
            Value::Object(
                (0..d.below(5))
                    .map(|i| (format!("k{i}{}", "é".repeat(d.below(3))), nested(d, depth - 1)))
                    .collect(),
            )
        }
    }

    /// A heartbeat body that is well formed, for `subject`.
    fn body(d: &mut Dice, subject: &str) -> Map<String, Value> {
        let index = d.pick(&[0u64, 0, 1, 2, 7, 9_007_199_254_740_991]);
        let mut b = json!({
            "version": "1.0",
            "type": "heartbeat_request",
            "subject_did": subject,
            "session_id": format!("urn:uuid:{:08x}-0000-4000-8000-000000000000", d.below(1 << 20)),
            "interval_index": index,
            "issued_at": d.pick(&[
                "2026-01-01T00:00:00Z",
                "2026-03-04T05:06:07Z",
                "2026-03-04T05:06:07.250Z",
                "2026-03-04T05:06:07.123456Z",
            ]),
            "actionMerkleRoot": format!("u{}", b64(&d.bytes::<32>())),
            "canaryCommitment": canary_value(d),
            "behavioralDigest": {
                "apiCalls": d.below(5),
                "tokensConsumed": d.below(1000),
                "resourcesAccessed": [],
                "intentDriftScore": 0.0,
            },
        });
        let m = b.as_object_mut().unwrap();
        if index > 0 && !d.chance(4) {
            m.insert("canaryReveal".into(), json!(canary_value(d)));
        }
        if index > 0 && d.chance(4) {
            let n = 1 + d.below(3);
            let reveals: Vec<String> = (0..n).map(|_| canary_value(d)).collect();
            m.insert("canaryEarlierReveals".into(), json!(reveals));
        }
        if d.chance(2) {
            m.insert("authorityEpoch".into(), json!(d.below(9)));
        }
        if d.chance(2) {
            let n = d.below(5);
            let mut leaves: Vec<String> = (0..n).map(|_| format!("u{}", b64(&d.bytes::<32>()))).collect();
            if !d.chance(3) {
                let texts: Vec<&str> = leaves.iter().map(String::as_str).collect();
                m.insert("actionMerkleRoot".into(), json!(action_root(&texts).unwrap()));
            }
            if n > 0 && d.chance(5) {
                let last = leaves.pop().unwrap();
                let wrong = d.pick(&[format!("{last}="), format!("{}B", &last[..43]), last[..40].to_string(), last[1..].to_string()]);
                leaves.push(wrong);
            }
            m.insert("actionLeafHashes".into(), json!(leaves));
        }
        match d.below(3) {
            0 => {
                m.insert("audience".into(), json!("did:web:validator.example.com"));
            }
            1 => {
                m.insert(
                    "audience".into(),
                    json!(["did:web:validator.example.com", "did:web:b.example.com"]),
                );
            }
            _ => {}
        }
        if d.chance(3) {
            m.insert("authorityStateDigest".into(), json!(format!("uEi{}", b64(&d.bytes::<33>()))));
        }
        if index == 0 && d.chance(2) {
            let p = d.pick(&[json!("genesis"), json!({"session": "urn:uuid:earlier"})]);
            m.insert("predecessor".into(), p);
        }
        b.as_object().unwrap().clone()
    }

    const NAMES: [&str; 18] = [
        "version",
        "type",
        "subject_did",
        "session_id",
        "interval_index",
        "issued_at",
        "actionMerkleRoot",
        "canaryCommitment",
        "behavioralDigest",
        "canaryReveal",
        "canaryEarlierReveals",
        "authorityEpoch",
        "actionLeafHashes",
        "audience",
        "authorityStateDigest",
        "predecessor",
        "proof",
        "extra",
    ];

    fn damage(d: &mut Dice, m: &mut Map<String, Value>) {
        match d.below(10) {
            0 => {
                m.remove(d.pick(&NAMES));
            }
            1 => {
                let j = junk(d);
                m.insert(d.pick(&NAMES).into(), j);
            }
            2 => {
                let name = d.pick(&["apiCalls", "tokensConsumed", "intentDriftScore", "x"]);
                let options = [junk(d), json!(-0.5), json!(2), json!(1)];
                let j = d.pick(&options);
                if let Some(Value::Object(digest)) = m.get_mut("behavioralDigest") {
                    digest.insert(name.into(), j);
                }
            }
            3 => {
                let p = d.pick(&[
                    json!("genesis"),
                    json!({"session": "s"}),
                    json!({"session": ""}),
                    json!({"session": "s", "x": 1}),
                    json!(5),
                ]);
                m.insert("predecessor".into(), p);
            }
            4 => {
                let t = d.pick(&[
                    json!("yesterday"),
                    json!("2026-01-01T00:00:00+00:00"),
                    json!("2026-01-01t00:00:00z"),
                    json!("10000-01-01T00:00:00Z"),
                    json!("2026-02-30T00:00:00Z"),
                    json!(5),
                ]);
                m.insert("issued_at".into(), t);
            }
            5 => {
                let c = bad_canary(d);
                let name = d.pick(&["canaryCommitment", "canaryReveal"]);
                m.insert(name.into(), c);
            }
            6 => {
                let options = [
                    json!([]),
                    json!(vec!["uAAAA"; 2]),
                    json!(vec![canary_value(d); 17]),
                    junk(d),
                ];
                let earlier = d.pick(&options);
                m.insert("canaryEarlierReveals".into(), earlier);
            }
            7 => {
                let a = d.pick(&[
                    json!([]),
                    json!(vec!["did:web:a"; 17]),
                    json!(""),
                    json!([5]),
                    json!(["x".repeat(1025)]),
                ]);
                m.insert("audience".into(), a);
            }
            8 => {
                let n = nested(d, 4);
                m.insert("extra".into(), n);
            }
            _ => {
                let v = d.pick(&[json!("y".repeat(5000)), json!(-1), json!(1.5), json!(9_007_199_254_740_992u64)]);
                let name = d.pick(&["interval_index", "authorityEpoch", "actionMerkleRoot", "extra"]);
                m.insert(name.into(), v);
            }
        }
    }

    fn damage_proof(d: &mut Dice, m: &mut Map<String, Value>) {
        let Some(Value::Object(proof)) = m.get_mut("proof") else {
            return;
        };
        match d.below(6) {
            0 => {
                proof.insert("proofPurpose".into(), json!("authentication"));
            }
            1 => {
                proof.insert("cryptosuite".into(), json!("eddsa-rdfc-2022"));
            }
            2 => {
                proof.insert("created".into(), json!("2026-01-01T00:00:01Z"));
            }
            3 => {
                let value = proof["proofValue"].as_str().unwrap_or("z").to_string();
                let flipped = if value.ends_with('2') { "3" } else { "2" };
                proof.insert("proofValue".into(), json!(format!("{}{flipped}", &value[..value.len() - 1])));
            }
            4 => {
                proof.remove(d.pick(&["proofPurpose", "verificationMethod", "proofValue", "type"]));
            }
            _ => {
                m.insert("proof".into(), junk(d));
            }
        }
    }

    /// One heartbeat as text, and the key a resolver gives for its agent.
    fn request_case(d: &mut Dice) -> (String, Option<usize>) {
        let signer = d.below(3);
        let (subject, resolver) = match d.below(4) {
            0 | 1 => (did_key(signer), None),
            2 => ("did:web:agent.example.com".to_string(), Some(d.below(3))),
            _ => (did_key(signer), Some(d.below(3))),
        };
        let mut m = body(d, &subject);
        let damaged_first = d.chance(2);
        if damaged_first {
            for _ in 0..d.below(3) {
                damage(d, &mut m);
            }
        }
        if !d.chance(4) && !m.contains_key("proof") {
            let method = match d.below(5) {
                0 => format!("{subject}#key-1"),
                1 => format!("{subject}#x"),
                _ => crate::verification_method::ed25519_method(&subject),
            };
            let key = if d.chance(5) { pair(d.below(3)) } else { pair(signer) };
            if let Ok(to_sign) = prepare_signature(&m, &method) {
                let proof = proof_json::attach(&to_sign.proof, &key.sign(&to_sign.signing_input)).unwrap();
                m.insert("proof".into(), proof);
            }
        }
        if !damaged_first {
            for _ in 0..d.below(2) {
                damage(d, &mut m);
            }
        }
        if d.chance(4) {
            damage_proof(d, &mut m);
        }
        if d.chance(4) {
            let options = [json!({"a": 1}), json!("x"), json!({"a": "x".repeat(20_000)}), nested(d, 9)];
            let state = d.pick(&options);
            m.insert("authorityState".into(), state);
        }
        if d.chance(4) {
            let links = d.pick(&[
                json!([]),
                json!([{}]),
                json!(vec![json!({}); 6]),
                json!([{"a": "x".repeat(9000)}]),
                json!("x"),
            ]);
            m.insert("lineage".into(), links);
        }
        let mut text = serde_json::to_string(&m).unwrap();
        match d.below(14) {
            0 => {
                let zero = d.pick(&["-0", "-0.0", "0.0", "0e0", "-1e-400"]);
                text = text.replacen("\"interval_index\":0", &format!("\"interval_index\":{zero}"), 1);
            }
            1 => {
                let zero = d.pick(&["-0", "-0.0", "1.0", "1e0"]);
                text = text.replacen("\"apiCalls\":0", &format!("\"apiCalls\":{zero}"), 1);
            }
            2 => {
                text.pop();
                text.push_str(",\"interval_index\":3}");
            }
            3 => text = text.replacen("\"intentDriftScore\":0.0", "\"intentDriftScore\":NaN", 1),
            4 => text.push_str(" x"),
            5 => text = d.pick(&["[]", "5", "\"x\"", "", "{"]).to_string(),
            6 => text = text.replacen("\"intentDriftScore\":0.0", "\"intentDriftScore\":1e400", 1),
            _ => {}
        }
        (text, resolver)
    }

    /// The core's answers for one heartbeat, in the form the script writes.
    fn ours_request(text: &str, resolver: Option<usize>, require_leaves: bool) -> Value {
        let d = match read_request(text) {
            Err(reason) => return json!({ "read": reason }),
            Ok(d) => d,
        };
        let v = Value::Object(d.clone());
        let mut out = json!({
            "read": null,
            "evidence": evidence_text(&v),
            "shape": shape_problem(&v).map(|p| p.reason()),
        });
        if out["shape"].is_null() {
            out["content"] = json!(content_digest(&d, true));
            out["chain"] = json!(content_digest(&d, false));
            out["first"] = json!(first_heartbeat_problem(&d));
            let subject = d["subject_did"].as_str().unwrap();
            let key = resolver
                .map(|s| pair(s).public_key().to_vec())
                .or_else(|| did_key_public_key(subject));
            out["signature"] = json!(signature_problem(&d, subject, key.as_deref()));
            out["root"] = json!(action_root_problem(&d, require_leaves));
        }
        out
    }

    #[derive(Default)]
    struct Tally {
        same: u64,
        stricter: u64,
        words: u64,
        different: u64,
        /// For each stricter answer: the reference's verdict, then the core's.
        kinds: BTreeMap<String, u64>,
    }

    /// The first refusal of a heartbeat answer, or "accepted".
    fn verdict(a: &Value) -> String {
        for k in ["read", "shape", "first", "signature", "root"] {
            if let Some(why) = a.get(k).and_then(Value::as_str) {
                let short: String = why.chars().take(48).collect();
                return format!("{k} {short}");
            }
        }
        "accepted".into()
    }

    /// Compares one answer pair: `Some(true)` when the core refused where the
    /// reference answered.
    fn note(tally: &mut Tally, op: &str, case: &Value, want: &Value, got: &Value, stricter: bool, same: bool) {
        if same {
            tally.same += 1;
        } else if stricter {
            tally.stricter += 1;
            if tally.stricter <= 5 {
                println!("stricter {op}: {case}\nPython: {want}\nhere:   {got}\n");
            }
        } else {
            tally.different += 1;
            if tally.different <= 10 {
                println!("DIFFERENT {op}: {case}\nPython: {want}\nhere:   {got}\n");
            }
        }
    }

    fn compare_request(tally: &mut Tally, case: &Value, want: &Value, got: &Value) {
        let refused = |a: &Value| !a["read"].is_null() || !a["shape"].is_null();
        if want["read"] != got["read"] {
            let stricter = want["read"].is_null() && !got["read"].is_null();
            if stricter {
                *tally.kinds.entry(format!("{} -> {}", verdict(want), verdict(got))).or_default() += 1;
            }
            return note(tally, "request", case, want, got, stricter, false);
        }
        if !want["read"].is_null() {
            return note(tally, "request", case, want, got, false, true);
        }
        if want["evidence"] != got["evidence"] {
            return note(tally, "request (evidence)", case, want, got, false, false);
        }
        if want["shape"] != got["shape"] {
            // The reason and the member it names, such as
            // "schema_invalid:audience": the rest is wording.
            let prefix = |a: &Value| a["shape"].as_str().map(|s| s.split(' ').next().unwrap_or("").to_string());
            if prefix(want).is_some() && prefix(want) == prefix(got) {
                tally.words += 1;
                if tally.words <= 5 {
                    println!("words: Python {}\n       here   {}\n", want["shape"], got["shape"]);
                }
                return note(tally, "request", case, want, got, false, true);
            }
            let stricter = !refused(want) && refused(got);
            if stricter {
                *tally.kinds.entry(format!("{} -> {}", verdict(want), verdict(got))).or_default() += 1;
            }
            return note(tally, "request", case, want, got, stricter, false);
        }
        let same = ["content", "chain", "first", "signature", "root"]
            .iter()
            .all(|k| want.get(*k) == got.get(*k));
        // The core may refuse a signature or a root that the reference takes,
        // and nothing else may differ.
        let refuses_more = |k: &str| want[k] == got[k] || (want[k].is_null() && !got[k].is_null());
        let stricter = ["content", "chain", "first"].iter().all(|k| want.get(*k) == got.get(*k))
            && refuses_more("signature")
            // The core reads leaf hashes in one spelling only, so where the
            // reference reads a loose one and finds another root, the core
            // finds the leaf hash unreadable.
            && (want["root"] == got["root"] || !got["root"].is_null());
        if stricter && !same {
            *tally.kinds.entry(format!("{} -> {}", verdict(want), verdict(got))).or_default() += 1;
        }
        note(tally, "request", case, want, got, stricter, same)
    }

    fn number(v: &Value) -> Option<f64> {
        v.as_f64()
    }

    /// Both answer the same value, or both refuse; or only the core refuses.
    fn compare_answer(tally: &mut Tally, op: &str, case: &Value, want: &Value, got: core::result::Result<Value, String>) {
        let got_json = match &got {
            Ok(v) => json!({ "value": v }),
            Err(e) => json!({ "error": e }),
        };
        match (want.get("value"), got) {
            (Some(w), Ok(g)) => {
                let same = match (number(w), number(&g)) {
                    (Some(a), Some(b)) => a.to_bits() == b.to_bits() || (a == 0.0 && b == 0.0),
                    _ => *w == g,
                };
                note(tally, op, case, want, &got_json, false, same)
            }
            (Some(_), Err(_)) => note(tally, op, case, want, &got_json, true, false),
            (None, Ok(_)) => note(tally, op, case, want, &got_json, false, false),
            (None, Err(_)) => note(tally, op, case, want, &got_json, false, true),
        }
    }

    fn texts(v: &Value) -> Vec<String> {
        v.as_array()
            .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect())
            .unwrap_or_default()
    }

    fn voucher_case(d: &mut Dice) -> Value {
        let issued: i64 = d.pick(&[
            1_767_225_600_000_000,
            1_767_225_600_123_456,
            253_402_300_799_000_000 - 30_000_000,
            -62_135_596_800_000_000,
            -1_500_000,
        ]);
        let mut case = json!({
            "op": "voucher",
            "subject": did_key(0),
            "validators": d.pick(&[vec!["did:web:v.example.com"], vec!["did:web:a", "did:web:b"]]),
            "lambda": d.pick(&[0.01, 0.0, 1e-9, 2.5]),
            "trust": d.pick(&[1.0, 0.5, 0.0]),
            "maxTtl": d.pick(&[3600u64, 0, 86_400]),
            "scope": d.pick(&[vec!["agent_actions"], vec![], vec!["a", "b"]]),
            "validSeconds": d.pick(&[120u64, 1, 0, 60, 300_000_000_000]),
            "issuedUs": issued,
            "id": "urn:uuid:00000000-0000-8000-8000-000000000001",
        });
        if d.chance(3) {
            case["epoch"] = json!(d.pick(&[0u64, 7, 9_007_199_254_740_991, 9_007_199_254_740_992]));
        }
        if d.chance(2) {
            case["authority"] = json!({
                "digest": d.pick(&["uEiAAAA", ""]),
                "epoch": d.pick(&[0u64, 5, 9_007_199_254_740_992]),
                "status": d.pick(&["active", "", "suspended"]),
                "issuer": d.pick(&["did:web:issuer.example.com", ""]),
                "valid_until": issued + d.pick(&[-100_000_000i64, 0, 30_500_000, 10_000_000_000]),
            });
        }
        if d.chance(2) {
            case["session"] = json!("urn:uuid:s");
        }
        case
    }

    fn ours_voucher(case: &Value) -> core::result::Result<Value, String> {
        let list = |name: &str| texts(&case[name]);
        let (validators, scope) = (list("validators"), list("scope"));
        let authority = case.get("authority").map(|a| voucher_build::VoucherAuthority {
            digest: a["digest"].as_str().unwrap().into(),
            epoch: a["epoch"].as_u64().unwrap(),
            status: a["status"].as_str().unwrap().into(),
            issuer: a["issuer"].as_str().unwrap().into(),
            valid_until_ns: i128::from(a["valid_until"].as_i64().unwrap()) * 1000,
        });
        let parts = voucher_build::VoucherParts {
            subject_did: case["subject"].as_str().unwrap(),
            validator_dids: &validators,
            decay_lambda: case["lambda"].as_f64().unwrap(),
            initial_trust: case["trust"].as_f64().unwrap(),
            max_ttl_seconds: case["maxTtl"].as_u64().unwrap(),
            scope: &scope,
            valid_seconds: case["validSeconds"].as_u64().unwrap(),
            authority_epoch: case.get("epoch").and_then(Value::as_u64),
            issued_at_ns: i128::from(case["issuedUs"].as_i64().unwrap()) * 1000,
            voucher_id: case["id"].as_str(),
            authority: authority.as_ref(),
            session_id: case.get("session").and_then(Value::as_str),
        };
        voucher_build::build_session_voucher(&parts)
            .map(|v| json!(String::from_utf8(crate::jcs::canonicalize(&Value::Object(v))).unwrap()))
            .map_err(|e| e.to_string())
    }

    fn time_case(d: &mut Dice) -> Value {
        let mut voucher = json!({
            "type": ["VerifiableCredential", "SessionVoucher"],
            "validFrom": d.pick(&["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.123456Z", "soon"]),
            "credentialSubject": {
                "initialTrust": d.pick(&[json!(1.0), json!(0.5), json!(0), json!(2), json!("1")]),
                "decayLambda": d.pick(&[json!(0.01), json!(0), json!(1e-9), json!(5.0), json!(-1)]),
            },
        });
        if d.chance(8) {
            voucher.as_object_mut().unwrap().remove(d.pick(&["type", "validFrom", "credentialSubject"]));
        }
        let start: i64 = 1_767_225_600_000_000;
        json!({
            "op": "timeUntil",
            "voucher": voucher,
            "threshold": d.pick(&[json!(0.5), json!(0.7), json!(0), json!(-1), json!(1.0), json!(2.0), json!(1e-300)]),
            "fromUs": start + d.pick(&[-5_000_000i64, 0, 1, 12_345_678, 400_000_000_000, 3_600_000_000]),
        })
    }

    fn collect_case(d: &mut Dice) -> Value {
        let resources: Vec<String> = (0..70).map(|i| format!("r{i}")).collect();
        let events: Vec<Value> = (0..d.below(120))
            .map(|_| match d.below(4) {
                0 => {
                    let r = if d.chance(2) { json!(d.pick(&resources)) } else { json!(null) };
                    let drift = if d.chance(2) { json!(d.below(1001) as f64 / 1000.0) } else { json!(null) };
                    json!(["call", d.below(50), r, drift])
                }
                1 => json!(["tokens", d.below(1000)]),
                2 => json!(["resource", d.pick(&resources)]),
                _ => {
                    let any = json!(d.below(1001) as f64 / 1000.0);
                    json!(["drift", d.pick(&[json!(0.1), json!(0.0), json!(1.0), any, json!(1.5)])])
                }
            })
            .collect();
        json!({
            "op": "collect",
            "events": events,
            "scorer": d.pick(&["mean", "max", "ewma"]),
            "alpha": d.pick(&[0.3, 1.0, 0.05, 0.0, 1.5]),
        })
    }

    fn ours_collect(case: &Value) -> core::result::Result<Value, String> {
        let (mut calls, mut tokens) = (0u64, 0u64);
        let (mut named, mut seen, mut samples) = (Vec::new(), HashSet::new(), Vec::new());
        let mut touch = |r: &str, named: &mut Vec<String>| {
            if seen.insert(r.to_string()) && named.len() < behavioral::DEFAULT_MAX_RESOURCES {
                named.push(r.to_string());
            }
        };
        for event in case["events"].as_array().unwrap() {
            match event[0].as_str().unwrap() {
                "call" => {
                    calls += 1;
                    tokens += event[1].as_u64().unwrap();
                    if let Some(r) = event[2].as_str() {
                        touch(r, &mut named);
                    }
                    if let Some(x) = event[3].as_f64() {
                        samples.push(x);
                    }
                }
                "tokens" => tokens += event[1].as_u64().unwrap(),
                "resource" => touch(event[1].as_str().unwrap(), &mut named),
                _ => samples.push(event[1].as_f64().unwrap()),
            }
        }
        let scorer = match case["scorer"].as_str().unwrap() {
            "mean" => behavioral::Scorer::Mean,
            "max" => behavioral::Scorer::Max,
            _ => behavioral::Scorer::Ewma(case["alpha"].as_f64().unwrap()),
        };
        let fail = |e: crate::error::CoreError| e.to_string();
        let total = Some(seen_len(&case["events"]));
        let activity = behavioral::Activity {
            api_calls: calls,
            tokens_consumed: tokens,
            resources: named,
            resources_total: total,
            drift: behavioral::score(&samples, scorer).map_err(fail)?,
        };
        let digest = behavioral::build(&activity).map_err(fail)?;
        Ok(json!(String::from_utf8(crate::jcs::canonicalize(&Value::Object(digest))).unwrap()))
    }

    /// How many different resources the events touch.
    fn seen_len(events: &Value) -> u64 {
        let mut seen = HashSet::new();
        for event in events.as_array().unwrap() {
            let r = match event[0].as_str().unwrap() {
                "call" => event[2].as_str(),
                "resource" => event[1].as_str(),
                _ => None,
            };
            if let Some(r) = r {
                seen.insert(r.to_string());
            }
        }
        seen.len() as u64
    }

    fn digest_case(d: &mut Dice) -> Value {
        let mut digest = json!({
            "apiCalls": d.below(9),
            "tokensConsumed": d.below(900),
            "resourcesAccessed": (0..d.below(4)).map(|i| format!("r{i}")).collect::<Vec<_>>(),
            "intentDriftScore": d.pick(&[json!(0.0), json!(0.5), json!(1), json!(1.5), json!(-0.25), json!(1e300), json!(2)]),
        });
        let m = digest.as_object_mut().unwrap();
        if d.chance(2) {
            let options = [json!(0), json!(2), json!(3), json!(99), junk(d)];
            m.insert("resourcesTotal".into(), d.pick(&options));
        }
        if d.chance(2) {
            let options = [json!(true), json!(false), junk(d)];
            m.insert("resourcesTruncated".into(), d.pick(&options));
        }
        for _ in 0..d.below(3) {
            let name = d.pick(&["apiCalls", "tokensConsumed", "resourcesAccessed", "intentDriftScore", "resourcesTotal"]);
            if d.chance(3) {
                m.remove(name);
            } else {
                let options = [junk(d), json!(["a", 1]), json!(-0.5), json!(vec!["r"; 70])];
                let j = d.pick(&options);
                m.insert(name.into(), j);
            }
        }
        let digest = if d.chance(20) { junk(d) } else { digest };
        json!({"op": "checkDigest", "digest": digest, "max": d.pick(&[64u64, 64, 0, 2, 100])})
    }

    fn observe_case(d: &mut Dice) -> (Value, Vec<String>) {
        let secrets: Vec<String> = (0..6).map(|_| canary_value(d)).collect();
        let commitments: Vec<String> = secrets.iter().map(|s| canary::commitment(s).unwrap()).collect();
        let steps: Vec<Value> = (0..1 + d.below(6))
            .map(|k| {
                let commitment = match d.below(12) {
                    0 => bad_canary(d),
                    _ => json!(commitments[k]),
                };
                let reveal = match (k, d.below(10)) {
                    (0, _) => json!(null),
                    (_, 0) => json!(null),
                    (_, 1) => json!(secrets[d.below(6)]),
                    (_, 2) => bad_canary(d),
                    _ => json!(secrets[k - 1]),
                };
                json!([commitment, reveal])
            })
            .collect();
        (json!({"op": "observe", "steps": steps}), secrets)
    }

    fn ours_observe(case: &Value) -> Value {
        let mut state = canary::VerifierState::default();
        let mut steps = Vec::new();
        for step in case["steps"].as_array().unwrap() {
            let reveal = Some(&step[1]).filter(|r| !r.is_null());
            match canary::observe(&state, &step[0], reveal) {
                Ok((intact, next)) => {
                    steps.push(json!(intact));
                    state = next;
                }
                Err(e) => steps.push(json!(bare(e))),
            }
        }
        json!({
            "steps": steps,
            "last": state.last_commitment,
            "expecting": state.expecting_reveal,
            "broken": state.broken,
        })
    }

    /// The core's error text without the kind the error type puts first.
    fn bare(e: crate::error::CoreError) -> String {
        match e {
            crate::error::CoreError::Json(m) => m,
            other => other.to_string(),
        }
    }

    #[test]
    #[ignore = "needs a Python that can import vouch: set HEARTBEAT_PYTHON and HEARTBEAT_REPO"]
    fn the_same_answers_as_the_reference() {
        let python = std::env::var("HEARTBEAT_PYTHON").expect("HEARTBEAT_PYTHON names a Python");
        let repo = std::env::var("HEARTBEAT_REPO").expect("HEARTBEAT_REPO names a checkout");
        let number = |name: &str, default: u64| {
            std::env::var(name).map_or(default, |text| text.parse().expect("a number"))
        };
        let (rounds, seed) = (number("HEARTBEAT_ROUNDS", 2000), number("HEARTBEAT_SEED", 1));
        let home = std::env::temp_dir().join(format!("heartbeat-check-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let mut child = Command::new(python)
            .args(["-B", "-c", PYTHON])
            .env("PYTHONPATH", &repo)
            .env("HEARTBEAT_REPO", &repo)
            .env("HOME", &home)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env_remove("VOUCH_DIR")
            .env_remove("VOUCH_KEY")
            .env_remove("VOUCH_DID")
            .env_remove("VOUCH_KEY_PASSPHRASE")
            .env_remove("VOUCH_POLICY")
            .env_remove("VOUCH_GRANT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start Python");
        let mut stdin = child.stdin.take().unwrap();
        let mut answers = BufReader::new(child.stdout.take().unwrap()).lines();
        let version: Value = serde_json::from_str(&answers.next().expect("Python started").unwrap()).unwrap();
        let mut ask = |case: &Value| -> Value {
            writeln!(stdin, "{case}").unwrap();
            serde_json::from_str(&answers.next().expect("Python stopped").unwrap()).unwrap()
        };

        let mut tallies: BTreeMap<&str, Tally> = BTreeMap::new();
        let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..rounds {
            for _ in 0..3 {
                let (text, resolver) = request_case(&mut d);
                let mut case = json!({"op": "request", "text": text});
                if let Some(s) = resolver {
                    case["resolverKey"] = json!(crate::multikey::encode_ed25519_public(&pair(s).public_key()).unwrap());
                }
                let require_leaves = !d.chance(3);
                case["requireLeaves"] = json!(require_leaves);
                let want = ask(&case);
                let got = ours_request(&text, resolver, require_leaves);
                compare_request(tallies.entry("request").or_default(), &case, &want, &got);
            }

            // The proof each side makes over one body is the same.
            let signer = d.below(3);
            let subject = if d.chance(3) { "did:web:agent.example.com".to_string() } else { did_key(signer) };
            let method = crate::verification_method::ed25519_method(&subject);
            let case = json!({"op": "sign", "body": body(&mut d, &subject), "seed": hex(&[signer as u8 + 1; 32]), "method": method});
            let want = ask(&case);
            let theirs = want["body"].as_object().unwrap();
            let to_sign = prepare_signature(theirs, &method).unwrap();
            let signature = pair(signer).sign(&to_sign.signing_input);
            let got = attach_signature(theirs, &method, &signature, &pair(signer).public_key()).unwrap();
            let same = crate::jcs::canonicalize(&got["proof"]) == crate::jcs::canonicalize(&want["proof"]);
            note(tallies.entry("sign").or_default(), "sign", &case, &want, &Value::Object(got), false, same);

            let case = voucher_case(&mut d);
            let want = ask(&case);
            compare_answer(tallies.entry("voucher").or_default(), "voucher", &case, &want, ours_voucher(&case));

            let pool = ["did:web:a", "did:web:b", "did:web:c", ""];
            let dids: Vec<String> = (0..d.below(4)).map(|_| d.pick(&pool).to_string()).collect();
            let digest = d.pick(&["", "abc", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]);
            let case = json!({"op": "quorumId", "digest": digest, "dids": dids});
            let want = ask(&case);
            let got = voucher_build::quorum_voucher_id(digest, &dids).map(Value::from).map_err(bare);
            compare_answer(tallies.entry("quorumId").or_default(), "quorumId", &case, &want, got);

            let lambda = d.pick(&[0.01, 0.1, 1e-300, 5e-324, 1e308, 0.0, -1.0, -0.0, 3.0, 1e-10]);
            let case = json!({"op": "halfLife", "lambda": lambda});
            let want = ask(&case);
            let got = voucher_build::half_life_seconds(lambda).map(Value::from).map_err(bare);
            compare_answer(tallies.entry("halfLife").or_default(), "halfLife", &case, &want, got);

            let case = time_case(&mut d);
            let want = ask(&case);
            let from = i128::from(case["fromUs"].as_i64().unwrap()) * 1000;
            let got = voucher_build::time_until_threshold(&case["voucher"], case["threshold"].as_f64().unwrap(), from)
                .map(|t| json!(t))
                .map_err(bare);
            compare_answer(tallies.entry("timeUntil").or_default(), "timeUntil", &case, &want, got);

            let case = collect_case(&mut d);
            let want = ask(&case);
            compare_answer(tallies.entry("collect").or_default(), "collect", &case, &want, ours_collect(&case));

            let case = digest_case(&mut d);
            let want = ask(&case);
            let got = json!({"problem": behavioral::digest_problem(&case["digest"], case["max"].as_u64().unwrap() as usize)});
            note(tallies.entry("checkDigest").or_default(), "checkDigest", &case, &want, &got, false, want == got);

            let value = if d.chance(2) { json!(canary_value(&mut d)) } else { bad_canary(&mut d) };
            let case = json!({"op": "checkValue", "value": value});
            let want = ask(&case);
            let got = json!({"problem": canary::value_problem(&case["value"], "value")});
            note(tallies.entry("checkValue").or_default(), "checkValue", &case, &want, &got, false, want == got);

            let (case, secrets) = observe_case(&mut d);
            let want = ask(&case);
            let got = ours_observe(&case);
            note(tallies.entry("observe").or_default(), "observe", &case, &want, &got, false, want == got);

            let options = [json!(secrets[0]), json!(secrets[1]), json!("uAAA"), json!(""), json!("x"), bad_canary(&mut d)];
            let reveal = d.pick(&options);
            let options = [canary::commitment(&secrets[0]).unwrap(), String::new(), canary_value(&mut d)];
            let commitment = d.pick(&options);
            if let Some(reveal) = reveal.as_str() {
                let case = json!({"op": "verifyReveal", "reveal": reveal, "commitment": commitment});
                let want = ask(&case);
                let got = canary::verify_reveal(reveal, &commitment).map(Value::from).map_err(bare);
                compare_answer(tallies.entry("verifyReveal").or_default(), "verifyReveal", &case, &want, got);
            }

            let value = nested(&mut d, 10);
            let limit = d.below(300);
            let case = json!({"op": "fits", "value": value, "limit": limit});
            let want = ask(&case);
            let got = json!({"fits": fits(&case["value"], limit, FITS_DEPTH)});
            note(tallies.entry("fits").or_default(), "fits", &case, &want, &got, false, want == got);
        }
        drop(stdin);
        child.wait().unwrap();
        let _ = std::fs::remove_dir_all(&home);
        let mut different = 0;
        println!("Python {version}, seed {seed}, {rounds} rounds");
        for (op, t) in &tallies {
            println!(
                "{op:>13}: {} same, {} stricter, {} worded differently, {} different",
                t.same, t.stricter, t.words, t.different
            );
            different += t.different;
            for (kind, n) in &t.kinds {
                println!("{:>15} stricter: {kind}", n);
            }
        }
        assert_eq!(different, 0);
        assert!(tallies["request"].same > 0);
    }

    fn hex(raw: &[u8]) -> String {
        raw.iter().map(|b| format!("{b:02x}")).collect()
    }
}
