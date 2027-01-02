//! The shape and the size of a heartbeat, its digests, and its signature
//! under the agent's key.
//!
//! A heartbeat is one JSON object (Specification 11.3). Its signed body is
//! everything but two members that ride beside it: `authorityState` and
//! `lineage`. Here are the parts the agent's side and the vitals service's side
//! share: whether a heartbeat is well formed and small enough, the digest of
//! what it reports, the short text kept of it as evidence, the action root,
//! and its signature under the agent's own key.
//!
//! This follows `vouch/heartbeat/session.py` and `vitals.py` (the
//! reference). Nothing here reads a file, the clock or the network.

// The agent's and the vitals service's rules call the items marked
// `allow(dead_code)`. Take the mark off an item once a rule calls it.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::behavioral::refuse;
use crate::error::Result;
use crate::lineage::{self, strip_sidecars};
use crate::record_proof::{proofs_in, ProofRule, SecondProof};
use crate::{merkle, proof_json};

/// The largest heartbeat a vitals service reads, in bytes.
pub const MAX_HEARTBEAT_BYTES: usize = 1024 * 1024;
/// The most actions one heartbeat reports. The rest wait for the next one.
#[allow(dead_code)]
pub const MAX_ACTIONS_PER_HEARTBEAT: usize = 10_000;
/// How many heartbeats a broken chain keeps as evidence.
pub const MAX_EVIDENCE_ITEMS: usize = 2;
/// The longest heartbeat kept as evidence, as JCS text in bytes.
pub const MAX_EVIDENCE_BYTES: usize = 12_288;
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
#[allow(dead_code)]
pub enum ShapeProblem {
    Schema(String),
    Canary(String),
}

impl ShapeProblem {
    /// The refusal reason: `schema_invalid:<why>` or `canary_chain_error:<why>`.
    #[allow(dead_code)]
    pub fn reason(&self) -> String {
        match self {
            ShapeProblem::Schema(why) => format!("{SCHEMA_INVALID}:{why}"),
            ShapeProblem::Canary(why) => format!("{CANARY_CHAIN_ERROR}:{why}"),
        }
    }

    /// The kind of a problem of the signed body, by the member that failed.
    /// Every problem the wire rules give starts with the member's name. A
    /// canary member that is there but is not a canary value is a canary
    /// problem; a missing one is a schema problem, as any missing member.
    fn of(why: String, d: &Map<String, Value>) -> Self {
        let member = why.split([' ', '.']).next().unwrap_or_default();
        if CANARY_MEMBERS.contains(&member) && d.contains_key(member) {
            ShapeProblem::Canary(why)
        } else {
            ShapeProblem::Schema(why)
        }
    }
}

/// The members that carry canary values.
const CANARY_MEMBERS: [&str; 5] = [
    "canaryCommitment",
    "canaryReveal",
    "canaryEarlierReveals",
    "restartCommitment",
    "predecessorReveal",
];

/// A heartbeat as received: at most [`MAX_HEARTBEAT_BYTES`], JSON, and an
/// object. NaN and Infinity are not JSON. A name given twice in one object
/// keeps its last value, as the reference reads it.
///
/// JSON `-0` is the whole number 0, as the reference reads it, while `-0.0`
/// is a float. Once read the two look the same, so the text tells which was
/// written: when it holds no zero written as a negative decimal, a negative
/// zero in a member that must be a whole number is put back as 0.
#[allow(dead_code)]
pub fn read_request(text: &str) -> core::result::Result<Map<String, Value>, &'static str> {
    if text.len() > MAX_HEARTBEAT_BYTES {
        return Err(BODY_TOO_LARGE);
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(mut members)) => {
            if !writes_negative_decimal_zero(text) {
                for_each_count(&mut members, |v| {
                    if negative_zero(v) {
                        *v = Value::from(0u64);
                    }
                });
            }
            Ok(members)
        }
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
            while i < bytes.len()
                && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
            {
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

/// True for a number read as a negative zero: JSON `-0`, `-0.0` or
/// `-1e-400`.
fn negative_zero(v: &Value) -> bool {
    v.as_number()
        .filter(|n| n.is_f64())
        .and_then(serde_json::Number::as_f64)
        .is_some_and(|f| f == 0.0 && f.is_sign_negative())
}

/// Calls `f` on each member of a heartbeat that must be a whole number:
/// `interval_index`, `authorityEpoch`, and the counts of `behavioralDigest`.
fn for_each_count(d: &mut Map<String, Value>, mut f: impl FnMut(&mut Value)) {
    for name in ["interval_index", "authorityEpoch"] {
        if let Some(v) = d.get_mut(name) {
            f(v);
        }
    }
    if let Some(Value::Object(digest)) = d.get_mut("behavioralDigest") {
        for name in ["apiCalls", "tokensConsumed", "resourcesTotal"] {
            if let Some(v) = digest.get_mut(name) {
                f(v);
            }
        }
    }
}

/// The signed body for the wire rules, with a negative zero in a member that
/// must be a whole number put as `false`, so the rules refuse it at that
/// member's place in their order: the reference reads `-0.0` as a float,
/// which is no count. ([`read_request`] has already put back each `-0` it
/// can tell apart.) A negative zero in a member that may be any number is a
/// number like any other.
fn counts_as_read(d: &Map<String, Value>) -> Map<String, Value> {
    let mut body = strip_sidecars(d);
    for_each_count(&mut body, |v| {
        if negative_zero(v) {
            *v = Value::Bool(false);
        }
    });
    body
}

/// True when a JSON value takes roughly at most `limit` bytes and nests at
/// most `depth` deep: each string its length in characters and 2, each other
/// scalar 8, each object 2 and each of its names its length and 4, each list
/// 2 and 1 for each item. It stops as soon as the budget runs out, so it
/// never walks a large value. This is the reference's `_fits`.
#[allow(dead_code)]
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
        .then(|| "lineage items must be signed openings of at most 12 KiB".into())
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
#[allow(dead_code)]
pub fn shape_problem(request: &Value) -> Option<ShapeProblem> {
    crate::nesting::deep_guard!(Some(ShapeProblem::Schema(crate::nesting::TOO_DEEP.into())); request);
    let Some(d) = request.as_object() else {
        return Some(ShapeProblem::Schema(
            "heartbeat request must be a dict".into(),
        ));
    };
    let found = lineage::heartbeat_request_problem(&Value::Object(counts_as_read(d)));
    let about_predecessor = |why: &str| {
        d.get("predecessor")
            .and_then(lineage::predecessor_problem)
            .is_some_and(|p| p == why)
    };
    // The time is read last of all; "issued_at is required" comes early.
    let checked_later = |why: &str| why.starts_with("issued_at must be") || about_predecessor(why);
    match found {
        Some(why) if !checked_later(&why) => return Some(ShapeProblem::of(why, d)),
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
    found.map(|why| ShapeProblem::of(why, d))
}

/// Why a well formed heartbeat does not fit its place in its session, or
/// None: a session's first heartbeat has nothing to reveal, and only that
/// one names the session it follows. The vitals service asks this after
/// [`shape_problem`]. (A proof of a copied key does not: it checks openings
/// on their own.)
#[allow(dead_code)]
pub fn first_heartbeat_problem(d: &Map<String, Value>) -> Option<&'static str> {
    crate::nesting::deep_guard!(None; d);
    if d.get("interval_index").and_then(Value::as_u64) == Some(0) {
        if d.contains_key("canaryReveal") || d.contains_key("canaryEarlierReveals") {
            return Some("a session's first heartbeat has no canary reveal");
        }
        if d.contains_key("sessionEnd") {
            return Some("a session's first heartbeat cannot be its last");
        }
    } else if d.contains_key("predecessor") {
        return Some("only a session's first heartbeat names a predecessor");
    } else if ["sessionKey", "sessionMldsaKey", "restartCommitment"]
        .iter()
        .any(|k| d.contains_key(*k))
    {
        return Some("only a session's first heartbeat names its session key");
    }
    let follows = d.get("predecessor").is_some_and(Value::is_object);
    let first = d.get("interval_index").and_then(Value::as_u64) == Some(0);
    if d.contains_key("predecessorReveal") && !(follows && first) {
        return Some("only a first heartbeat that follows a session shows that session's secret");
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
#[allow(dead_code)]
pub fn action_root(leaf_hashes: &[&str]) -> Option<String> {
    let hashes: Option<Vec<_>> = leaf_hashes.iter().map(|h| merkle::decode_hash(h)).collect();
    Some(merkle::encode_multibase(
        &merkle::action_root_from_leaf_hashes(&hashes?),
    ))
}

/// Why a well formed heartbeat's `actionMerkleRoot` is not the root over its
/// `actionLeafHashes`, or None. A heartbeat without leaf hashes is refused
/// when `require_leaf_hashes` is set. Without the setting it passes, because
/// its root cannot be checked. Ask [`shape_problem`] first.
#[allow(dead_code)]
pub fn action_root_problem(
    d: &Map<String, Value>,
    require_leaf_hashes: bool,
) -> Option<&'static str> {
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
        d.get("interval_index")
            .and_then(Value::as_u64)
            .map_or(Value::Null, Value::from),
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
            d.get("authorityEpoch")
                .and_then(Value::as_u64)
                .map_or(Value::Null, Value::from),
        );
    }
    for name in [
        "actionLeafHashes",
        "audience",
        "authorityStateDigest",
        "predecessor",
        "sessionKey",
        "sessionMldsaKey",
        "restartCommitment",
        "predecessorReveal",
        "sessionEnd",
    ] {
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
#[allow(dead_code)]
pub fn content_digest(d: &Map<String, Value>, include_audience: bool) -> String {
    crate::nesting::deep_guard!(String::new(); d);
    let body = Value::Object(content_members(d, include_audience));
    Sha256::digest(crate::jcs::canonicalize(&body))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A heartbeat as it arrived (its sidecars left out) as JCS text, when that
/// is at most [`MAX_EVIDENCE_BYTES`] long; else None. A vitals service keeps it as
/// evidence of a broken chain.
#[allow(dead_code)]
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
#[allow(dead_code)]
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
#[allow(dead_code)]
pub fn signature_precheck(d: &Map<String, Value>, subject_did: &str) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(SIGNATURE_INVALID); d);
    let proofs = d.get("proof").map(proofs_in).unwrap_or_default();
    if proofs.is_empty() || !proofs.iter().all(Value::is_object) {
        return Some(SIGNATURE_MISSING);
    }
    proofs
        .iter()
        .filter_map(Value::as_object)
        .find_map(|proof| proof_precheck(proof, subject_did))
}

fn proof_precheck(proof: &Map<String, Value>, subject_did: &str) -> Option<&'static str> {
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
#[allow(dead_code)]
pub fn did_key_public_key(did: &str) -> Option<Vec<u8>> {
    if !did.starts_with("did:key:") {
        return None;
    }
    crate::authority_state::did_key_ed25519(did)
        .filter(|key| proof_json::ed25519_public_key_problem(key).is_none())
}

/// Whether a heartbeat's eddsa-jcs-2022 proof verifies under `public_key`. A
/// second proof beside it is not looked at: this is for evidence that the
/// Ed25519 key signed something, and [`signature_problem`] is the check of a
/// heartbeat. The sidecars are not part of what is signed. A malformed proof, a key or
/// a signature the strict rules refuse: no.
#[allow(dead_code)]
pub fn signature_verifies(d: &Map<String, Value>, public_key: &[u8]) -> bool {
    crate::nesting::deep_guard!(false; d);
    let subject = d.get("subject_did").and_then(Value::as_str);
    signature_answer(
        d,
        subject.unwrap_or_default(),
        public_key,
        SecondProof::Skipped.with_key(None),
    )
    .is_none()
}

/// What `rule` finds wrong with a heartbeat's proofs under the agent's keys.
fn signature_answer(
    d: &Map<String, Value>,
    subject_did: &str,
    public_key: &[u8],
    rule: ProofRule<'_>,
) -> Option<&'static str> {
    let Ok(key) = <&[u8; 32]>::try_from(public_key) else {
        return Some(SIGNATURE_INVALID);
    };
    let signed = Value::Object(strip_sidecars(d));
    crate::record_proof::signature_problem(&signed, subject_did, key, rule)
        .map(|problem| problem.reason(SIGNATURE_INVALID))
}

/// Why a heartbeat's signature does not show that its agent sent it, or
/// None. `key` is the agent's Ed25519 key, None when it could not be found,
/// and `rule` says whether both signatures are asked for, with the agent's
/// ML-DSA key. The
/// order is the reference's: [`signature_precheck`], then the key, then the
/// signature itself. A did:key agent has one key, the one its DID carries:
/// any other key given for it is refused, and so is a did:key that carries
/// no key the strict rules take.
#[allow(dead_code)]
pub fn signature_problem(
    d: &Map<String, Value>,
    subject_did: &str,
    key: Option<&[u8]>,
    rule: ProofRule<'_>,
) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(SIGNATURE_INVALID); d);
    if let Some(reason) = signature_precheck(d, subject_did) {
        return Some(reason);
    }
    let Some(key) = key else {
        return Some(SIGNATURE_KEY_UNRESOLVED);
    };
    if subject_did.starts_with("did:key:") {
        match did_key_public_key(subject_did) {
            None => return Some(SIGNATURE_KEY_UNRESOLVED),
            Some(own) if own.as_slice() != key => return Some(SIGNATURE_INVALID),
            Some(_) => {}
        }
    }
    signature_answer(d, subject_did, key, rule)
}

/// What the agent's key signs for a heartbeat `body` (its signed body, no
/// proof): the unsigned proof, and the 64 bytes to sign.
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub struct ToSign {
    pub proof: Map<String, Value>,
    pub signing_input: [u8; 64],
}

/// The ML-DSA key that makes a heartbeat's second signature, and the
/// verification method its proof names.
#[derive(Debug, Clone, PartialEq)]
pub struct MldsaSigner {
    pub public_key: Vec<u8>,
    pub level: crate::pq::MlDsaLevel,
    pub verification_method: String,
}

/// The second proof of `body` without its value, and the bytes the agent's
/// ML-DSA key signs for it. Dated as [`prepare_signature`]'s.
pub fn prepare_second_signature(
    body: &Map<String, Value>,
    signer: &MldsaSigner,
) -> Result<(Map<String, Value>, Vec<u8>)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    let first = prepare_signature(body, &signer.verification_method)?;
    let created = first.proof["created"].as_str().unwrap_or_default();
    crate::hybrid::mldsa_to_sign(
        &Value::Object(body.clone()),
        signer.level,
        &signer.verification_method,
        created,
    )
}

/// `body` with both proofs, from the two signatures its signer gave:
/// [`attach_signature`] for the first, and the ML-DSA one checked the same
/// way under the agent's own ML-DSA key.
pub fn attach_both_signatures(
    body: &Map<String, Value>,
    verification_method: &str,
    signature: &[u8],
    public_key: &[u8],
    second: &MldsaSigner,
    mldsa_signature: &[u8],
) -> Result<Map<String, Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    let mut signed = attach_signature(body, verification_method, signature, public_key)?;
    let (proof, _) = prepare_second_signature(body, second)?;
    let proof = crate::hybrid::attach_mldsa(proof, second.level, mldsa_signature)?;
    signed.insert(
        "proof".into(),
        Value::Array(vec![signed["proof"].clone(), proof]),
    );
    let subject = body
        .get("subject_did")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if signature_precheck(&signed, subject).is_some() {
        return Err(refuse("the proof does not name the agent's key"));
    }
    let rule = ProofRule::both(&second.public_key);
    if signature_answer(&signed, subject, public_key, rule).is_some() {
        return Err(refuse(
            "the ML-DSA signature does not verify under the agent's ML-DSA key",
        ));
    }
    Ok(signed)
}

/// The unsigned proof for `body` under `verification_method`, dated at the
/// body's `issued_at` in whole seconds, and the bytes to sign. The same proof
/// and bytes as the reference's `HeartbeatRequest.sign`.
#[allow(dead_code)]
pub fn prepare_signature(body: &Map<String, Value>, verification_method: &str) -> Result<ToSign> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    if body.contains_key("proof")
        || lineage::SIDECAR_FIELDS
            .iter()
            .any(|f| body.contains_key(*f))
    {
        return Err(refuse(
            "the body to sign holds no proof, authorityState or lineage",
        ));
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
/// is sent. For a did:key agent `public_key` must be the key its DID
/// carries; for any other DID it is the key the agent was started with.
fn checked(signed: Map<String, Value>, public_key: &[u8]) -> Result<Map<String, Value>> {
    let subject = signed
        .get("subject_did")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if subject.starts_with("did:key:") && did_key_public_key(subject).as_deref() != Some(public_key)
    {
        return Err(refuse("the agent's key is not the one its DID carries"));
    }
    if signature_precheck(&signed, subject).is_some() {
        return Err(refuse("the proof does not name the agent's key"));
    }
    if !signature_verifies(&signed, public_key) {
        return Err(refuse(
            "the signature does not verify under the agent's key",
        ));
    }
    Ok(signed)
}

/// `body` with the proof made from `signature`, the 64 bytes a signer gave
/// for [`prepare_signature`]'s signing input. The proof is made again from
/// the body here, so nothing the host held is trusted.
#[allow(dead_code)]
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
/// as [`attach_signature`]. Only the proof is taken from it: the answer is
/// `body` as the core wrote it with that proof, so a signer that wrote a
/// number another way (`1.0` for `1`) changes nothing that is sent.
#[allow(dead_code)]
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
    let mut out = body.clone();
    out.insert("proof".into(), signed["proof"].clone());
    checked(out, public_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SEED: [u8; 32] = [7; 32];

    /// The heartbeats of these tests carry the Ed25519 proof alone, unless a
    /// test says both.
    fn signature_problem(
        d: &Map<String, Value>,
        subject: &str,
        key: Option<&[u8]>,
    ) -> Option<&'static str> {
        super::signature_problem(d, subject, key, SecondProof::Skipped.with_key(None))
    }

    #[test]
    fn both_signatures_of_a_heartbeat_are_asked_for() {
        use crate::pq::{MlDsaKeyPair, MlDsaLevel};
        let (b, method) = (body(), crate::verification_method::ed25519_method(&did()));
        let ml = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let other = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let second = MldsaSigner {
            public_key: ml.public_key(),
            level: ml.level(),
            verification_method: format!("{}#key-2", did()),
        };
        let first = key().sign(&prepare_signature(&b, &method).unwrap().signing_input);
        let input = prepare_second_signature(&b, &second).unwrap().1;
        let public = key().public_key();
        let sign = |with: &MlDsaKeyPair| {
            let signature = with.sign(&input).unwrap();
            attach_both_signatures(&b, &method, &first, &public, &second, &signature)
        };
        // A signer that used another ML-DSA key is found before it is sent.
        assert!(sign(&other).is_err());
        let both = sign(&ml).unwrap();
        assert_eq!(shape_problem(&Value::Object(both.clone())), None);
        let check = |d: &Map<String, Value>, rule| {
            super::signature_problem(d, &did(), Some(&public[..]), rule)
        };
        let (good, wrong) = (ml.public_key(), other.public_key());
        assert_eq!(check(&both, ProofRule::both(&good)), None);
        assert_eq!(
            check(&both, ProofRule::both(&wrong)),
            Some(SIGNATURE_INVALID)
        );
        let no_key = SecondProof::Required.with_key(None);
        assert_eq!(check(&both, no_key), Some("mldsa_key_missing"));
        assert_eq!(
            check(&signed(), ProofRule::both(&good)),
            Some("post_quantum_required")
        );
        // The opt-out reads either one, and a changed body is refused.
        let one = SecondProof::Skipped.with_key(None);
        assert_eq!(check(&both, one), None);
        let mut changed = both.clone();
        changed.insert("interval_index".into(), json!(1));
        assert_eq!(check(&changed, one), Some(SIGNATURE_INVALID));
        assert_eq!(
            check(&changed, ProofRule::both(&good)),
            Some(SIGNATURE_INVALID)
        );
        // The Ed25519 signature twice is no second signature.
        let mut twice = both.clone();
        twice["proof"][1] = both["proof"][0].clone();
        assert_eq!(
            check(&twice, ProofRule::both(&good)),
            Some(SIGNATURE_INVALID)
        );
    }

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
                "resourcesAccessed": []},
            "actionLeafHashes": [],
            "audience": "did:web:vitals.example.com",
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
        // Another key handed over for a did:key agent is refused, even when
        // the heartbeat verifies under it: the DID carries the one key.
        let other = crate::keys::Ed25519KeyPair::from_seed_slice(&[8; 32]).unwrap();
        let b = body();
        let method = crate::verification_method::ed25519_method(&did());
        let to_sign = prepare_signature(&b, &method).unwrap();
        let proof =
            proof_json::attach(&to_sign.proof, &other.sign(&to_sign.signing_input)).unwrap();
        let mut by_other = b.clone();
        by_other.insert("proof".into(), proof);
        assert!(signature_verifies(&by_other, &other.public_key()));
        assert_eq!(
            signature_problem(&by_other, &did(), Some(&other.public_key())),
            Some(SIGNATURE_INVALID)
        );
        assert_eq!(
            signature_problem(&s, &did(), Some(&other.public_key())),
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

    /// A signer that writes a whole number another way signs the same bytes,
    /// but what is sent is the core's own body.
    #[test]
    fn what_is_sent_is_the_core_body_with_the_signers_proof() {
        let b = body();
        let good = serde_json::to_string(&Value::Object(signed())).unwrap();
        for (from, to) in [
            ("\"interval_index\":0", "\"interval_index\":0.0"),
            ("\"interval_index\":0", "\"interval_index\":-0"),
            ("\"apiCalls\":0", "\"apiCalls\":0.0"),
        ] {
            assert!(good.contains(from), "{from}");
            let text = good.replacen(from, to, 1);
            let given: Value = serde_json::from_str(&text).unwrap();
            let out = check_signed(&given, &b, &key().public_key()).unwrap();
            let mut want = b.clone();
            want.insert("proof".into(), given["proof"].clone());
            assert_eq!(out, want, "{to}");
            assert_eq!(out["interval_index"], json!(0));
            assert!(out["interval_index"].is_u64());
            assert_eq!(shape_problem(&Value::Object(out)), None, "{to}");
        }
    }

    /// For a did:key agent the key given must be the key its DID carries,
    /// even when the signature was made with the key given.
    #[test]
    fn the_key_given_must_be_the_key_of_the_did() {
        let b = body();
        let method = crate::verification_method::ed25519_method(&did());
        let other = crate::keys::Ed25519KeyPair::from_seed_slice(&[8; 32]).unwrap();
        let to_sign = prepare_signature(&b, &method).unwrap();
        let signature = other.sign(&to_sign.signing_input);
        let e = attach_signature(&b, &method, &signature, &other.public_key()).unwrap_err();
        assert!(e.to_string().contains("not the one its DID carries"), "{e}");
        let mut given = b.clone();
        given.insert(
            "proof".into(),
            proof_json::attach(&to_sign.proof, &signature).unwrap(),
        );
        assert!(check_signed(&Value::Object(given), &b, &other.public_key()).is_err());
        // The agent's own key still signs.
        assert!(attach_signature(
            &b,
            &method,
            &key().sign(&to_sign.signing_input),
            &key().public_key()
        )
        .is_ok());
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
        d.insert("lineage".into(), json!([{"a": "x".repeat(25_000)}]));
        assert_eq!(
            shape_problem(&Value::Object(d.clone())).unwrap().reason(),
            "schema_invalid:lineage items must be signed openings of at most 12 KiB"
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
            assert_eq!(
                action_root_problem(&d, true),
                Some(ACTION_MERKLE_ROOT_MISMATCH)
            );
        }
        // A leaf hash in another spelling, or of another length.
        let padded = format!("{}=", texts[0]);
        let bits = format!("{}B", &texts[0][..43]);
        let short = &texts[0][..40];
        for bad in [
            padded.as_str(),
            bits.as_str(),
            short,
            "",
            "zAAAA",
            root.trim_start_matches('u'),
        ] {
            d.insert("actionLeafHashes".into(), json!([texts[0], bad]));
            assert_eq!(
                action_root_problem(&d, true),
                Some(ACTION_LEAF_HASHES_INVALID),
                "{bad}"
            );
        }
        d.insert("actionLeafHashes".into(), json!("x"));
        assert_eq!(
            action_root_problem(&d, true),
            Some(ACTION_LEAF_HASHES_INVALID)
        );
        d.remove("actionLeafHashes");
        assert_eq!(
            action_root_problem(&d, true),
            Some(ACTION_LEAF_HASHES_MISSING)
        );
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
        big.insert("x".into(), json!("y".repeat(25_000)));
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
        assert_eq!(
            read_request(&format!("{{\"a\": {deep}}}")),
            Err(BODY_NOT_JSON)
        );
        let twice = read_request("{\"a\": 1, \"a\": 2}").unwrap();
        assert_eq!(twice["a"], json!(2));
        for text in [
            "{\"a\": -0}",
            "{\"a\": -0.0}",
            "{\"a\": -1e-400}",
            "{\"a\": 1e-400}",
        ] {
            assert!(read_request(text).is_ok(), "{text}");
        }
    }

    /// A count written as `-0` is the whole number 0, as the reference reads
    /// it. Written as `-0.0` it is a float, which is no count. Elsewhere a
    /// negative zero is a number like any other.
    #[test]
    fn a_count_written_as_a_negative_zero() {
        let text = serde_json::to_string(&Value::Object(signed())).unwrap();
        let shape = |from: &str, to: &str| {
            assert!(text.contains(from), "{from}");
            let d = read_request(&text.replacen(from, to, 1)).unwrap();
            shape_problem(&Value::Object(d)).map(|p| p.reason())
        };
        for (from, to) in [
            ("\"interval_index\":0", "\"interval_index\":-0.0"),
            ("\"interval_index\":0", "\"interval_index\":-1e-400"),
            ("\"apiCalls\":0", "\"apiCalls\":-0.0"),
            ("\"tokensConsumed\":0", "\"tokensConsumed\":-0E3"),
            (
                "\"interval_index\":0",
                "\"interval_index\":0,\"authorityEpoch\":-0.0",
            ),
            // Once -0.0 is written anywhere, a -0 count cannot be told apart.
            ("\"interval_index\":0", "\"interval_index\":-0,\"x\":-0.0"),
        ] {
            let reason = shape(from, to).unwrap();
            assert!(reason.starts_with("schema_invalid:"), "{to}: {reason}");
        }
        for (from, to) in [
            ("\"interval_index\":0", "\"interval_index\":-0"),
            ("\"apiCalls\":0", "\"apiCalls\":-0"),
            (
                "\"interval_index\":0",
                "\"interval_index\":0,\"authorityEpoch\":-0",
            ),
            ("\"interval_index\":0", "\"interval_index\":0,\"x\":-0.0"),
            (
                "\"interval_index\":0",
                "\"interval_index\":0,\"authorityState\":{\"a\":-0.0}",
            ),
        ] {
            assert_eq!(shape(from, to), None, "{to}");
        }
        // A heartbeat that reaches the core already read: a negative zero
        // count cannot be told from -0.0, so it is refused.
        let mut d = signed();
        d.insert("interval_index".into(), json!(-0.0));
        assert!(shape_problem(&Value::Object(d))
            .unwrap()
            .reason()
            .starts_with("schema_invalid:interval_index"));
    }

    #[test]
    fn a_canary_problem_is_known_by_its_member() {
        let with = |name: &str, v: Value| {
            let mut d = body();
            d.insert(name.into(), v);
            shape_problem(&Value::Object(d)).unwrap().reason()
        };
        for name in CANARY_MEMBERS {
            for bad in [json!("u"), json!(5), json!([]), json!(["u"])] {
                assert!(
                    with(name, bad.clone()).starts_with("canary_chain_error:"),
                    "{name} {bad}"
                );
            }
        }
        assert!(with("interval_index", json!(-1)).starts_with("schema_invalid:"));
        assert!(with("actionMerkleRoot", json!(5)).starts_with("schema_invalid:"));
    }
}

#[cfg(test)]
#[path = "heartbeat_request_python_check.rs"]
mod python_check;
