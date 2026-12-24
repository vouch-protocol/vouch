//! A public log: its entries, its signed tree head, and the two checks a
//! reader makes.
//!
//! The log keeps one 32-byte digest per entry, in order, in the tree of
//! [`crate::merkle`]. From time to time the log signs a tree head: the log's
//! name, its size and its root. A reader then asks for two proofs:
//!
//! - an inclusion proof, that an entry is in the tree a head signs;
//! - a consistency proof, that an older head's tree is the start of a newer
//!   head's tree, so nothing was taken out or changed.
//!
//! Every check takes the log's key and checks the head's signature first. The
//! proof must name a key of the head's issuer. When the reader names the log
//! it expects, the head must name the same log.
//!
//! To see that a log shows everyone the same tree, readers compare heads. Two
//! heads of one size with different roots fail [`check_consistency`], and that
//! pair of signed heads is the evidence.
//!
//! The reference is `vouch/accountability/transparency.py`.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::merkle::{self, Hash};
use crate::rule_request::object;

pub const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
pub const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";

/// The credential type of a signed tree head.
pub const SIGNED_TREE_HEAD_TYPE: &str = "SignedTreeHead";

/// The head is not a signed tree head of this key, or cannot be read.
pub const REASON_INVALID_STH: &str = "invalid_signed_tree_head";
/// The head is for another log than the one the reader names, or two heads
/// are for two logs.
pub const REASON_STH_MISMATCH: &str = "sth_mismatch";
/// The entry is not at that place in the tree the head signs.
pub const REASON_INCLUSION_FAILED: &str = "inclusion_failed";
/// The older tree is not the start of the newer tree.
pub const REASON_CONSISTENCY_FAILED: &str = "consistency_failed";
/// The newer head is smaller than the older one.
pub const REASON_TREE_SHRANK: &str = "tree_shrank";

/// The digest a log keeps for an entry given as bytes: SHA-256 of them. Text
/// is given as its UTF-8 bytes.
pub fn entry_digest(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// The digest a log keeps for a record (a JSON object): SHA-256 of its
/// canonical JSON (JCS).
pub fn record_digest(record: &Value) -> Result<Hash> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); record);
    if !record.is_object() {
        return Err(CoreError::Json(
            "a log entry given as JSON must be an object".into(),
        ));
    }
    Ok(entry_digest(&crate::jcs::canonicalize(record)))
}

/// What a signed tree head says, once its signature is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeHead {
    /// The DID that signed it.
    pub issuer: String,
    /// The log it names, when it names one.
    pub log_id: Option<String>,
    pub tree_size: u64,
    pub root: Hash,
}

/// A tree head before it is signed, with the members in the reference's
/// order.
pub fn unsigned_tree_head(
    issuer: &str,
    log_id: &str,
    tree_size: u64,
    root: &Hash,
    valid_from: &str,
    credential_id: &str,
) -> Value {
    json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", SIGNED_TREE_HEAD_TYPE],
        "id": credential_id,
        "issuer": issuer,
        "validFrom": valid_from,
        "credentialSubject": {
            "logId": log_id,
            "treeSize": tree_size,
            "rootHash": merkle::encode_multibase(root),
        },
    })
}

/// Refuse a signer whose key cannot sign for the head's issuer: the
/// verification method must name a key of the issuer, and a did:key issuer
/// must be the seed's own key.
fn check_signer(issuer: &str, verification_method: &str, seed: Option<&[u8]>) -> Result<()> {
    if !crate::verification_method::ed25519_method_names(verification_method, issuer) {
        return Err(CoreError::Json(
            "the verificationMethod must name a key of the signer's DID".into(),
        ));
    }
    if let (Some(seed), Some(named)) = (seed, crate::authority_state::did_key_ed25519(issuer)) {
        let pair = crate::keys::Ed25519KeyPair::from_seed_slice(seed)?;
        if pair.public_key().as_slice() != named.as_slice() {
            return Err(CoreError::Json(
                "the seed is not the key of the signer's did:key".into(),
            ));
        }
    }
    Ok(())
}

/// Sign a tree head made by [`unsigned_tree_head`] with an Ed25519 seed. The
/// proof names `verification_method`, which must be a key of the head's
/// issuer, and is dated `created`.
pub fn sign_tree_head(
    head: &Value,
    seed: &[u8],
    verification_method: &str,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); head);
    let issuer = crate::credentials::issuer_did(head)
        .ok_or_else(|| CoreError::Json("the tree head names no issuer".into()))?;
    check_signer(issuer, verification_method, Some(seed))?;
    data_integrity::sign(
        head,
        seed,
        &BuildProofOptions::new(verification_method, created),
    )
}

/// Whether a credential's `type` names a signed tree head: the type itself,
/// or a list that holds it.
fn is_tree_head_type(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(t)) => t == SIGNED_TREE_HEAD_TYPE,
        Some(Value::Array(types)) => types
            .iter()
            .any(|t| t.as_str() == Some(SIGNED_TREE_HEAD_TYPE)),
        _ => false,
    }
}

/// Check a signed tree head given as text. The text is read strictly: a name
/// twice in one object, or a whole number outside 64 bits, is refused. See
/// [`verify_tree_head`].
pub fn verify_tree_head_text(
    text: &str,
    log_public_key: &[u8],
    log_id: Option<&str>,
) -> core::result::Result<TreeHead, &'static str> {
    let Ok(head) = crate::authority_state::parse_json_no_duplicates(text) else {
        return Err(REASON_INVALID_STH);
    };
    verify_tree_head(&head, log_public_key, log_id)
}

/// Check a signed tree head: its type, a proof bound to its issuer, the
/// signature under `log_public_key` (for a did:key issuer, that key must be
/// the issuer's own), a size from 0 to 2^53 and an exact root.
/// A head of size 0 must have the root of no entries. With `log_id`, the head
/// must name that log, else [`REASON_STH_MISMATCH`]. Any other fault is
/// [`REASON_INVALID_STH`].
///
/// Read a head from outside with [`verify_tree_head_text`], or with
/// [`crate::authority_state::parse_json_no_duplicates`], so that every reader
/// sees the same signed values.
pub fn verify_tree_head(
    head: &Value,
    log_public_key: &[u8],
    log_id: Option<&str>,
) -> core::result::Result<TreeHead, &'static str> {
    crate::nesting::deep_guard!(Err(REASON_INVALID_STH); head);
    let invalid = Err(REASON_INVALID_STH);
    let Some(members) = head.as_object() else {
        return invalid;
    };
    if !is_tree_head_type(members.get("type")) {
        return invalid;
    }
    let Some(issuer) = crate::credentials::issuer_did(head) else {
        return invalid;
    };
    let bound = members
        .get("proof")
        .is_some_and(|proof| crate::credentials::proof_bound_to_issuer(proof, issuer));
    if !bound
        || !matches!(
            crate::proof_json::verify_eddsa(head, log_public_key),
            Ok(true)
        )
    {
        return invalid;
    }
    // A did:key issuer is its own key: a head signed by any other key is not
    // that issuer's head.
    if crate::authority_state::did_key_ed25519(issuer)
        .is_some_and(|named| named.as_slice() != log_public_key)
    {
        return invalid;
    }
    let Some(subject) = members.get("credentialSubject").and_then(Value::as_object) else {
        return invalid;
    };
    let Some(tree_size) = subject.get("treeSize").and_then(merkle::whole_number) else {
        return invalid;
    };
    let Some(root) = subject
        .get("rootHash")
        .and_then(Value::as_str)
        .and_then(merkle::decode_hash)
    else {
        return invalid;
    };
    if tree_size == 0 && !merkle::same_hash(&root, &merkle::empty_tree_hash()) {
        return invalid;
    }
    let head_log = match subject.get("logId") {
        None => None,
        Some(Value::String(name)) if !name.is_empty() => Some(name.clone()),
        Some(_) => return invalid,
    };
    if log_id.is_some_and(|wanted| head_log.as_deref() != Some(wanted)) {
        return Err(REASON_STH_MISMATCH);
    }
    Ok(TreeHead {
        issuer: issuer.to_string(),
        log_id: head_log,
        tree_size,
        root,
    })
}

/// A proof given as a JSON list of multibase hashes, read strictly. None when
/// it is not a list, or one item is not an exact 32-byte hash.
fn proof_hashes(proof: &Value) -> Option<Vec<Hash>> {
    proof
        .as_array()?
        .iter()
        .map(|item| item.as_str().and_then(merkle::decode_hash))
        .collect()
}

/// Whether the entry with this digest is at `index` in the tree a checked
/// head signs, by the audit path `proof` (a JSON list of multibase hashes).
pub fn inclusion_holds(head: &TreeHead, digest: &Hash, index: u64, proof: &Value) -> bool {
    crate::nesting::deep_guard!(false; proof);
    proof_hashes(proof).is_some_and(|path| {
        merkle::verify_inclusion(digest, index, head.tree_size, &path, &head.root)
    })
}

/// Whether the entry with this digest is at `index` in the log that `head`
/// signs. None when it is, else the reason. The head is checked first, with
/// [`verify_tree_head`].
pub fn check_inclusion(
    digest: &Hash,
    index: u64,
    head: &Value,
    proof: &Value,
    log_public_key: &[u8],
    log_id: Option<&str>,
) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(REASON_INVALID_STH); head, proof);
    match verify_tree_head(head, log_public_key, log_id) {
        Err(reason) => Some(reason),
        Ok(head) => {
            (!inclusion_holds(&head, digest, index, proof)).then_some(REASON_INCLUSION_FAILED)
        }
    }
}

/// Whether the older checked head's tree is the start of the newer one's, by
/// the consistency proof `proof` (a JSON list of multibase hashes). None when
/// it is, else the reason. Two heads must name the same log and issuer.
pub fn consistency_between(old: &TreeHead, new: &TreeHead, proof: &Value) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(REASON_CONSISTENCY_FAILED); proof);
    if old.log_id != new.log_id || old.issuer != new.issuer {
        return Some(REASON_STH_MISMATCH);
    }
    if new.tree_size < old.tree_size {
        return Some(REASON_TREE_SHRANK);
    }
    let holds = proof_hashes(proof).is_some_and(|path| {
        merkle::verify_consistency(old.tree_size, new.tree_size, &path, &old.root, &new.root)
    });
    (!holds).then_some(REASON_CONSISTENCY_FAILED)
}

/// Whether the log an older head signs is the start of the log a newer head
/// signs. None when it is, else the reason. Both heads are checked first,
/// with [`verify_tree_head`].
pub fn check_consistency(
    old_head: &Value,
    new_head: &Value,
    proof: &Value,
    log_public_key: &[u8],
    log_id: Option<&str>,
) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(REASON_INVALID_STH); old_head, new_head, proof);
    let old = match verify_tree_head(old_head, log_public_key, log_id) {
        Ok(head) => head,
        Err(reason) => return Some(reason),
    };
    let new = match verify_tree_head(new_head, log_public_key, log_id) {
        Ok(head) => head,
        Err(reason) => return Some(reason),
    };
    consistency_between(&old, &new, proof)
}

// ---------------------------------------------------------------------------
// Reading requests
// ---------------------------------------------------------------------------

fn refused(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

/// A member that must be a text that is not empty.
fn text_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    match members.get(name) {
        Some(Value::String(text)) if !text.is_empty() => Ok(text),
        _ => Err(refused(format!(
            "\"{name}\" must be a text that is not empty"
        ))),
    }
}

/// A signed head as the text received. Any text will do: one that cannot be
/// read is a head that fails, never an error.
fn head_text_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| refused(format!("\"{name}\" must be the signed tree head as text")))
}

/// A member that may be left out or null, and is otherwise a text that is
/// not empty.
fn optional_text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => text_member(members, name).map(Some),
    }
}

/// A member that must be a text holding a protocol time.
fn time_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    let text = text_member(members, name)?;
    crate::time::parse_protocol_time_ns(text)
        .map_err(|_| refused(format!("\"{name}\" must be a protocol time")))?;
    Ok(text)
}

/// The log's Ed25519 public key: 32 bytes in standard base64, and a key the
/// strict rules take.
fn public_key_member(members: &Map<String, Value>, name: &str) -> Result<Vec<u8>> {
    let key = members
        .get(name)
        .and_then(Value::as_str)
        .and_then(|text| STANDARD.decode(text).ok())
        .filter(|key| key.len() == 32)
        .ok_or_else(|| {
            refused(format!(
                "\"{name}\" is required: the log's Ed25519 public key, 32 bytes in standard base64"
            ))
        })?;
    if let Some(problem) = crate::proof_json::ed25519_public_key_problem(&key) {
        return Err(refused(format!("\"{name}\": {problem}")));
    }
    Ok(key)
}

/// A member that must be a JSON list (a proof).
fn list_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    match members.get(name) {
        Some(list @ Value::Array(_)) => Ok(list),
        _ => Err(refused(format!("\"{name}\" must be a list"))),
    }
}

/// The digest of the entry a request gives: exactly one of `entry` (the JSON
/// text of a record), `entryText` (text, hashed as its UTF-8 bytes),
/// `entryBytes` (standard base64) and, where `digest_allowed`, `digest` (the
/// entry's digest in multibase).
fn requested_digest(members: &Map<String, Value>, digest_allowed: bool) -> Result<Hash> {
    let mut names = ["entry", "entryText", "entryBytes", "digest"]
        .into_iter()
        .filter(|name| members.contains_key(*name));
    let (Some(name), None) = (names.next(), names.next()) else {
        return Err(refused(if digest_allowed {
            "give exactly one of \"entry\", \"entryText\", \"entryBytes\" and \"digest\""
        } else {
            "give exactly one of \"entry\", \"entryText\" and \"entryBytes\""
        }));
    };
    let Some(text) = members.get(name).and_then(Value::as_str) else {
        return Err(refused(format!("\"{name}\" must be a text")));
    };
    match name {
        "entry" => record_digest(&crate::authority_state::parse_json_no_duplicates(text)?),
        "entryText" => Ok(entry_digest(text.as_bytes())),
        "entryBytes" => STANDARD
            .decode(text)
            .map(|bytes| entry_digest(&bytes))
            .map_err(|_| refused("\"entryBytes\" must be standard base64")),
        _ => merkle::hash_member(members, "digest"),
    }
}

/// The place of an entry: a JSON whole number. None for a whole number that
/// is no place in any log (below 0 or above 2^53). Anything else is an error.
fn requested_index(members: &Map<String, Value>) -> Result<Option<u64>> {
    match members.get("index") {
        Some(index @ Value::Number(n)) if n.is_i64() || n.is_u64() => {
            Ok(merkle::whole_number(index))
        }
        _ => Err(refused("\"index\" must be a whole number")),
    }
}

/// Who signs, from `{"did", "verificationMethod", "created", "seed": base64 |
/// null}`. The seed is kept in memory that is wiped.
struct HeadSigner<'a> {
    did: &'a str,
    verification_method: &'a str,
    created: &'a str,
    seed: Option<Zeroizing<Vec<u8>>>,
}

fn signer_member(members: &Map<String, Value>) -> Result<HeadSigner<'_>> {
    let signer = members
        .get("signer")
        .ok_or_else(|| refused("\"signer\" is required"))?;
    let fields =
        object(signer, &["did", "verificationMethod", "created", "seed"]).map_err(|_| {
            refused("\"signer\" must be an object with did, verificationMethod, created and seed")
        })?;
    let seed = match fields.get("seed") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let mut seed = Zeroizing::new(Vec::with_capacity(48));
            STANDARD
                .decode_vec(text, &mut seed)
                .map_err(|_| refused("\"seed\" must be standard base64"))?;
            if seed.len() != 32 {
                return Err(refused("\"seed\" must be a 32-byte Ed25519 seed"));
            }
            Some(seed)
        }
        Some(_) => return Err(refused("\"seed\" must be standard base64 or null")),
    };
    let signer = HeadSigner {
        did: text_member(fields, "did")?,
        verification_method: text_member(fields, "verificationMethod")?,
        created: time_member(fields, "created")?,
        seed,
    };
    check_signer(
        signer.did,
        signer.verification_method,
        signer.seed.as_deref().map(Vec::as_slice),
    )?;
    Ok(signer)
}

/// The first `treeSize` digests of a request, or all of them when it gives
/// none. A size of 0 or past the end is an error.
fn requested_prefix<'a>(members: &Map<String, Value>, digests: &'a [Hash]) -> Result<&'a [Hash]> {
    let size = match members.get("treeSize") {
        None => digests.len() as u64,
        Some(_) => merkle::whole_member(members, "treeSize")?,
    };
    if size == 0 || size > digests.len() as u64 {
        return Err(refused(
            "\"treeSize\" must be from 1 to the number of digests",
        ));
    }
    Ok(&digests[..size as usize])
}

fn multibase_list(hashes: &[Hash]) -> Vec<String> {
    hashes.iter().map(|h| merkle::encode_multibase(h)).collect()
}

// ---------------------------------------------------------------------------
// The JSON rules
// ---------------------------------------------------------------------------

/// `{"entry": JSON text of a record | "entryText": text | "entryBytes":
/// base64}` to `{"digest": "u..."}`, the digest a log keeps for that entry.
pub(crate) fn entry_digest_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "entry", "entryText", "entryBytes"])?;
    let digest = requested_digest(members, false)?;
    Ok(json!({"digest": merkle::encode_multibase(&digest)}))
}

/// `{"digests": ["u..."]}` to `{"rootHash", "treeSize"}`. No digests give
/// the root of no entries, SHA-256 of nothing.
pub(crate) fn log_root_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "digests"])?;
    let digests = merkle::hash_list_member(members, "digests")?;
    let root = merkle::tree_hash(&digests);
    Ok(json!({"rootHash": merkle::encode_multibase(&root), "treeSize": digests.len()}))
}

/// `{"digests", "index", "treeSize"?}` to `{"proof": ["u..."], "treeSize"}`:
/// the audit path of the entry at `index`, in the log of all the digests or
/// of the first `treeSize`.
pub(crate) fn inclusion_proof_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "digests", "index", "treeSize"])?;
    let digests = merkle::hash_list_member(members, "digests")?;
    let tree = requested_prefix(members, &digests)?;
    let index = merkle::whole_member(members, "index")?;
    let leaves = merkle::leaf_hashes(tree);
    let path = usize::try_from(index)
        .ok()
        .and_then(|index| merkle::inclusion_proof_of_leaf_hashes(index, &leaves))
        .ok_or_else(|| refused("\"index\" is past the last entry of the tree"))?;
    Ok(json!({"proof": multibase_list(&path), "treeSize": tree.len()}))
}

/// `{"digests", "oldSize"}` to `{"proof": ["u..."]}`: the proof that the log
/// of the first `oldSize` digests is the start of the log of all of them.
/// `oldSize` is from 1 to the number of digests.
pub(crate) fn consistency_proof_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "digests", "oldSize"])?;
    let digests = merkle::hash_list_member(members, "digests")?;
    let old_size = merkle::whole_member(members, "oldSize")?;
    let proof = usize::try_from(old_size)
        .ok()
        .and_then(|old_size| merkle::consistency_proof(old_size, &digests))
        .ok_or_else(|| refused("\"oldSize\" must be from 1 to the number of digests"))?;
    Ok(json!({"proof": multibase_list(&proof)}))
}

/// `{"digests", "logId", "signer": {"did", "verificationMethod", "created",
/// "seed": base64 | null}, "validFrom"?, "credentialId"?}` to `{"document":
/// text, "signed"}`.
///
/// The head states the log's name, its size and its root, issued by the
/// signer's DID. `validFrom` is the signer's `created` unless given. With no
/// seed the head comes back unsigned (`signed: false`), for a key held
/// elsewhere to sign with the proof rules.
pub(crate) fn sign_tree_head_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &[
            "fn",
            "digests",
            "logId",
            "signer",
            "validFrom",
            "credentialId",
        ],
    )?;
    let digests = merkle::hash_list_member(members, "digests")?;
    let log_id = text_member(members, "logId")?;
    let signer = signer_member(members)?;
    let valid_from = match members.get("validFrom") {
        None | Some(Value::Null) => signer.created,
        Some(_) => time_member(members, "validFrom")?,
    };
    let credential_id = match optional_text(members, "credentialId")? {
        Some(id) => id.to_string(),
        None => crate::issuance::new_credential_id()?,
    };
    let head = unsigned_tree_head(
        signer.did,
        log_id,
        digests.len() as u64,
        &merkle::tree_hash(&digests),
        valid_from,
        &credential_id,
    );
    let (document, signed) = match &signer.seed {
        None => (head, false),
        Some(seed) => (
            sign_tree_head(&head, seed, signer.verification_method, signer.created)?,
            true,
        ),
    };
    let text = serde_json::to_string(&document).map_err(|e| refused(e.to_string()))?;
    Ok(json!({"document": text, "signed": signed}))
}

/// `{"treeHead": text, "logPublicKey": base64, "logId"?}` to `{"valid",
/// "reason", "issuer", "logId", "treeSize", "rootHash"}`. A head that fails
/// is `{"valid": false, "reason"}`.
pub(crate) fn verify_tree_head_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "treeHead", "logPublicKey", "logId"])?;
    let text = head_text_member(members, "treeHead")?;
    let key = public_key_member(members, "logPublicKey")?;
    let log_id = optional_text(members, "logId")?;
    Ok(match verify_tree_head_text(text, &key, log_id) {
        Ok(head) => json!({
            "valid": true,
            "reason": null,
            "issuer": head.issuer,
            "logId": head.log_id,
            "treeSize": head.tree_size,
            "rootHash": merkle::encode_multibase(&head.root),
        }),
        Err(reason) => json!({"valid": false, "reason": reason}),
    })
}

/// `{"entry": text | "entryText" | "entryBytes" | "digest": "u...", "index",
/// "treeHead": text, "proof": ["u..."], "logPublicKey", "logId"?}` to
/// `{"reason"}`. The reason is null only when the head is the log's, and the
/// entry is at `index` in the tree it signs. The head's signature is checked
/// first.
pub(crate) fn check_inclusion_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &[
            "fn",
            "entry",
            "entryText",
            "entryBytes",
            "digest",
            "index",
            "treeHead",
            "proof",
            "logPublicKey",
            "logId",
        ],
    )?;
    let digest = requested_digest(members, true)?;
    let index = requested_index(members)?;
    let text = head_text_member(members, "treeHead")?;
    let proof = list_member(members, "proof")?;
    let key = public_key_member(members, "logPublicKey")?;
    let log_id = optional_text(members, "logId")?;
    let reason = match verify_tree_head_text(text, &key, log_id) {
        Err(reason) => Some(reason),
        Ok(head) => match index {
            Some(index) if inclusion_holds(&head, &digest, index, proof) => None,
            _ => Some(REASON_INCLUSION_FAILED),
        },
    };
    Ok(json!({ "reason": reason }))
}

/// `{"oldHead": text, "newHead": text, "proof": ["u..."], "logPublicKey",
/// "logId"?}` to `{"reason"}`. The reason is null only when both heads are
/// the log's and the older tree is the start of the newer one. Both heads'
/// signatures are checked first.
pub(crate) fn check_consistency_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &["fn", "oldHead", "newHead", "proof", "logPublicKey", "logId"],
    )?;
    let old_text = head_text_member(members, "oldHead")?;
    let new_text = head_text_member(members, "newHead")?;
    let proof = list_member(members, "proof")?;
    let key = public_key_member(members, "logPublicKey")?;
    let log_id = optional_text(members, "logId")?;
    let reason = match (
        verify_tree_head_text(old_text, &key, log_id),
        verify_tree_head_text(new_text, &key, log_id),
    ) {
        (Err(reason), _) | (_, Err(reason)) => Some(reason),
        (Ok(old), Ok(new)) => consistency_between(&old, &new, proof),
    };
    Ok(json!({ "reason": reason }))
}
