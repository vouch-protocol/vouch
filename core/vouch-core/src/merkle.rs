//! One tree of hashes, as in RFC 6962, for the public log and for the action
//! tree of a heartbeat.
//!
//! A leaf is hashed with a zero byte in front, and two hashes side by side
//! with a one byte in front, so a leaf never passes for a pair. When a level
//! has an odd number of hashes, the last one moves up unchanged. A hash is
//! never paired with a copy of itself. This gives the same root as RFC 6962.
//!
//! Two kinds of proof show that a leaf is in a tree:
//!
//! - a step proof (the action tree of a heartbeat): each step holds the hash
//!   beside ours and the side it sits on, plus the leaf's place;
//! - an audit path (a public log, RFC 6962): only the hashes. The sides follow
//!   from the leaf's place and the size of the tree.
//!
//! Both checks take the size of the tree. With the size, a proof for one
//! place never passes for another place in that tree.
//!
//! The reference is `vouch/crypto/merkle.py` for the step proof and
//! `vouch/accountability/transparency.py` for the audit path and the
//! consistency proof. Python's `merkle.verify_inclusion` checks a step proof:
//! here that is [`verify_merkle_proof`]. The audit path check is
//! [`verify_audit_path`].

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// One hash: 32 bytes of SHA-256.
pub type Hash = [u8; 32];

/// The largest tree size and leaf place a JSON request may give: 2^53, the
/// largest whole number every JSON reader keeps exactly.
pub const MAX_TREE_SIZE: u64 = 1 << 53;

/// The letter in front of base64url with no padding, in multibase.
pub const MULTIBASE_BASE64URL_PREFIX: char = 'u';

/// The hash of one leaf: SHA-256 of a zero byte and the data.
pub fn hash_leaf(data: &[u8]) -> Hash {
    Sha256::new()
        .chain_update([0])
        .chain_update(data)
        .finalize()
        .into()
}

/// The hash of two hashes side by side: SHA-256 of a one byte and both.
pub fn hash_node(left: &Hash, right: &Hash) -> Hash {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// The root of a tree with no leaves, as RFC 6962 has it: SHA-256 of
/// nothing. The public log uses it.
pub fn empty_tree_hash() -> Hash {
    Sha256::digest([]).into()
}

/// Two hashes compared in a time that does not depend on where they differ.
pub fn same_hash(a: &Hash, b: &Hash) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Bytes written as multibase base64url with no padding: "u" and the
/// letters. A hash is "u" and 43 letters.
pub fn encode_multibase(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(1 + bytes.len().div_ceil(3) * 4);
    out.push(MULTIBASE_BASE64URL_PREFIX);
    out.push_str(&URL_SAFE_NO_PAD.encode(bytes));
    out
}

/// A hash read from multibase base64url, strictly: "u", then exactly the 43
/// letters that [`encode_multibase`] writes for 32 bytes. Anything else, such
/// as padding, a stray letter or a different length, is None.
pub fn decode_hash(text: &str) -> Option<Hash> {
    let body = text.strip_prefix(MULTIBASE_BASE64URL_PREFIX)?;
    if body.len() != 43 {
        return None;
    }
    let hash: Hash = URL_SAFE_NO_PAD.decode(body).ok()?.try_into().ok()?;
    // Only the one spelling that encodes back to the same text.
    (URL_SAFE_NO_PAD.encode(hash) == body).then_some(hash)
}

/// The level above `level`: each pair hashed, a last odd hash moved up.
fn level_above(level: &[Hash]) -> Vec<Hash> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [left, right] => hash_node(left, right),
            _ => pair[0],
        })
        .collect()
}

/// Every leaf hashed once.
pub fn leaf_hashes<T: AsRef<[u8]>>(leaves: &[T]) -> Vec<Hash> {
    leaves.iter().map(|leaf| hash_leaf(leaf.as_ref())).collect()
}

/// The root over leaves that are already hashed (each one [`hash_leaf`] of a
/// leaf). None for no leaves. A checker that holds only the leaf hashes, never
/// the leaves, uses this to find the root an agent committed to.
pub fn root_from_leaf_hashes(leaf_hashes: &[Hash]) -> Option<Hash> {
    match leaf_hashes {
        [] => None,
        [one] => Some(*one),
        _ => {
            let mut level = level_above(leaf_hashes);
            while level.len() > 1 {
                level = level_above(&level);
            }
            Some(level[0])
        }
    }
}

/// The root of a heartbeat's action tree over leaf hashes. No actions give
/// the hash of an empty leaf, so "no actions" differs from a missing root.
pub fn action_root_from_leaf_hashes(leaf_hashes: &[Hash]) -> Hash {
    root_from_leaf_hashes(leaf_hashes).unwrap_or_else(|| hash_leaf(b""))
}

/// The root of a heartbeat's action tree over the actions themselves.
pub fn action_root<T: AsRef<[u8]>>(actions: &[T]) -> Hash {
    action_root_from_leaf_hashes(&leaf_hashes(actions))
}

/// [`action_root`] in multibase, as `actionMerkleRoot` carries it.
pub fn compute_action_merkle_root<T: AsRef<[u8]>>(actions: &[T]) -> String {
    encode_multibase(&action_root(actions))
}

// ---------------------------------------------------------------------------
// The tree with step proofs (`vouch/crypto/merkle.py`)
// ---------------------------------------------------------------------------

/// One step of a step proof: the hash beside ours, and whether it sits on
/// the right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub sibling: Hash,
    pub is_right: bool,
}

/// A step proof: the leaf's place and the steps from the leaf up to the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepProof {
    pub leaf_index: u64,
    pub steps: Vec<Step>,
}

impl StepProof {
    /// The proof as the reference writes it:
    /// `{"leaf_index", "steps": [{"sibling", "is_right"}]}`.
    pub fn to_json(&self) -> Value {
        let steps: Vec<Value> = self
            .steps
            .iter()
            .map(|step| {
                json!({"sibling": encode_multibase(&step.sibling), "is_right": step.is_right})
            })
            .collect();
        json!({"leaf_index": self.leaf_index, "steps": steps})
    }

    /// A proof read from the form [`StepProof::to_json`] writes, strictly:
    /// exactly those members, a whole number from 0 to [`MAX_TREE_SIZE`] for
    /// the place, a real `true` or `false` for each side and an exact hash for
    /// each sibling. None for anything else.
    pub fn from_json(value: &Value) -> Option<Self> {
        crate::nesting::deep_guard!(None; value);
        let members = value.as_object()?;
        if members.len() != 2 {
            return None;
        }
        let leaf_index = whole_number(members.get("leaf_index")?)?;
        let steps = members
            .get("steps")?
            .as_array()?
            .iter()
            .map(|step| {
                let step = step.as_object()?;
                if step.len() != 2 {
                    return None;
                }
                Some(Step {
                    sibling: decode_hash(step.get("sibling")?.as_str()?)?,
                    is_right: step.get("is_right")?.as_bool()?,
                })
            })
            .collect::<Option<Vec<Step>>>()?;
        Some(StepProof { leaf_index, steps })
    }
}

/// A tree over an ordered list of leaves, at least one. Each leaf keeps its
/// place: the same leaves in another order give another root.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    /// Every level, from the leaf hashes up to the root.
    levels: Vec<Vec<Hash>>,
}

impl MerkleTree {
    /// The tree over `leaves`. None for no leaves.
    pub fn new<T: AsRef<[u8]>>(leaves: &[T]) -> Option<Self> {
        Self::from_leaf_hashes(leaf_hashes(leaves))
    }

    /// The tree over leaves that are already hashed. None for no leaves.
    pub fn from_leaf_hashes(leaf_hashes: Vec<Hash>) -> Option<Self> {
        if leaf_hashes.is_empty() {
            return None;
        }
        let mut levels = vec![leaf_hashes];
        while let Some(top) = levels.last().filter(|top| top.len() > 1) {
            let above = level_above(top);
            levels.push(above);
        }
        Some(MerkleTree { levels })
    }

    /// How many leaves the tree holds.
    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    /// Always false: a tree holds at least one leaf.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The root.
    pub fn root(&self) -> Hash {
        self.levels[self.levels.len() - 1][0]
    }

    /// The root in multibase.
    pub fn root_multibase(&self) -> String {
        encode_multibase(&self.root())
    }

    /// The step proof for the leaf at `leaf_index`. None when there is no
    /// such leaf.
    pub fn proof(&self, leaf_index: usize) -> Option<StepProof> {
        if leaf_index >= self.len() {
            return None;
        }
        let mut steps = Vec::new();
        let mut index = leaf_index;
        for level in &self.levels[..self.levels.len() - 1] {
            if index % 2 == 1 {
                steps.push(Step {
                    sibling: level[index - 1],
                    is_right: false,
                });
            } else if index + 1 < level.len() {
                steps.push(Step {
                    sibling: level[index + 1],
                    is_right: true,
                });
            }
            index /= 2;
        }
        Some(StepProof {
            leaf_index: leaf_index as u64,
            steps,
        })
    }
}

/// Whether `leaf` sits at `proof.leaf_index` in a tree of `tree_size` leaves
/// whose root is `root`.
///
/// The place and the size fix how many steps there are and which side each
/// one is on. A proof with one step too many or too few, or a side that does
/// not fit the place, is refused. So in a tree of a given size a proof for one
/// leaf never passes for another place, even with the same hashes. Take the
/// size from the same place you take the root.
pub fn verify_merkle_proof(leaf: &[u8], proof: &StepProof, tree_size: u64, root: &Hash) -> bool {
    verify_merkle_proof_of_hash(&hash_leaf(leaf), proof, tree_size, root)
}

/// [`verify_merkle_proof`] for a leaf that is already hashed.
pub fn verify_merkle_proof_of_hash(
    leaf_hash: &Hash,
    proof: &StepProof,
    tree_size: u64,
    root: &Hash,
) -> bool {
    let mut index = proof.leaf_index;
    if tree_size == 0 || tree_size > MAX_TREE_SIZE || index >= tree_size {
        return false;
    }
    let mut width = tree_size;
    let mut steps = proof.steps.iter();
    let mut current = *leaf_hash;
    while width > 1 {
        if index % 2 == 1 {
            match steps.next() {
                Some(step) if !step.is_right => current = hash_node(&step.sibling, &current),
                _ => return false,
            }
        } else if index + 1 < width {
            match steps.next() {
                Some(step) if step.is_right => current = hash_node(&current, &step.sibling),
                _ => return false,
            }
        }
        index /= 2;
        width = width.div_ceil(2);
    }
    steps.next().is_none() && same_hash(&current, root)
}

// ---------------------------------------------------------------------------
// The audit path and the consistency proof of RFC 6962
// (`vouch/accountability/transparency.py`)
// ---------------------------------------------------------------------------

/// The largest power of two below `n`, for `n` of two or more.
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// The RFC 6962 tree hash over leaves that are already hashed. No leaves give
/// SHA-256 of nothing.
pub fn tree_hash_of_leaf_hashes(leaf_hashes: &[Hash]) -> Hash {
    root_from_leaf_hashes(leaf_hashes).unwrap_or_else(empty_tree_hash)
}

/// The RFC 6962 tree hash over an ordered list of entries, each hashed as a
/// leaf. No entries give SHA-256 of nothing.
pub fn tree_hash<T: AsRef<[u8]>>(entries: &[T]) -> Hash {
    tree_hash_of_leaf_hashes(&leaf_hashes(entries))
}

fn audit_path_into(index: usize, hashes: &[Hash], out: &mut Vec<Hash>) {
    let n = hashes.len();
    if n <= 1 {
        return;
    }
    let k = split(n);
    if index < k {
        audit_path_into(index, &hashes[..k], out);
        out.push(tree_hash_of_leaf_hashes(&hashes[k..]));
    } else {
        audit_path_into(index - k, &hashes[k..], out);
        out.push(tree_hash_of_leaf_hashes(&hashes[..k]));
    }
}

/// The RFC 6962 audit path for the leaf at `index`, over leaves that are
/// already hashed. None when there is no such leaf.
pub fn inclusion_proof_of_leaf_hashes(index: usize, leaf_hashes: &[Hash]) -> Option<Vec<Hash>> {
    if index >= leaf_hashes.len() {
        return None;
    }
    let mut out = Vec::new();
    audit_path_into(index, leaf_hashes, &mut out);
    Some(out)
}

/// The RFC 6962 audit path showing that `entries[index]` is in the tree over
/// all `entries`. None when there is no such entry.
pub fn inclusion_proof<T: AsRef<[u8]>>(index: usize, entries: &[T]) -> Option<Vec<Hash>> {
    inclusion_proof_of_leaf_hashes(index, &leaf_hashes(entries))
}

/// Whether `leaf` is the entry at `index` of a tree of `tree_size` entries
/// whose root is `root`, by the RFC 6962 audit path `proof`. Take the size
/// from the same signed head as the root.
pub fn verify_audit_path(
    leaf: &[u8],
    index: u64,
    tree_size: u64,
    proof: &[Hash],
    root: &Hash,
) -> bool {
    verify_audit_path_of_hash(&hash_leaf(leaf), index, tree_size, proof, root)
}

/// [`verify_audit_path`] for a leaf that is already hashed.
pub fn verify_audit_path_of_hash(
    leaf_hash: &Hash,
    index: u64,
    tree_size: u64,
    proof: &[Hash],
    root: &Hash,
) -> bool {
    if tree_size > MAX_TREE_SIZE || index >= tree_size {
        return false;
    }
    let (mut fnode, mut snode) = (index, tree_size - 1);
    let mut r = *leaf_hash;
    for p in proof {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = hash_node(p, &r);
            while fnode & 1 == 0 && fnode != 0 {
                fnode >>= 1;
                snode >>= 1;
            }
        } else {
            r = hash_node(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && same_hash(&r, root)
}

fn subproof_into(m: usize, hashes: &[Hash], whole: bool, out: &mut Vec<Hash>) {
    let n = hashes.len();
    if m == n {
        if !whole {
            out.push(tree_hash_of_leaf_hashes(hashes));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof_into(m, &hashes[..k], whole, out);
        out.push(tree_hash_of_leaf_hashes(&hashes[k..]));
    } else {
        subproof_into(m - k, &hashes[k..], false, out);
        out.push(tree_hash_of_leaf_hashes(&hashes[..k]));
    }
}

/// The RFC 6962 consistency proof that the tree of the first `old_size`
/// leaves is the start of the tree over all of them, for leaves that are
/// already hashed. None unless `old_size` is from 1 to the number of leaves.
pub fn consistency_proof_of_leaf_hashes(
    old_size: usize,
    leaf_hashes: &[Hash],
) -> Option<Vec<Hash>> {
    if old_size == 0 || old_size > leaf_hashes.len() {
        return None;
    }
    let mut out = Vec::new();
    if old_size < leaf_hashes.len() {
        subproof_into(old_size, leaf_hashes, true, &mut out);
    }
    Some(out)
}

/// The RFC 6962 consistency proof that the tree of the first `old_size`
/// entries is the start of the tree over all `entries`. None unless
/// `old_size` is from 1 to the number of entries.
pub fn consistency_proof<T: AsRef<[u8]>>(old_size: usize, entries: &[T]) -> Option<Vec<Hash>> {
    consistency_proof_of_leaf_hashes(old_size, &leaf_hashes(entries))
}

/// Whether the tree of `old_size` entries with root `old_root` is the start of
/// the tree of `new_size` entries with root `new_root`, by the RFC 6962
/// consistency proof `proof`.
///
/// Two trees of one size must have the same root and an empty proof. A tree
/// of no entries has one root only, SHA-256 of nothing, and it starts every
/// tree.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    proof: &[Hash],
    old_root: &Hash,
    new_root: &Hash,
) -> bool {
    if old_size > new_size || new_size > MAX_TREE_SIZE {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && same_hash(old_root, new_root);
    }
    if old_size == 0 {
        return proof.is_empty() && same_hash(old_root, &empty_tree_hash());
    }
    let (mut node, mut last) = (old_size - 1, new_size - 1);
    while node & 1 == 1 {
        node >>= 1;
        last >>= 1;
    }
    let (mut fr, mut sr, mut idx) = if old_size.is_power_of_two() {
        (*old_root, *old_root, 0)
    } else {
        match proof.first() {
            Some(first) => (*first, *first, 1),
            None => return false,
        }
    };
    while node != 0 {
        if idx >= proof.len() {
            return false;
        }
        if node & 1 == 1 {
            fr = hash_node(&proof[idx], &fr);
            sr = hash_node(&proof[idx], &sr);
            idx += 1;
        } else if node < last {
            sr = hash_node(&sr, &proof[idx]);
            idx += 1;
        }
        node >>= 1;
        last >>= 1;
    }
    while last != 0 {
        if idx >= proof.len() {
            return false;
        }
        sr = hash_node(&sr, &proof[idx]);
        idx += 1;
        last >>= 1;
    }
    idx == proof.len() && same_hash(&fr, old_root) && same_hash(&sr, new_root)
}

// ---------------------------------------------------------------------------
// Reading requests
// ---------------------------------------------------------------------------

/// A whole number from 0 to [`MAX_TREE_SIZE`], given as a JSON integer.
pub(crate) fn whole_number(value: &Value) -> Option<u64> {
    value.as_u64().filter(|n| *n <= MAX_TREE_SIZE)
}

/// A member that must be a whole number from 0 to [`MAX_TREE_SIZE`].
pub(crate) fn whole_member(members: &Map<String, Value>, name: &str) -> Result<u64> {
    members
        .get(name)
        .and_then(whole_number)
        .ok_or_else(|| CoreError::Json(format!("{name} must be a whole number from 0 to 2^53")))
}

/// A member that must be a list of exact multibase hashes.
pub(crate) fn hash_list_member(members: &Map<String, Value>, name: &str) -> Result<Vec<Hash>> {
    let refused = || {
        CoreError::Json(format!(
            "{name} must be a list of 32-byte hashes in multibase base64url (\"u...\")"
        ))
    };
    members
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(refused)?
        .iter()
        .map(|item| item.as_str().and_then(decode_hash).ok_or_else(refused))
        .collect()
}

/// A member that must be one exact multibase hash.
pub(crate) fn hash_member(members: &Map<String, Value>, name: &str) -> Result<Hash> {
    members
        .get(name)
        .and_then(Value::as_str)
        .and_then(decode_hash)
        .ok_or_else(|| {
            CoreError::Json(format!(
                "{name} must be a 32-byte hash in multibase base64url (\"u...\")"
            ))
        })
}

/// The leaves of a request, hashed: `leaves` (each one standard base64) or
/// `leafHashes` (each one an exact multibase hash), never both.
fn request_leaf_hashes(members: &Map<String, Value>) -> Result<Vec<Hash>> {
    match (members.get("leaves"), members.get("leafHashes")) {
        (Some(leaves), None) => {
            let refused =
                || CoreError::Json("leaves must be a list of standard base64 texts".into());
            leaves
                .as_array()
                .ok_or_else(refused)?
                .iter()
                .map(|leaf| {
                    let text = leaf.as_str().ok_or_else(refused)?;
                    let bytes = STANDARD.decode(text).map_err(|_| refused())?;
                    Ok(hash_leaf(&bytes))
                })
                .collect()
        }
        (None, Some(_)) => hash_list_member(members, "leafHashes"),
        _ => Err(CoreError::Json(
            "give exactly one of leaves and leafHashes".into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// The JSON rules
// ---------------------------------------------------------------------------

/// `{"leaves": [base64...] | "leafHashes": ["u..."], "index"?}` to
/// `{"root", "treeSize", "proof"?}`.
///
/// `root` is the root in multibase. No leaves give the hash of an empty leaf,
/// as a heartbeat's action root has it. With `index`, `proof` is the step
/// proof of that leaf. An index past the last leaf is an error.
pub(crate) fn merkle_tree_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "leaves", "leafHashes", "index"])?;
    let hashes = request_leaf_hashes(members)?;
    let size = hashes.len();
    let index = match members.get("index") {
        None => None,
        Some(_) => Some(whole_member(members, "index")?),
    };
    let past_the_end = || CoreError::Json("index is past the last leaf".into());
    let Some(tree) = MerkleTree::from_leaf_hashes(hashes) else {
        if index.is_some() {
            return Err(past_the_end());
        }
        return Ok(json!({"root": encode_multibase(&hash_leaf(b"")), "treeSize": 0}));
    };
    let mut answer = json!({"root": tree.root_multibase(), "treeSize": size});
    if let Some(index) = index {
        let proof = usize::try_from(index)
            .ok()
            .and_then(|i| tree.proof(i))
            .ok_or_else(past_the_end)?;
        answer["proof"] = proof.to_json();
    }
    Ok(answer)
}

/// `{"leaf": base64, "proof": {"leaf_index", "steps"}, "root": "u...",
/// "treeSize", "leafIndex"?}` to `{"ok", "leafIndex"}`.
///
/// The proof is the record a heartbeat carries, written as the reference
/// writes it ([`StepProof::to_json`]), so its member names stay as they are.
/// `ok` is true only when the leaf sits at the proof's place in a tree of
/// that size with that root. With `leafIndex`, that place must also be the
/// one given: a proof for the same leaf at another place is `ok: false`.
/// A proof that cannot be read is `ok: false`. A request without its leaf,
/// proof, root or size is an error, never a yes.
pub(crate) fn verify_merkle_proof_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &["fn", "leaf", "proof", "root", "treeSize", "leafIndex"],
    )?;
    let wanted = match members.get("leafIndex") {
        None | Some(Value::Null) => None,
        Some(_) => Some(whole_member(members, "leafIndex")?),
    };
    let leaf = members
        .get("leaf")
        .and_then(Value::as_str)
        .and_then(|text| STANDARD.decode(text).ok())
        .ok_or_else(|| CoreError::Json("leaf must be standard base64".into()))?;
    let root = hash_member(members, "root")?;
    let tree_size = whole_member(members, "treeSize")?;
    let proof = match members.get("proof") {
        None | Some(Value::Null) => return Err(CoreError::Json("proof is required".into())),
        Some(proof) => StepProof::from_json(proof),
    };
    let leaf_index = proof
        .filter(|proof| verify_merkle_proof(&leaf, proof, tree_size, &root))
        .map(|proof| proof.leaf_index)
        .filter(|&at| wanted.is_none_or(|wanted| at == wanted));
    Ok(json!({"ok": leaf_index.is_some(), "leafIndex": leaf_index}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn b64(bytes: &[u8]) -> String {
        STANDARD.encode(bytes)
    }

    /// Leaves "leaf-0", "leaf-1", ...
    fn leaves(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect()
    }

    /// The tree hash written as RFC 6962 writes it, as a check on the levels.
    fn rfc_mth(entries: &[Vec<u8>]) -> Hash {
        match entries.len() {
            0 => empty_tree_hash(),
            1 => hash_leaf(&entries[0]),
            n => {
                let k = split(n);
                hash_node(&rfc_mth(&entries[..k]), &rfc_mth(&entries[k..]))
            }
        }
    }

    /// The two hashes of the reference (`vouch/crypto/merkle.py`).
    #[test]
    fn leaf_and_node_match_the_reference() {
        assert_eq!(
            hex(&hash_leaf(b"")),
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
        );
        assert_eq!(
            hex(&hash_leaf(b"a")),
            "022a6979e6dab7aa5ae4c3e5e45f7e977112a7e63593820dbec1ec738a24f93c"
        );
        assert_eq!(
            hex(&hash_node(&hash_leaf(b"a"), &hash_leaf(b"b"))),
            "b137985ff484fb600db93107c77b0365c80d78f5b429ded0fd97361d077999eb"
        );
        assert_ne!(hash_leaf(b"a"), hash_leaf(b"b"));
        assert_eq!(
            hex(&empty_tree_hash()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// The shared vector `test-vectors/merkle/vector.json`, every case.
    #[test]
    fn the_shared_vector() {
        let path = format!(
            "{}/../../test-vectors/merkle/vector.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let utf8 = |v: &Value| -> Vec<Vec<u8>> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|s| s.as_str().unwrap().as_bytes().to_vec())
                .collect()
        };
        let unhex = |s: &str| -> Hash {
            let bytes: Vec<u8> = (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect();
            bytes.try_into().unwrap()
        };
        let three = utf8(&json!(["action-0", "action-1", "action-2"]));
        let mut seen = 0;
        for case in vector["cases"].as_array().unwrap() {
            let input = &case["input"];
            let expected = &case["expected"];
            match case["function"].as_str().unwrap() {
                "hash_leaf" => assert_eq!(
                    hex(&hash_leaf(input["utf8"].as_str().unwrap().as_bytes())),
                    expected["hash_hex"]
                ),
                "hash_node" => assert_eq!(
                    hex(&hash_node(
                        &unhex(input["left_hex"].as_str().unwrap()),
                        &unhex(input["right_hex"].as_str().unwrap())
                    )),
                    expected["hash_hex"]
                ),
                "MerkleTree.root" => {
                    let tree = MerkleTree::new(&utf8(&input["leaves_utf8"])).unwrap();
                    assert_eq!(tree.root_multibase(), expected["root_multibase"]);
                    assert_eq!(hex(&tree.root()), expected["root_hex"]);
                }
                "MerkleTree.proof + verify_inclusion" => {
                    let all = utf8(&input["leaves_utf8"]);
                    let tree = MerkleTree::new(&all).unwrap();
                    let index = input["leaf_index"].as_u64().unwrap() as usize;
                    let proof = tree.proof(index).unwrap();
                    assert_eq!(proof.to_json(), expected["proof"]);
                    assert_eq!(
                        StepProof::from_json(&expected["proof"]),
                        Some(proof.clone())
                    );
                    let ok =
                        verify_merkle_proof(&all[index], &proof, all.len() as u64, &tree.root());
                    assert_eq!(ok, expected["verifies"].as_bool().unwrap());
                }
                "verify_inclusion" => {
                    let proof = StepProof::from_json(&input["proof"]).unwrap();
                    let root = MerkleTree::new(&three).unwrap().root();
                    let leaf = input["leaf_utf8"].as_str().unwrap().as_bytes();
                    let ok = verify_merkle_proof(leaf, &proof, 3, &root);
                    assert_eq!(ok, expected["verifies"].as_bool().unwrap());
                }
                "compute_action_merkle_root" => assert_eq!(
                    compute_action_merkle_root(&utf8(&input["actions_utf8"])),
                    expected["root_multibase"]
                ),
                other => panic!("a case this test does not know: {other}"),
            }
            seen += 1;
        }
        assert_eq!(seen, 8);
    }

    #[test]
    fn the_levels_give_the_rfc_root() {
        for n in 0..=130 {
            let all = leaves(n);
            assert_eq!(tree_hash(&all), rfc_mth(&all), "size {n}");
            if n > 0 {
                let tree = MerkleTree::new(&all).unwrap();
                assert_eq!(tree.root(), rfc_mth(&all), "size {n}");
                assert_eq!(tree.len(), n);
                assert_eq!(
                    root_from_leaf_hashes(&leaf_hashes(&all)),
                    Some(rfc_mth(&all))
                );
                assert_eq!(action_root(&all), rfc_mth(&all));
            }
        }
        assert_eq!(root_from_leaf_hashes(&[]), None);
        assert!(MerkleTree::new::<Vec<u8>>(&[]).is_none());
        assert_eq!(action_root::<Vec<u8>>(&[]), hash_leaf(b""));
        assert_eq!(action_root_from_leaf_hashes(&[]), hash_leaf(b""));
        assert_eq!(tree_hash::<Vec<u8>>(&[]), empty_tree_hash());
    }

    #[test]
    fn a_repeated_last_leaf_changes_the_root() {
        for n in 1..40 {
            let mut all = leaves(n);
            let root = tree_hash(&all);
            all.push(all[n - 1].clone());
            assert_ne!(tree_hash(&all), root, "size {n}");
        }
    }

    #[test]
    fn every_step_proof_verifies_only_at_its_own_place() {
        for n in 1..=40u64 {
            let all = leaves(n as usize);
            let tree = MerkleTree::new(&all).unwrap();
            let root = tree.root();
            for (i, leaf) in all.iter().enumerate() {
                let proof = tree.proof(i).unwrap();
                assert!(verify_merkle_proof(leaf, &proof, n, &root), "{i} of {n}");
                assert!(verify_merkle_proof_of_hash(
                    &hash_leaf(leaf),
                    &proof,
                    n,
                    &root
                ));
                // The same steps at any other place in this tree never pass.
                for j in 0..n + 3 {
                    if j != i as u64 {
                        let moved = StepProof {
                            leaf_index: j,
                            steps: proof.steps.clone(),
                        };
                        assert!(
                            !verify_merkle_proof(leaf, &moved, n, &root),
                            "{i} as {j} of {n}"
                        );
                    }
                }
                // Another leaf, a changed sibling, a flipped side, a step
                // more or less: all refused.
                assert!(!verify_merkle_proof(b"another", &proof, n, &root));
                assert!(!verify_merkle_proof(leaf, &proof, 0, &root));
                for s in 0..proof.steps.len() {
                    let mut bent = proof.clone();
                    bent.steps[s].sibling[0] ^= 1;
                    assert!(!verify_merkle_proof(leaf, &bent, n, &root));
                    let mut flipped = proof.clone();
                    flipped.steps[s].is_right = !flipped.steps[s].is_right;
                    assert!(!verify_merkle_proof(&all[i], &flipped, n, &root));
                    let mut short = proof.clone();
                    short.steps.remove(s);
                    assert!(!verify_merkle_proof(&all[i], &short, n, &root));
                }
                let mut long = proof.clone();
                long.steps.push(Step {
                    sibling: root,
                    is_right: true,
                });
                assert!(!verify_merkle_proof(&all[i], &long, n, &root));
            }
            assert!(tree.proof(n as usize).is_none());
        }
    }

    /// The reference's own example of why the size is needed: leaf 2 of 3
    /// has one step, like leaf 1 of 2 and leaf 3 of 4. With the size, the
    /// place is fixed.
    #[test]
    fn the_size_fixes_the_place() {
        let three = leaves(3);
        let tree = MerkleTree::new(&three).unwrap();
        let proof = tree.proof(2).unwrap();
        assert_eq!(proof.steps.len(), 1);
        assert!(verify_merkle_proof(&three[2], &proof, 3, &tree.root()));
        for other in [0, 1, 3, 5] {
            let moved = StepProof {
                leaf_index: other,
                steps: proof.steps.clone(),
            };
            assert!(
                !verify_merkle_proof(&three[2], &moved, 3, &tree.root()),
                "{other}"
            );
        }
    }

    #[test]
    fn the_audit_path_is_the_steps_without_their_sides() {
        for n in 1..=70usize {
            let all = leaves(n);
            let tree = MerkleTree::new(&all).unwrap();
            for i in 0..n {
                let path = inclusion_proof(i, &all).unwrap();
                let steps: Vec<Hash> = tree
                    .proof(i)
                    .unwrap()
                    .steps
                    .iter()
                    .map(|s| s.sibling)
                    .collect();
                assert_eq!(path, steps, "{i} of {n}");
            }
        }
    }

    #[test]
    fn every_audit_path_verifies_only_at_its_own_place() {
        for n in 1..=48u64 {
            let all = leaves(n as usize);
            let root = tree_hash(&all);
            for i in 0..n {
                let leaf = &all[i as usize];
                let path = inclusion_proof(i as usize, &all).unwrap();
                assert!(verify_audit_path(leaf, i, n, &path, &root), "{i} of {n}");
                assert!(verify_audit_path_of_hash(
                    &hash_leaf(leaf),
                    i,
                    n,
                    &path,
                    &root
                ));
                for j in 0..n + 2 {
                    if j != i {
                        assert!(
                            !verify_audit_path(leaf, j, n, &path, &root),
                            "{i} as {j} of {n}"
                        );
                    }
                }
                assert!(!verify_audit_path(b"another", i, n, &path, &root));
                for s in 0..path.len() {
                    let mut bent = path.clone();
                    bent[s][31] ^= 0x80;
                    assert!(!verify_audit_path(leaf, i, n, &bent, &root));
                    let mut short = path.clone();
                    short.remove(s);
                    assert!(!verify_audit_path(leaf, i, n, &short, &root));
                }
                let mut long = path.clone();
                long.push(root);
                assert!(!verify_audit_path(leaf, i, n, &long, &root));
            }
            assert!(inclusion_proof(n as usize, &all).is_none());
        }
        assert!(verify_audit_path(b"x", 0, 1, &[], &hash_leaf(b"x")));
        assert!(!verify_audit_path(b"x", 0, 0, &[], &hash_leaf(b"x")));
        assert!(!verify_audit_path(
            b"x",
            0,
            MAX_TREE_SIZE + 1,
            &[],
            &hash_leaf(b"x")
        ));
    }

    #[test]
    fn every_consistency_proof_verifies_and_a_changed_one_does_not() {
        for n in 1..=64u64 {
            let all = leaves(n as usize);
            let new_root = tree_hash(&all);
            for m in 1..=n {
                let old_root = tree_hash(&all[..m as usize]);
                let proof = consistency_proof(m as usize, &all).unwrap();
                assert!(
                    verify_consistency(m, n, &proof, &old_root, &new_root),
                    "{m} to {n}"
                );
                let mut other = all.clone();
                other[(m - 1) as usize] = b"changed".to_vec();
                let changed_old = tree_hash(&other[..m as usize]);
                assert!(!verify_consistency(m, n, &proof, &changed_old, &new_root));
                assert!(!verify_consistency(
                    m,
                    n,
                    &proof,
                    &old_root,
                    &tree_hash(&other)
                ));
                for s in 0..proof.len() {
                    let mut bent = proof.clone();
                    bent[s][0] ^= 1;
                    assert!(!verify_consistency(m, n, &bent, &old_root, &new_root));
                    let mut short = proof.clone();
                    short.remove(s);
                    assert!(!verify_consistency(m, n, &short, &old_root, &new_root));
                }
                let mut long = proof.clone();
                long.push(new_root);
                assert!(!verify_consistency(m, n, &long, &old_root, &new_root));
                assert!(!verify_consistency(n, m, &proof, &new_root, &old_root) || m == n);
            }
            assert!(consistency_proof(0, &all).is_none());
            assert!(consistency_proof(n as usize + 1, &all).is_none());
            assert_eq!(consistency_proof(n as usize, &all), Some(vec![]));
        }
    }

    /// A consistency proof between two trees that share no start never
    /// passes, whatever the sizes.
    #[test]
    fn two_different_logs_are_never_consistent() {
        let ours = leaves(40);
        let theirs: Vec<Vec<u8>> = (0..40).map(|i| format!("other-{i}").into_bytes()).collect();
        for n in 1..=40usize {
            for m in 1..=n {
                let proof = consistency_proof(m, &ours[..n]).unwrap();
                let their_old = tree_hash(&theirs[..m]);
                assert!(!verify_consistency(
                    m as u64,
                    n as u64,
                    &proof,
                    &their_old,
                    &tree_hash(&ours[..n])
                ));
                // Their proof, with our two roots. (At one size it is the
                // empty proof of a tree that starts itself.)
                let their_proof = consistency_proof(m, &theirs[..n]).unwrap();
                assert!(
                    m == n
                        || !verify_consistency(
                            m as u64,
                            n as u64,
                            &their_proof,
                            &tree_hash(&ours[..m]),
                            &tree_hash(&ours[..n])
                        )
                );
            }
        }
    }

    #[test]
    fn an_empty_old_tree_has_one_root() {
        let new_root = tree_hash(&leaves(5));
        assert!(verify_consistency(0, 5, &[], &empty_tree_hash(), &new_root));
        assert!(!verify_consistency(0, 5, &[], &new_root, &new_root));
        assert!(!verify_consistency(
            0,
            5,
            &[new_root],
            &empty_tree_hash(),
            &new_root
        ));
        assert!(verify_consistency(
            0,
            0,
            &[],
            &empty_tree_hash(),
            &empty_tree_hash()
        ));
        assert!(!verify_consistency(3, 2, &[], &new_root, &new_root));
        assert!(!verify_consistency(4, 4, &[new_root], &new_root, &new_root));
        assert!(!verify_consistency(
            4,
            4,
            &[],
            &new_root,
            &empty_tree_hash()
        ));
        assert!(!verify_consistency(
            1,
            MAX_TREE_SIZE + 1,
            &[],
            &new_root,
            &new_root
        ));
    }

    #[test]
    fn a_hash_has_one_spelling() {
        let h = hash_leaf(b"x");
        let text = encode_multibase(&h);
        assert_eq!(text.len(), 44);
        assert_eq!(decode_hash(&text), Some(h));
        let body = &text[1..];
        for bad in [
            body.to_string(),
            format!("z{body}"),
            format!("U{body}"),
            format!("u{body}="),
            format!("u{body}A"),
            format!("u{}", &body[1..]),
            format!("u{}+", &body[..42]),
            format!("u{}/", &body[..42]),
            format!("u {}", &body[1..]),
            encode_multibase(&[0u8; 31]),
            encode_multibase(&[0u8; 33]),
            String::new(),
            "u".into(),
        ] {
            assert_eq!(decode_hash(&bad), None, "{bad}");
        }
        // The last letter carries two spare bits: only zeros are accepted.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let at = alphabet
            .iter()
            .position(|c| *c == text.as_bytes()[43])
            .unwrap();
        assert_eq!(at & 3, 0);
        for spare in 1..4 {
            let mut other = text.clone().into_bytes();
            other[43] = alphabet[at | spare];
            assert_eq!(decode_hash(std::str::from_utf8(&other).unwrap()), None);
        }
    }

    #[test]
    fn a_step_proof_is_read_strictly() {
        let tree = MerkleTree::new(&leaves(5)).unwrap();
        let good = tree.proof(4).unwrap().to_json();
        assert!(StepProof::from_json(&good).is_some());
        let sibling = good["steps"][0]["sibling"].clone();
        for bad in [
            json!(null),
            json!([]),
            json!({"leaf_index": 4}),
            json!({"steps": []}),
            json!({"leaf_index": 4, "steps": [], "extra": 1}),
            json!({"leaf_index": -1, "steps": []}),
            json!({"leaf_index": 4.0, "steps": []}),
            json!({"leaf_index": "4", "steps": []}),
            json!({"leaf_index": true, "steps": []}),
            json!({"leaf_index": MAX_TREE_SIZE + 1, "steps": []}),
            json!({"leaf_index": 4, "steps": {}}),
            json!({"leaf_index": 4, "steps": [{"sibling": sibling, "is_right": 1}]}),
            json!({"leaf_index": 4, "steps": [{"sibling": sibling, "is_right": "true"}]}),
            json!({"leaf_index": 4, "steps": [{"sibling": sibling}]}),
            json!({"leaf_index": 4, "steps": [{"sibling": sibling, "is_right": true, "x": 1}]}),
            json!({"leaf_index": 4, "steps": [{"sibling": "uAAAA", "is_right": true}]}),
            json!({"leaf_index": 4, "steps": [{"sibling": 5, "is_right": true}]}),
        ] {
            assert_eq!(StepProof::from_json(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_json_rules_answer_as_the_tree_does() {
        let all = leaves(7);
        let tree = MerkleTree::new(&all).unwrap();
        let encoded: Vec<String> = all.iter().map(|l| b64(l)).collect();
        let answer =
            merkle_tree_json(&json!({"fn": "merkleTree", "leaves": encoded, "index": 6})).unwrap();
        assert_eq!(answer["root"], tree.root_multibase());
        assert_eq!(answer["treeSize"], 7);
        assert_eq!(answer["proof"], tree.proof(6).unwrap().to_json());
        let hashes: Vec<String> = leaf_hashes(&all)
            .iter()
            .map(|h| encode_multibase(h))
            .collect();
        let by_hash = merkle_tree_json(&json!({"fn": "merkleTree", "leafHashes": hashes})).unwrap();
        assert_eq!(
            by_hash,
            json!({"root": tree.root_multibase(), "treeSize": 7})
        );
        let empty = merkle_tree_json(&json!({"fn": "merkleTree", "leaves": []})).unwrap();
        assert_eq!(
            empty,
            json!({"root": "ubjQLnP-zepicpUTmu3gKLHiQHT-zNzh2hRGjBhevoB0", "treeSize": 0})
        );

        let check = |leaf: &[u8], proof: Value, size: u64| {
            verify_merkle_proof_json(&json!({
                "fn": "verifyMerkleProof", "leaf": b64(leaf), "proof": proof,
                "root": tree.root_multibase(), "treeSize": size,
            }))
            .unwrap()
        };
        let no = json!({"ok": false, "leafIndex": null});
        assert_eq!(
            check(&all[6], answer["proof"].clone(), 7),
            json!({"ok": true, "leafIndex": 6})
        );
        assert_eq!(check(&all[5], answer["proof"].clone(), 7), no);
        assert_eq!(check(&all[6], answer["proof"].clone(), 8), no);
        assert_eq!(check(&all[6], json!({"leaf_index": 6}), 7), no);
        // The place the caller expects must be the proof's place.
        let at = |place: Value| {
            verify_merkle_proof_json(&json!({
                "fn": "verifyMerkleProof", "leaf": b64(&all[6]), "proof": answer["proof"],
                "root": tree.root_multibase(), "treeSize": 7, "leafIndex": place,
            }))
        };
        assert_eq!(at(json!(6)).unwrap(), json!({"ok": true, "leafIndex": 6}));
        assert_eq!(
            at(json!(null)).unwrap(),
            json!({"ok": true, "leafIndex": 6})
        );
        assert_eq!(at(json!(5)).unwrap(), no);
        assert!(at(json!(-1)).is_err());
        assert!(at(json!("6")).is_err());
        assert_eq!(check(&all[6], json!("x"), 7), no);
        let mut moved = answer["proof"].clone();
        moved["leaf_index"] = json!(5);
        assert_eq!(check(&all[6], moved, 7), no);
    }

    #[test]
    fn a_json_request_that_is_wrong_is_an_error() {
        let all = leaves(3);
        let tree = MerkleTree::new(&all).unwrap();
        let good = json!({
            "fn": "verifyMerkleProof", "leaf": b64(&all[0]),
            "proof": tree.proof(0).unwrap().to_json(),
            "root": tree.root_multibase(), "treeSize": 3,
        });
        assert_eq!(verify_merkle_proof_json(&good).unwrap()["ok"], true);
        for (name, bad) in [
            ("leaf", json!(null)),
            ("leaf", json!("not base64!")),
            ("leaf", json!(5)),
            ("root", json!(null)),
            ("root", json!("uAAAA")),
            ("root", json!(b64(&tree.root()))),
            ("treeSize", json!(null)),
            ("treeSize", json!(-1)),
            ("treeSize", json!(3.0)),
            ("treeSize", json!("3")),
            ("treeSize", json!(true)),
            ("treeSize", json!(MAX_TREE_SIZE + 1)),
            ("proof", json!(null)),
            ("other", json!(1)),
        ] {
            let mut request = good.clone();
            if bad.is_null() {
                request.as_object_mut().unwrap().remove(name);
            } else {
                request[name] = bad.clone();
            }
            assert!(verify_merkle_proof_json(&request).is_err(), "{name}: {bad}");
        }
        let mut null_proof = good.clone();
        null_proof["proof"] = Value::Null;
        assert!(verify_merkle_proof_json(&null_proof).is_err());
        for bad in [
            json!({"fn": "merkleTree"}),
            json!({"fn": "merkleTree", "leaves": [], "leafHashes": []}),
            json!({"fn": "merkleTree", "leaves": ["@@"]}),
            json!({"fn": "merkleTree", "leaves": [5]}),
            json!({"fn": "merkleTree", "leaves": "AA=="}),
            json!({"fn": "merkleTree", "leafHashes": ["uAAAA"]}),
            json!({"fn": "merkleTree", "leaves": ["AA=="], "index": 1}),
            json!({"fn": "merkleTree", "leaves": [], "index": 0}),
            json!({"fn": "merkleTree", "leaves": ["AA=="], "index": -1}),
            json!({"fn": "merkleTree", "leaves": ["AA=="], "index": null}),
            json!({"fn": "merkleTree", "leaves": ["AA=="], "other": 1}),
        ] {
            assert!(merkle_tree_json(&bad).is_err(), "{bad}");
        }
    }
}
