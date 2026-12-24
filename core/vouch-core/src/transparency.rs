//! A public log: its entries, its signed tree head, and the two checks a
//! reader makes.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The digest a log keeps for one entry.
pub(crate) fn entry_digest_json(_request: &Value) -> Result<Value> {
    not_built("entryDigest")
}

/// The root over a log's digests.
pub(crate) fn log_root_json(_request: &Value) -> Result<Value> {
    not_built("logRoot")
}

/// The proof that an entry is in a log of a given size.
pub(crate) fn inclusion_proof_json(_request: &Value) -> Result<Value> {
    not_built("inclusionProof")
}

/// The proof that a longer log starts with a shorter one.
pub(crate) fn consistency_proof_json(_request: &Value) -> Result<Value> {
    not_built("consistencyProof")
}

/// A signed statement of a log's size and root.
pub(crate) fn sign_tree_head_json(_request: &Value) -> Result<Value> {
    not_built("signTreeHead")
}

/// Whether a tree head is signed by the log it names.
pub(crate) fn verify_tree_head_json(_request: &Value) -> Result<Value> {
    not_built("verifyTreeHead")
}

/// `{"entry": text | "digest", "index", "treeHead": text, "proof",
/// "logPublicKey", "logId"?}` to `{"reason"}`. The head's signature is
/// checked first.
pub(crate) fn check_inclusion_json(_request: &Value) -> Result<Value> {
    not_built("checkInclusion")
}

/// `{"oldHead": text, "newHead": text, "proof", "logPublicKey", "logId"?}`
/// to `{"reason"}`.
pub(crate) fn check_consistency_json(_request: &Value) -> Result<Value> {
    not_built("checkConsistency")
}
