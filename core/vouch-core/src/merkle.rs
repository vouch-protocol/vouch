//! One tree of hashes, as in RFC 6962, for the public log and for the action
//! tree of a heartbeat.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::rule_request::not_built;

/// The hash of one leaf: SHA-256 of a zero byte and the data.
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0])
        .chain_update(data)
        .finalize()
        .into()
}

/// The hash of two hashes side by side: SHA-256 of a one byte and both.
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// The root of a list of leaves, and each leaf's proof.
pub(crate) fn merkle_tree_json(_request: &Value) -> Result<Value> {
    not_built("merkleTree")
}

/// Whether a leaf is in a tree, at the place it says. It needs `treeSize`,
/// so the place is always checked.
pub(crate) fn verify_merkle_proof_json(_request: &Value) -> Result<Value> {
    not_built("verifyMerkleProof")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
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
    }
}
