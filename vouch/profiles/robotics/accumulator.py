"""
Dynamic revocation accumulator via a sparse Merkle tree (PAD-120).

The reference carried-witness used a static Merkle tree over the *valid* set, which
must be rebuilt whenever the set changes. A sparse Merkle tree (SMT) is a dynamic
accumulator over the *revoked* set: the authority revokes or un-revokes a single
credential incrementally, and a node carries a compact **non-revocation** (non-
membership) proof that a verifier checks against the signed root while holding no
status list. Proofs are compressed — only the non-default sibling hashes travel —
so a sparse revocation set yields tiny proofs.

No trusted setup, no big-integer accumulator: just SHA-256 over a 256-level tree
keyed by the credential id's digest. A credential is "revoked" iff its leaf is set;
a non-revocation proof shows the leaf is still empty.
"""

from __future__ import annotations

import hashlib
from typing import Dict, List

from vouch.crypto.merkle import _decode_multibase, _encode_multibase
from vouch.profiles.robotics import _core

DEPTH = 256
EMPTY_LEAF = b"\x00" * 32
REVOKED_LEAF = hashlib.sha256(b"vouch:smt:revoked-leaf:v1").digest()


def _key(credential_id: str) -> bytes:
    return hashlib.sha256(credential_id.encode("utf-8")).digest()


class SparseMerkleTree:
    """A dynamic revocation accumulator. Revoke/un-revoke are O(1); the root and
    proofs are computed by the core from the revoked ids."""

    def __init__(self) -> None:
        self._revoked: Dict[bytes, str] = {}

    def revoke(self, credential_id: str) -> None:
        self._revoked[_key(credential_id)] = credential_id

    def unrevoke(self, credential_id: str) -> None:
        self._revoked.pop(_key(credential_id), None)

    def is_revoked(self, credential_id: str) -> bool:
        return _key(credential_id) in self._revoked

    def revoked_ids(self) -> List[str]:
        """The revoked credential ids, in a stable order."""
        return sorted(self._revoked.values())

    def root(self) -> bytes:
        return _decode_multibase(self.root_multibase())

    def root_multibase(self) -> str:
        return _core.call("sparse_merkle_root", {"params": {"revokedIds": self.revoked_ids()}})[
            "root"
        ]

    def non_revocation_proof(self, credential_id: str) -> Dict[str, object]:
        """
        Build a compressed non-membership proof for `credential_id`. Only the levels
        whose sibling is non-default are carried, indexed by a 256-bit bitmap.
        """
        return _core.call(
            "build_non_revocation_proof",
            {"params": {"revokedIds": self.revoked_ids(), "credentialId": credential_id}},
        )


def verify_non_revocation_proof(
    *, credential_id: str, proof: Dict[str, object], root: bytes
) -> bool:
    """
    Verify that `credential_id` is NOT revoked under the tree with the given `root`,
    by reconstructing the root assuming the credential's leaf is empty. If the
    credential were revoked, its true leaf is non-empty and the reconstruction would
    not match `root`.
    """
    if not isinstance(credential_id, str) or not isinstance(root, (bytes, bytearray)):
        return False
    return (
        _core.check(
            "verify_non_revocation_proof",
            {
                "params": {
                    "credentialId": credential_id,
                    "proof": proof,
                    "root": _encode_multibase(bytes(root)),
                }
            },
        )
        is True
    )


__all__ = [
    "DEPTH",
    "SparseMerkleTree",
    "verify_non_revocation_proof",
]
