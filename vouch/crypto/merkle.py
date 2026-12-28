"""
Merkle tree primitives for Vouch Protocol.

Implements a binary Merkle tree over SHA-256 hashes, used for:

- `actionMerkleRoot` in heartbeat requests (Specification §11.3) where
 an agent commits to the root of its actions in the interval.
- PAD-017 Reasoning Merkle Trees, where reasoning steps are leaves and
 selective disclosure is supported via inclusion proofs.
- PAD-042 transparency-log style anchoring of agent ledger entries.

Construction:

- Leaves: arbitrary byte strings (callers hash semantic data into leaves;
 this module hashes the leaf bytes once more as part of tree
 construction, following the convention from RFC 6962 §2.1 to prevent
 second-preimage attacks where a leaf is mistaken for an internal node).
- Internal nodes: SHA-256 of left || right.
- Domain separation: leaves are hashed with a 0x00 prefix; internal nodes
 with a 0x01 prefix, per RFC 6962 §2.1.
- Odd numbers of nodes at any level: the last node is promoted to the
 next level unchanged (RFC 6962 shape). A node is never paired with a copy
 of itself, so a list of leaves and the same list with its last leaf
 repeated always produce different roots.

Inclusion proofs:

- An inclusion proof for a leaf is the sequence of sibling hashes from
 the leaf up to the root, plus a left/right bit per level.
- The verifier reconstructs the root from the leaf and proof; equality
 with the published root confirms inclusion.
- The sides must be the ones a leaf at the proof's index has. Pass
 ``tree_size`` whenever you know it: with it, the check settles exactly which
 leaf of that tree the proof is for.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence

from vouch._limits import is_whole


# Domain separation tags per RFC 6962 §2.1.
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"

# Multibase prefix for base64url-no-pad.
MULTIBASE_BASE64URL_PREFIX = "u"


class MerkleError(Exception):
    """Raised on malformed Merkle tree input or invalid proofs."""


def hash_leaf(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 hash of a leaf value with RFC 6962 prefix."""
    if not isinstance(data, (bytes, bytearray)):
        raise MerkleError("leaf data must be bytes")
    return hashlib.sha256(_LEAF_PREFIX + bytes(data)).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Return the 32-byte SHA-256 hash of an internal node with RFC 6962 prefix."""
    if not isinstance(left, (bytes, bytearray)) or not isinstance(right, (bytes, bytearray)):
        raise MerkleError("node hashes must be bytes")
    if len(left) != 32 or len(right) != 32:
        raise MerkleError("node hashes must be 32 bytes (SHA-256)")
    return hashlib.sha256(_NODE_PREFIX + bytes(left) + bytes(right)).digest()


def _encode_multibase(b: bytes) -> str:
    return MULTIBASE_BASE64URL_PREFIX + base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _decode_multibase(s: str) -> bytes:
    """The bytes of a multibase base64url value, read strictly: exactly the
    text :func:`_encode_multibase` writes for them, so one value has one form."""
    if not isinstance(s, str) or not s.startswith(MULTIBASE_BASE64URL_PREFIX):
        got = s[:1] if isinstance(s, str) else type(s).__name__
        raise MerkleError(f"expected multibase prefix {MULTIBASE_BASE64URL_PREFIX!r}, got {got!r}")
    payload = s[1:]
    padding = (-len(payload)) % 4
    try:
        raw = base64.urlsafe_b64decode(payload + ("=" * padding))
    except Exception as exc:
        raise MerkleError(f"failed to decode: {exc}") from exc
    if _encode_multibase(raw) != s:
        raise MerkleError("failed to decode: not canonical base64url")
    return raw


@dataclass(frozen=True)
class ProofStep:
    """One step in an inclusion proof: a sibling hash and which side it sits on."""

    sibling: bytes
    is_right: bool  # True if the sibling is on the right of the current node.

    def to_dict(self) -> dict:
        return {
            "sibling": _encode_multibase(self.sibling),
            "is_right": self.is_right,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ProofStep":
        """Read one step. Raises MerkleError unless ``sibling`` is a 32-byte
        hash and ``is_right`` is true or false."""
        if not isinstance(d, dict) or not isinstance(d.get("is_right"), bool):
            raise MerkleError("a proof step needs a sibling hash and a true or false is_right")
        sibling = _decode_multibase(d.get("sibling"))
        if len(sibling) != 32:
            raise MerkleError("a sibling hash must be 32 bytes (SHA-256)")
        return cls(sibling=sibling, is_right=d["is_right"])


@dataclass
class InclusionProof:
    """A Merkle inclusion proof for a single leaf."""

    leaf_index: int
    steps: List[ProofStep] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "leaf_index": self.leaf_index,
            "steps": [step.to_dict() for step in self.steps],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "InclusionProof":
        """Read a proof. Raises MerkleError unless ``leaf_index`` is a whole
        number of zero or more and ``steps`` is a list of steps."""
        index = d.get("leaf_index") if isinstance(d, dict) else None
        if not is_whole(index) or index < 0:
            raise MerkleError("leaf_index must be a whole number of zero or more")
        steps = d.get("steps", [])
        if not isinstance(steps, list):
            raise MerkleError("steps must be a list")
        return cls(leaf_index=index, steps=[ProofStep.from_dict(s) for s in steps])


@dataclass
class MerkleTree:
    """
    In-memory binary Merkle tree over an ordered list of leaves.

    Construction is O(n) time and O(n) space in the number of leaves.
    Inclusion proofs are O(log n) size.

    The leaf at index `i` keeps its position in the tree; reordering
    the input leaves changes the root.
    """

    leaves: List[bytes]
    _levels: List[List[bytes]] = field(default_factory=list, init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.leaves:
            raise MerkleError("Merkle tree requires at least one leaf")
        for i, leaf in enumerate(self.leaves):
            if not isinstance(leaf, (bytes, bytearray)):
                raise MerkleError(f"leaf {i} is not bytes")
        self.leaves = [bytes(leaf) for leaf in self.leaves]
        self._build()

    def _build(self) -> None:
        self._levels = _build_levels([hash_leaf(leaf) for leaf in self.leaves])

    def root(self) -> bytes:
        """Return the 32-byte SHA-256 Merkle root."""
        return self._levels[-1][0]

    def root_multibase(self) -> str:
        """Return the multibase-encoded Merkle root."""
        return _encode_multibase(self.root())

    def __len__(self) -> int:
        return len(self.leaves)

    def proof(self, leaf_index: int) -> InclusionProof:
        """
        Return an inclusion proof for the leaf at `leaf_index`.

        Raises MerkleError on out-of-range index.
        """
        if leaf_index < 0 or leaf_index >= len(self.leaves):
            raise MerkleError(f"leaf_index {leaf_index} out of range [0, {len(self.leaves)})")

        steps: List[ProofStep] = []
        index = leaf_index
        for level in self._levels[:-1]:
            if index % 2 == 0:
                if index + 1 < len(level):
                    steps.append(ProofStep(sibling=level[index + 1], is_right=True))
                # else: the node is promoted unchanged; no step at this level.
            else:
                steps.append(ProofStep(sibling=level[index - 1], is_right=False))
            index //= 2

        return InclusionProof(leaf_index=leaf_index, steps=steps)


def _sides_fit(index: int, steps: Sequence[ProofStep], tree_size: Optional[int]) -> bool:
    """True when ``steps`` sit on the sides a leaf at ``index`` has.

    At each level an odd node has its sibling on the left and an even one on
    its right, except the last node of a level with an odd number of nodes,
    which moves up with no step. ``tree_size`` says where that happens.
    Without it, a node may be the last one of its level, and then it is the
    last one of every level above too, so it never has a sibling on its right
    again.
    """
    sides = [step.is_right for step in steps]
    if tree_size is not None:
        if index >= tree_size:
            return False
        want, last = [], tree_size - 1
        while last:
            if index % 2:
                want.append(False)
            elif index < last:
                want.append(True)
            index, last = index // 2, last // 2
        return sides == want
    is_last = False
    for is_right in sides:
        if is_right:
            if index % 2 or is_last:
                return False
        else:
            while index and index % 2 == 0:
                index, is_last = index // 2, True
            if not index:
                return False
        index //= 2
    return index == 0


def verify_inclusion(
    *,
    leaf: bytes,
    proof: InclusionProof,
    root: bytes,
    tree_size: Optional[int] = None,
) -> bool:
    """
    Verify that `leaf` is included in the tree with root `root` at
    position `proof.leaf_index` using the supplied proof steps.

    Returns True if the proof reconstructs to the root and its steps sit on
    the sides a leaf at that position has, False otherwise.

    Args:
        leaf: The leaf's bytes.
        proof: The proof, with the position it is for.
        root: The tree's 32-byte root.
        tree_size: How many leaves the tree has. Pass it whenever you know
            it: with it, the check settles exactly which leaf of that tree the
            proof is for.

    Raises:
        MerkleError: ``leaf`` or ``root`` is not bytes of the right size,
            ``tree_size`` is not a whole number, or a step holds no 32-byte
            hash.
    """
    if not isinstance(leaf, (bytes, bytearray)):
        raise MerkleError("leaf must be bytes")
    if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
        raise MerkleError("root must be 32 bytes (SHA-256)")
    if tree_size is not None and not is_whole(tree_size):
        raise MerkleError("tree_size must be a whole number")
    if not is_whole(proof.leaf_index) or proof.leaf_index < 0:
        return False
    if not _sides_fit(proof.leaf_index, proof.steps, tree_size):
        return False

    current = hash_leaf(bytes(leaf))
    for step in proof.steps:
        if step.is_right:
            current = hash_node(current, step.sibling)
        else:
            current = hash_node(step.sibling, current)
    return _constant_time_eq(current, bytes(root))


def _build_levels(level: List[bytes]) -> List[List[bytes]]:
    """All tree levels from the leaf hashes up to the root, promoting an
    unpaired last node unchanged."""
    levels = [list(level)]
    while len(level) > 1:
        next_level: List[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                next_level.append(hash_node(level[i], level[i + 1]))
            else:
                next_level.append(level[i])
        levels.append(next_level)
        level = next_level
    return levels


def root_from_leaf_hashes(leaf_hashes: Sequence[bytes]) -> bytes:
    """The Merkle root over already-hashed leaves (each `hash_leaf(...)`).

    Lets a verifier that holds only the per-action leaf hashes, never the
    actions themselves, recompute the root an agent committed to.
    """
    hashes = [bytes(h) for h in leaf_hashes]
    if not hashes:
        raise MerkleError("at least one leaf hash is required")
    for i, h in enumerate(hashes):
        if len(h) != 32:
            raise MerkleError(f"leaf hash {i} must be 32 bytes")
    return _build_levels(hashes)[-1][0]


def _constant_time_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0


def compute_action_merkle_root(actions: Sequence[bytes]) -> str:
    """
    Convenience wrapper for the §11.3 actionMerkleRoot field.

    Builds a tree over the supplied action byte strings (one per agent
    action in the interval) and returns the multibase-encoded root.
    """
    if not actions:
        # An empty interval is represented by the hash of an empty leaf
        # rather than rejecting; verifiers can distinguish "no actions"
        # from "missing field" cleanly.
        return _encode_multibase(hash_leaf(b""))
    tree = MerkleTree(leaves=list(actions))
    return tree.root_multibase()


__all__ = [
    "root_from_leaf_hashes",
    "MULTIBASE_BASE64URL_PREFIX",
    "MerkleError",
    "MerkleTree",
    "InclusionProof",
    "ProofStep",
    "hash_leaf",
    "hash_node",
    "verify_inclusion",
    "compute_action_merkle_root",
]
