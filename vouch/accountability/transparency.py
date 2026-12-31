"""
Action Transparency: an append-only, publicly-auditable log of agent actions.

Point verification catches what one verifier sees. Certificate Transparency
taught the harder lesson: publishing every issuance in an append-only log made
misissuance impossible to hide, and that alone changed issuer behaviour. This
module brings the same discipline to agent actions.

Consequential action credentials are submitted to an append-only Merkle log. The
log periodically signs a **Signed Tree Head** (its size and Merkle root) as a
commitment to its state. A verifier can then demand:

  - an **inclusion proof** that a given action is actually in the log a Signed
    Tree Head commits to, so an action cannot be quietly kept out of the record;
  - a **consistency proof** that an older Signed Tree Head is a strict prefix of a
    newer one, so the log cannot rewrite or delete history, and a monitor comparing
    tree heads across observers detects a split view.

The Merkle tree follows RFC 6962 (leaf and node hashes are domain-separated via
``vouch.crypto.merkle``'s ``hash_leaf`` and ``hash_node``), so inclusion and consistency
proofs are compact and the roots are reproducible across implementations. This
module ships the log mechanics and the proof verification; the anomaly-detection
policy a monitor layers on top is deployment-specific. It is the on-protocol
transparency layer beneath the accountable-autonomy runtime.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from vouch._corecall import exact_canonical_text
from vouch.accountability._owner import (
    KEY_REQUIRED,
    issuer_of,
    names_party,
    proof_problem,
    type_list,
    unkeyed_problem,
)
from vouch.crypto.record_proofs import second_signature, sign_record, signer_keys
from vouch._limits import is_whole
from vouch.crypto.merkle import MerkleError, _decode_multibase, hash_leaf, hash_node

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

SIGNED_TREE_HEAD_TYPE = "SignedTreeHead"

# Structured verification reasons (stable strings, mirrored by the SDKs).
REASON_INVALID_STH = "invalid_signed_tree_head"
REASON_STH_MISMATCH = "sth_mismatch"
REASON_INCLUSION_FAILED = "inclusion_failed"
REASON_CONSISTENCY_FAILED = "consistency_failed"
REASON_TREE_SHRANK = "tree_shrank"
# Everything else holds, but the log is not a did:key and no log_public_key was
# given, so nothing checked the signature on the tree head. Pass the log's key.
REASON_LOG_KEY_REQUIRED = "log_public_key_required"


class TransparencyError(Exception):
    """Raised on malformed transparency-log input."""


# ---------------------------------------------------------------------------
# Encoding + signing helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]


def _mb(b: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _unmb(s: str) -> bytes:
    """A multibase base64url value, read strictly (one value has one form)."""
    try:
        return _decode_multibase(s)
    except MerkleError as exc:
        raise TransparencyError(str(exc)) from None


def _to_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, dict):
        return exact_canonical_text(value).encode("utf-8")
    raise TransparencyError("log entry must be a dict, str, or bytes")


def entry_digest(value: Any) -> bytes:
    """The 32-byte log entry for an action (SHA-256 over its canonical bytes).

    Raises:
        TransparencyError: ``value`` is not a dict, text or bytes.
        TypeError / ValueError: a dict has no canonical JSON form, or holds a
            whole number outside the 64-bit range (write such an amount as
            text).
    """
    return hashlib.sha256(_to_bytes(value)).digest()


# ---------------------------------------------------------------------------
# RFC 6962 Merkle tree hash, inclusion, and consistency
# ---------------------------------------------------------------------------


def _k(n: int) -> int:
    """Largest power of two strictly less than n (n >= 2)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _hashes(values: Any) -> bool:
    """True when every value is a 32-byte hash."""
    return all(isinstance(v, (bytes, bytearray)) and len(v) == 32 for v in values)


def merkle_tree_hash(entries: Sequence[bytes]) -> bytes:
    """RFC 6962 Merkle Tree Hash over an ordered list of leaf values."""
    n = len(entries)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hash_leaf(bytes(entries[0]))
    k = _k(n)
    return hash_node(merkle_tree_hash(entries[:k]), merkle_tree_hash(entries[k:]))


def inclusion_proof(index: int, entries: Sequence[bytes]) -> List[bytes]:
    """RFC 6962 audit path proving ``entries[index]`` is in the tree."""
    n = len(entries)
    if not 0 <= index < n:
        raise TransparencyError("index out of range")
    if n == 1:
        return []
    k = _k(n)
    if index < k:
        return inclusion_proof(index, entries[:k]) + [merkle_tree_hash(entries[k:])]
    return inclusion_proof(index - k, entries[k:]) + [merkle_tree_hash(entries[:k])]


def verify_inclusion(
    leaf: bytes, index: int, tree_size: int, proof: Sequence[bytes], root: bytes
) -> bool:
    """Verify an RFC 6962 inclusion proof: that ``leaf`` at ``index`` is in a tree
    of ``tree_size`` with the given ``root``. False when the index or the size is
    not a whole number, or the root or a step is not a 32-byte hash."""
    if not is_whole(index) or not is_whole(tree_size) or not 0 <= index < tree_size:
        return False
    if not _hashes([root, *proof]):
        return False
    fn, sn = index, tree_size - 1
    r = hash_leaf(bytes(leaf))
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = hash_node(bytes(p), r)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hash_node(r, bytes(p))
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == bytes(root)


def _subproof(m: int, entries: Sequence[bytes], b: bool) -> List[bytes]:
    n = len(entries)
    if m == n:
        return [] if b else [merkle_tree_hash(entries)]
    k = _k(n)
    if m <= k:
        return _subproof(m, entries[:k], b) + [merkle_tree_hash(entries[k:])]
    return _subproof(m - k, entries[k:], False) + [merkle_tree_hash(entries[:k])]


def consistency_proof(old_size: int, entries: Sequence[bytes]) -> List[bytes]:
    """RFC 6962 consistency proof that the tree of ``old_size`` is a prefix of the
    tree over all ``entries``."""
    n = len(entries)
    if not 0 < old_size <= n:
        raise TransparencyError("old_size must be in (0, len(entries)]")
    if old_size == n:
        return []
    return _subproof(old_size, entries, True)


def verify_consistency(
    old_size: int,
    new_size: int,
    proof: Sequence[bytes],
    old_root: bytes,
    new_root: bytes,
) -> bool:
    """Verify an RFC 6962 consistency proof: that the tree of ``old_size`` with
    ``old_root`` is a prefix of the tree of ``new_size`` with ``new_root``. An
    empty tree has one root, the hash of nothing. False when a size is not a
    whole number, or a root or a step is not a 32-byte hash."""
    if not is_whole(old_size) or not is_whole(new_size) or not 0 <= old_size <= new_size:
        return False
    if not _hashes([old_root, new_root, *proof]):
        return False
    old_root, new_root = bytes(old_root), bytes(new_root)
    if old_size == 0 and old_root != merkle_tree_hash([]):
        return False
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root
    if old_size == 0:
        return len(proof) == 0

    node, last = old_size - 1, new_size - 1
    while node & 1:
        node >>= 1
        last >>= 1

    proof = [bytes(p) for p in proof]
    if old_size & (old_size - 1) == 0:  # old_size is a power of two
        fr = sr = old_root
        idx = 0
    else:
        if not proof:
            return False
        fr = sr = proof[0]
        idx = 1

    while node:
        if idx >= len(proof):
            return False
        if node & 1:
            p = proof[idx]
            idx += 1
            fr = hash_node(p, fr)
            sr = hash_node(p, sr)
        elif node < last:
            p = proof[idx]
            idx += 1
            sr = hash_node(sr, p)
        node >>= 1
        last >>= 1

    while last:
        if idx >= len(proof):
            return False
        sr = hash_node(sr, proof[idx])
        idx += 1
        last >>= 1

    return idx == len(proof) and fr == old_root and sr == new_root


# ---------------------------------------------------------------------------
# The append-only log
# ---------------------------------------------------------------------------


class TransparencyLog:
    """
    An in-memory append-only Merkle log of entry digests. A hosted log persists
    the same structure; the wire artifacts (Signed Tree Heads and proofs) are
    identical either way.
    """

    def __init__(self, entries: Optional[Sequence[bytes]] = None):
        self._entries: List[bytes] = [bytes(e) for e in (entries or [])]

    @property
    def size(self) -> int:
        return len(self._entries)

    def append(self, value: Any) -> int:
        """Append an action (its entry digest) and return its index."""
        self._entries.append(entry_digest(value))
        return len(self._entries) - 1

    def append_digest(self, digest: bytes) -> int:
        if len(digest) != 32:
            raise TransparencyError("entry digest must be 32 bytes")
        self._entries.append(bytes(digest))
        return len(self._entries) - 1

    def root(self) -> bytes:
        return merkle_tree_hash(self._entries)

    def root_multibase(self) -> str:
        return _mb(self.root())

    def inclusion_proof(self, index: int, tree_size: Optional[int] = None) -> List[str]:
        """Audit path for ``index``, against the whole log or its first ``tree_size``
        entries (the tree an older Signed Tree Head committed to)."""
        size = self.size if tree_size is None else tree_size
        if not is_whole(size) or not 0 < size <= self.size:
            raise TransparencyError("tree_size must be in (0, log size]")
        return [_mb(h) for h in inclusion_proof(index, self._entries[:size])]

    def consistency_proof(self, old_size: int) -> List[str]:
        return [_mb(h) for h in consistency_proof(old_size, self._entries)]


# ---------------------------------------------------------------------------
# Signed Tree Heads and verifier-side checks
# ---------------------------------------------------------------------------


def sign_tree_head(
    log_signer: Any,
    log: TransparencyLog,
    *,
    log_id: str,
    timestamp: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a ``SignedTreeHead`` committing to the log's current size and root.

    ``log_id`` names the log and is required. One key can sign heads for several
    logs (shards, a test log next to a production one), and a verifier tells
    them apart only by this name, so each log needs its own. Pass the signer's
    DID when the key signs for exactly one log.

    ``post_quantum=False`` signs with the Ed25519 key alone.

    Raises:
        TransparencyError: When ``log_id`` is not a non-empty string, or the
            signer holds no ML-DSA key and ``post_quantum`` is True.
    """
    if not isinstance(log_id, str) or not log_id:
        raise TransparencyError("sign_tree_head needs the log_id of the log it signs for")
    issued = (timestamp or datetime.now(timezone.utc)).astimezone(timezone.utc)
    sth: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", SIGNED_TREE_HEAD_TYPE],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "issuer": log_signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": {
            "logId": log_id,
            "treeSize": log.size,
            "rootHash": log.root_multibase(),
        },
    }
    return sign_record(log_signer, sth, post_quantum=post_quantum, error=TransparencyError)


def _head_subject(sth: Any) -> Optional[Dict[str, Any]]:
    """The subject of a well-formed Signed Tree Head whose proofs name keys of
    its issuer, else None. Checks no signature."""
    if SIGNED_TREE_HEAD_TYPE not in type_list(sth) or not names_party(sth, issuer_of(sth)):
        return None
    subject = sth.get("credentialSubject")
    if not isinstance(subject, dict):
        return None
    size, root = subject.get("treeSize"), subject.get("rootHash")
    if not is_whole(size) or size < 0 or not isinstance(root, str) or not root:
        return None
    return subject


def verify_tree_head(
    sth: Dict[str, Any],
    log_public_key: Any,
    *,
    log_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """
    Verify a Signed Tree Head's proof and structure. Returns (ok, subject).

    The proof must name a key of the head's ``issuer`` and verify under
    ``log_public_key``; for a did:key issuer that must be the key the DID
    holds. With ``log_mldsa_public_key``, the log's ML-DSA key (raw bytes or a
    "u" Multikey), the head must carry both proofs.
    ``require_post_quantum=False`` checks the Ed25519 proof alone, for a head
    made with an older version. Anything malformed is ``(False, None)``, never an
    exception.
    """
    trust = (log_public_key, log_mldsa_public_key, require_post_quantum)
    subject = _signed_head(sth, *trust)[0]
    return subject is not None, subject


def _signed_head(
    sth: Any, log_public_key: Any, log_mldsa_public_key: Any, require_post_quantum: bool
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The subject of a tree head the log signed, or None and the reason."""
    from vouch.verifier import _coerce_ed25519_public_key

    subject = _head_subject(sth)
    if subject is None:
        return None, REASON_INVALID_STH
    key, mldsa = signer_keys(log_public_key, log_mldsa_public_key, issuer_of(sth))
    problem = proof_problem(
        sth,
        issuer_of(sth),
        _coerce_ed25519_public_key(key) if key is not None else None,
        mldsa_public_key=mldsa,
        require_post_quantum=require_post_quantum,
    )
    if problem is not None:
        return None, second_signature(problem, REASON_INVALID_STH)
    return subject, None


def _checked_head(
    sth: Any, log_public_key: Any, log_mldsa_public_key: Any, require_post_quantum: bool
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """The subject of a tree head, and why it may not be used yet: None when
    it may, :data:`REASON_INVALID_STH`, what the head's second signature lacks
    (``post_quantum_required``, ``mldsa_key_missing``), or
    :data:`REASON_LOG_KEY_REQUIRED`
    when no key was given and the log is not a did:key (the head is well
    formed, but its signature is unchecked)."""
    if log_public_key is not None:
        return _signed_head(sth, log_public_key, log_mldsa_public_key, require_post_quantum)
    subject = _head_subject(sth)
    if subject is None:
        return None, REASON_INVALID_STH
    problem = unkeyed_problem(
        sth,
        issuer_of(sth),
        mldsa_public_key=log_mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    if problem is None:
        return subject, None
    if problem == KEY_REQUIRED:
        return subject, REASON_LOG_KEY_REQUIRED
    return None, second_signature(problem, REASON_INVALID_STH)


def check_inclusion(
    entry: Any,
    index: int,
    sth: Dict[str, Any],
    proof: Sequence[str],
    *,
    log_public_key: Any = None,
    log_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Optional[str]:
    """
    Confirm an action is in the log a Signed Tree Head commits to. Returns None on
    success or a structured reason; a malformed head or proof is a reason, never
    an exception.

    Always pass ``log_public_key``, the log's key as you know it. It says that
    this log signed the head. Without it, the proof of a did:key log is checked
    with the key its DID holds. For any other log nothing can check the
    signature, so the answer is never None: it is
    :data:`REASON_LOG_KEY_REQUIRED` (``log_public_key_required``) when
    everything else holds, and the reason that fails when something else does.
    ``log_mldsa_public_key`` and ``require_post_quantum`` are those of
    :func:`verify_tree_head`.
    """
    subject, unchecked = _checked_head(
        sth, log_public_key, log_mldsa_public_key, require_post_quantum
    )
    if subject is None:
        return unchecked
    if not isinstance(proof, (list, tuple)):
        return REASON_INCLUSION_FAILED
    try:
        leaf = (
            bytes(entry)
            if isinstance(entry, (bytes, bytearray)) and len(entry) == 32
            else entry_digest(entry)
        )
    except (ValueError, TypeError, RecursionError):
        return REASON_INCLUSION_FAILED  # no canonical form, so nothing was logged for it
    try:
        steps, root = [_unmb(p) for p in proof], _unmb(subject["rootHash"])
    except TransparencyError:
        return REASON_INCLUSION_FAILED
    if not verify_inclusion(leaf, index, subject["treeSize"], steps, root):
        return REASON_INCLUSION_FAILED
    return unchecked


def check_consistency(
    old_sth: Dict[str, Any],
    new_sth: Dict[str, Any],
    proof: Sequence[str],
    *,
    log_public_key: Any = None,
    log_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Optional[str]:
    """
    Confirm an older Signed Tree Head is a strict prefix of a newer one, so the log
    did not rewrite or delete history. Returns None on success or a structured
    reason; a malformed head or proof is a reason, never an exception.

    Always pass ``log_public_key``, the log's key as you know it, so both heads
    are checked to be this log's. Without it the answer for a log that is not a
    did:key is never None: see :func:`check_inclusion`. The two heads must name
    one issuer and one ``logId``, else the answer is ``sth_mismatch``: one key
    may sign heads for several logs.
    """
    trust = (log_public_key, log_mldsa_public_key, require_post_quantum)
    old, old_unchecked = _checked_head(old_sth, *trust)
    new, new_unchecked = _checked_head(new_sth, *trust)
    if old is None or new is None:
        return old_unchecked if old is None else new_unchecked
    if issuer_of(old_sth) != issuer_of(new_sth) or old.get("logId") != new.get("logId"):
        return REASON_STH_MISMATCH
    if new["treeSize"] < old["treeSize"]:
        return REASON_TREE_SHRANK
    if not isinstance(proof, (list, tuple)):
        return REASON_CONSISTENCY_FAILED
    try:
        steps = [_unmb(p) for p in proof]
        roots = _unmb(old["rootHash"]), _unmb(new["rootHash"])
    except TransparencyError:
        return REASON_CONSISTENCY_FAILED
    if not verify_consistency(old["treeSize"], new["treeSize"], steps, *roots):
        return REASON_CONSISTENCY_FAILED
    return old_unchecked or new_unchecked


__all__ = [
    "TransparencyError",
    "SIGNED_TREE_HEAD_TYPE",
    "TransparencyLog",
    "entry_digest",
    "merkle_tree_hash",
    "inclusion_proof",
    "verify_inclusion",
    "consistency_proof",
    "verify_consistency",
    "sign_tree_head",
    "verify_tree_head",
    "check_inclusion",
    "check_consistency",
]
