"""
Proven ordering for Pacing Profile records.

Several pacing checks turn on which of two records came first. A red line policy
must be in the log before the measurement it governs. A disclosure commitment
must be in the log before the round closes. A pre-registration's challenge window
must start when the registration became public. A log index or a date that the
signer writes into its own record proves none of this, because the signer can
write any number it likes.

This module lets a verifier prove the order instead. The verifier names a log it
trusts by that log's public key and its log identifier. Each record comes with
evidence: its index in the log, a Signed Tree Head from that log, and an
inclusion proof. The module checks the tree head's signature, that the head
names the trusted log, and the inclusion proof over the record's own canonical
digest, and returns the proven index and the time by which the record was in
the log (the tree head's timestamp).

One key can sign tree heads for more than one log (shards, for example), so the
log identifier is required: indices from two different logs are never compared
as one order. The verifier also holds a current tree head of its own
(``TrustedLog.head``), and a proven check refuses without one, or with one of
size 0, which pins nothing. Every evidence head must be consistent with that
head and no larger than it (the same tree, or a prefix of it shown by a
consistency proof), and every proven index must sit below it, so a log that
forked its history, before or after the verifier's head, cannot place one record
in each branch.

A record's place in the log is given by its signed form, never by the
credential ``id`` its signer chose. Its position key (:func:`position_key`) is
the SHA-256 of its canonical JSON with its proof kept, after removing a proof
``@context`` that equals the document's (the one change to a signed record that
leaves what was signed the same). So the same signed record logged with and
without that proof ``@context`` has one position, while an unsigned draft of it,
or a copy signed again, has a position of its own. Inclusion is always proven
for the exact bytes that were logged (evidence carries them as ``entry``), and a
record's place is the first index of any entry with its position key: an
evidence map may hold a list of evidence for one record, and the lowest proven
index counts. :func:`scan_evidence` builds the map from a scan of the log and
keeps that first index. Which signed records are the same record (identity and
duplicates) is still decided by content, the record without its proof.

Every entry that gives a record its position verifies as that record, so the
checks that count records (operator policies, commitments, device records)
count every entry that could give a position. They read a proof ``@context``
that equals the document's as absent before they verify (:func:`signed_form`).

A check that must see every entry in a range, such as the red line rule that the
shown policy is the operator's latest, takes the verifier's own read of the log
instead (:class:`LogScan`): every entry from index 0 up to the verifier's head,
which must hash to that head's root. Indexes then come from the scan itself.
The scan is only as complete as what the verifier can read. An entry held only
by its digest, or a JSON object logged as text that is not its canonical form,
could be any record, so the scan marks its index as opaque, and checks that
need the entries in a range refuse with ``log_scan_incomplete`` when an opaque
index lies in it. A verifier must hold every entry of its log in full.

Without a trusted log, ordering checks in this package refuse by default. A
caller that accepts the signers' own numbers passes
``allow_asserted_ordering=True``, and the result then says the ordering is
asserted rather than proven.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from vouch.accountability import transparency
from vouch.accountability._owner import names_party
from vouch.crypto.jcs import canonicalize
from vouch._limits import too_deep
from vouch.profiles.pacing._common import (
    PacingError,
    Proofs,
    eddsa_proof,
    content_digest_of,
    mb64,
    parse_iso,
    strict_int,
    unmb64,
)

ORDERING_PROVEN = "proven"
"""Ordering established by inclusion proofs against the verifier's trusted log."""

ORDERING_OBSERVED = "observed"
"""Ordering established by a time the verifier observed itself."""

ORDERING_ASSERTED = "asserted"
"""Ordering taken from the signers' own values under ``allow_asserted_ordering``."""

REASON_ORDERING_UNPROVEN = "ordering_not_proven"
REASON_LOG_EVIDENCE_INVALID = "log_inclusion_not_proven"
REASON_LOG_INDEX_MISMATCH = "log_index_mismatch"
REASON_TRUSTED_HEAD_MISSING = "trusted_head_missing"
"""The verifier's ``TrustedLog`` has no head of its own, or one that does not verify."""
REASON_TRUSTED_HEAD_EMPTY = "trusted_head_empty"
"""The verifier's head is for an empty log, so it pins no history."""
REASON_LOG_SCAN_MISSING = "log_scan_not_supplied"
"""A check that needs the verifier's own read of the log was not given one."""
REASON_LOG_SCAN_MISMATCH = "log_scan_mismatch"
"""The entries the verifier read do not hash to its head's root."""
REASON_LOG_SCAN_INCOMPLETE = "log_scan_incomplete"
"""The verifier holds an entry in a range it must read only by its digest, or as
non-canonical JSON text, so it cannot tell what that entry is."""


class Reasons(list):
    """
    A list of refusal reasons that also records how ordering was established.

    It compares equal to a plain list, so an empty result still means "no
    reasons". ``ordering`` is one of :data:`ORDERING_PROVEN`,
    :data:`ORDERING_OBSERVED`, :data:`ORDERING_ASSERTED`, or None when no
    ordering decision was made.
    """

    def __init__(self, items: Iterable[str] = (), ordering: Optional[str] = None) -> None:
        super().__init__(items)
        self.ordering = ordering


@dataclass(frozen=True)
class TrustedLog:
    """
    The verifier's trust anchor for an append-only log.

    Attributes:
        public_key: The key the log signs its tree heads with.
        log_id: The log identifier every tree head must name. Required, because
            one key may sign heads for several logs, and an index in one of them
            says nothing about order in another. ``sign_tree_head`` writes the
            ``log_id`` its caller names into every head.
        head: The latest Signed Tree Head the verifier holds for this log.
            Every proven check needs it and refuses with ``trusted_head_missing``
            without it, and with ``trusted_head_empty`` when it is for an empty
            log. Every evidence head must be consistent with it and no larger
            than it, every proven index must sit below its size, and checks
            that need the log's current size, such as whether a disclosure
            round has closed, read it from here.
        mldsa_public_key: The ML-DSA key the log signs its tree heads with (raw
            bytes or a "u" Multikey). Every tree head then needs both proofs.
        require_post_quantum: True refuses a tree head with the Ed25519 proof
            alone. Left out with no ``mldsa_public_key``, such a head is checked
            by its Ed25519 proof, and the log says so. A head with two proofs
            needs the ``mldsa_public_key``, unless this is False.
    """

    public_key: Any
    log_id: str
    head: Optional[Dict[str, Any]] = None
    mldsa_public_key: Any = None
    require_post_quantum: Optional[bool] = None

    def __post_init__(self) -> None:
        if not isinstance(self.log_id, str) or not self.log_id:
            raise PacingError("a trusted log needs its log_id")
        if self.mldsa_public_key is not None and self._mldsa_bytes() is None:
            raise PacingError("a trusted log's ML-DSA key is not a usable one")
        if not isinstance(self.require_post_quantum, (bool, type(None))):
            raise PacingError("a trusted log's post-quantum rule is true or false")

    def _mldsa_bytes(self) -> Optional[bytes]:
        """The log's ML-DSA key as raw bytes, or None."""
        from vouch.verifier import _coerce_mldsa_public_key

        key = self.mldsa_public_key
        return None if key is None else _coerce_mldsa_public_key(key)

    def _proofs(self) -> Proofs:
        """How this log's tree heads are read."""
        return Proofs(
            None, self.require_post_quantum, said=self.__dict__.setdefault("_said", set())
        )

    def ed25519_head(self, tree_head: Any) -> Optional[Dict[str, Any]]:
        """
        ``tree_head`` with its Ed25519 proof alone, once its proofs hold as this
        log's rule asks. None when they do not. Whether the Ed25519 proof is this
        log's is for the caller to check.
        """
        from vouch.verifier import _coerce_ed25519_public_key

        if not isinstance(tree_head, dict) or too_deep(tree_head):
            return None
        key = _coerce_ed25519_public_key(self.public_key) if self.public_key is not None else None
        if key is None:
            return None
        issuer = tree_head.get("issuer")
        party = issuer.get("id") if isinstance(issuer, dict) else issuer
        refusal = self._proofs().signature_refusal(
            tree_head, party, key, self._mldsa_bytes(), unpinned=False
        )
        if refusal is not None:
            return None
        proof = tree_head.get("proof")
        if not isinstance(proof, list):
            return tree_head
        if not all(names_party({**tree_head, "proof": one}, party) for one in proof):
            return None
        return {**tree_head, "proof": eddsa_proof(proof)}

    def verified_head(self, tree_head: Any) -> Optional[Dict[str, Any]]:
        """Return a tree head's subject if this log signed it for this log_id, else None."""
        alone = self.ed25519_head(tree_head)
        if alone is None:
            return None
        try:
            ok, subject = transparency.verify_tree_head(alone, self.public_key)
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return None
        if not ok or subject is None:
            return None
        size = subject.get("treeSize")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            return None
        if subject.get("logId") != self.log_id:
            return None
        if not isinstance(subject.get("rootHash"), str):
            return None
        return subject

    def current_size(self) -> Optional[int]:
        """The log size the verifier's own trusted head proves, or None."""
        subject = self.verified_head(self.head)
        return None if subject is None else strict_int(subject["treeSize"])

    def head_failure(self) -> Optional[str]:
        """
        None when the verifier holds a head of its own that verifies for this log
        and covers at least one entry.

        Otherwise ``trusted_head_missing``, or ``trusted_head_empty`` for a head
        of size 0. A proven check cannot tell one history from a fork of it
        without a head that pins some history, so it refuses.
        """
        subject = self.verified_head(self.head)
        if subject is None:
            return REASON_TRUSTED_HEAD_MISSING
        if strict_int(subject["treeSize"]) == 0:
            return REASON_TRUSTED_HEAD_EMPTY
        return None

    def consistent_with_head(self, tree_head: Any, proof: Any) -> bool:
        """
        True when ``tree_head`` describes a prefix of the verifier's own head.

        Without a verifier head the result is False, because nothing shows the
        evidence head belongs to the history the verifier follows. A head larger
        than the verifier's is refused too: the entries past the verifier's head
        are not pinned by anything the verifier holds, so a log could fork after
        it. Two heads of the same size must carry the same root. A smaller head
        needs an RFC 6962 consistency proof from its tree to the verifier's (see
        :func:`log_evidence`).
        """
        mine = self.verified_head(self.head)
        theirs = self.verified_head(tree_head)
        if mine is None or theirs is None:
            return False
        if strict_int(theirs["treeSize"]) > strict_int(mine["treeSize"]):
            return False
        if strict_int(mine["treeSize"]) == strict_int(theirs["treeSize"]):
            return mine["rootHash"] == theirs["rootHash"]
        if not isinstance(proof, list) or not all(isinstance(step, str) for step in proof):
            return False
        try:
            failure = transparency.check_consistency(
                self.ed25519_head(tree_head),
                self.ed25519_head(self.head),
                proof,
                log_public_key=self.public_key,
            )
        except (transparency.TransparencyError, ValueError, TypeError, KeyError):
            return False
        return failure is None


@dataclass(frozen=True)
class LogPosition:
    """Where a record sits in the trusted log, as proven by its evidence."""

    index: int
    tree_size: int
    logged_by: datetime


def log_evidence(
    log: transparency.TransparencyLog,
    index: int,
    tree_head: Dict[str, Any],
    *,
    trusted_head: Optional[Dict[str, Any]] = None,
    entry: Any = None,
) -> Dict[str, Any]:
    """
    Build the inclusion evidence for the entry at ``index``.

    The proof is computed against the tree the given Signed Tree Head commits
    to, so an older head (an earlier, and therefore stronger, logged-by time)
    can be used after the log has grown. A verifier that holds a current head
    needs that older head shown consistent with it: pass the verifier's head as
    ``trusted_head`` and the evidence carries the consistency proof from the
    older tree to it. Evidence against a head larger than the verifier's does
    not verify.

    Pass the exact entry that sits at ``index`` as ``entry`` when it may differ
    in its bytes from the form a verifier is shown (the same signed record with
    or without a proof ``@context``): the evidence then carries it, inclusion is
    proven for those bytes, and the verifier checks that both forms have the
    same position key (:func:`position_key`).
    """
    size = (tree_head.get("credentialSubject") or {}).get("treeSize")
    if not isinstance(size, int) or not 0 <= index < size:
        raise PacingError("index is not inside the tree head")
    evidence: Dict[str, Any] = {
        "index": strict_int(index),
        "treeHead": tree_head,
        "inclusionProof": log.inclusion_proof(index, tree_size=size),
    }
    if entry is not None:
        evidence["entry"] = entry
    if trusted_head is not None:
        other = (trusted_head.get("credentialSubject") or {}).get("treeSize")
        if not isinstance(other, int) or not 0 <= other <= log.size:
            raise PacingError("trusted_head is not a head of this log")
        if other != size:
            smaller, larger = min(size, other), max(size, other)
            prefix = log._entries[:larger]  # the larger tree, as that head committed to it
            evidence["consistencyProof"] = [
                mb64(step) for step in transparency.consistency_proof(smaller, prefix)
            ]
    return evidence


def as_record(entry: Any) -> Optional[Dict[str, Any]]:
    """
    The JSON object a log entry stands for, or None when it is not one.

    A dict is returned as it is, unless it nests deeper than
    ``vouch._limits.MAX_NESTING`` (no record verifies at that depth, so it is
    passed over). A string whose bytes are exactly the canonical JSON of an
    object stands for that object, because the log stores the same entry for
    both, so it is parsed. Any other string is not an object.
    """
    if isinstance(entry, dict):
        return None if too_deep(entry) else entry
    if not isinstance(entry, str) or not entry.startswith("{"):
        return None
    try:
        value = json.loads(entry)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, dict) or too_deep(value):
        return None
    try:
        same = canonicalize(value) == entry.encode("utf-8")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        return None
    return value if same else None


def is_opaque(entry: Any) -> bool:
    """
    True when the verifier holds a log entry in a form it cannot read as what it is.

    That is an entry held only by its 32-byte digest, and a string that parses
    as a JSON object but is not that object's canonical JSON. Either could be a
    signed record that a check needs to see, so a check that must read every
    entry in a range refuses when one lies in it (``log_scan_incomplete``).
    """
    if isinstance(entry, (bytes, bytearray)):
        return True
    if not isinstance(entry, str) or not entry.lstrip(" \t\r\n").startswith("{"):
        return False
    try:
        value = json.loads(entry)
    except (ValueError, RecursionError):
        return False
    if not isinstance(value, dict):
        return False
    return as_record(entry) is None and not too_deep(value)


def signed_form(record: Any) -> Any:
    """
    A record with every proof ``@context`` that equals the document's removed.

    A Data Integrity proof may carry the document's ``@context`` or leave it out
    without changing what was signed, so the two forms are one signed record.
    Signers write the copy; records signed before proofs carried it have none.
    This returns the form without it (a copy; the input is not changed), the
    one form a record's position is keyed by. A proof ``@context`` that differs from
    the document's is kept, so such a record still fails to verify. Anything
    that is not a JSON object is returned as it is.
    """
    if not isinstance(record, dict) or "proof" not in record:
        return record
    context = record.get("@context")

    def strip(proof: Any) -> Any:
        if isinstance(proof, dict) and "@context" in proof and proof["@context"] == context:
            return {key: value for key, value in proof.items() if key != "@context"}
        return proof

    proof = record["proof"]
    shaped = [strip(item) for item in proof] if isinstance(proof, list) else strip(proof)
    if shaped is proof:
        return record
    copy = dict(record)
    copy["proof"] = shaped
    return copy


def position_key(record: Any) -> Optional[str]:
    """
    The key that gives a record its place in the log.

    For a JSON object it is the multibase SHA-256 of the canonical JSON of its
    :func:`signed_form`: the record with its proof kept, and a proof
    ``@context`` equal to the document's removed. So the same signed record
    logged with and without that ``@context`` shares one key, while an unsigned
    draft of it, or a copy signed again, never shares a key with it. A string
    holding exactly an object's canonical JSON is that object. Any other string
    entry is keyed by the SHA-256 of its UTF-8 bytes, the way the log stores it.
    Returns None for any other input, or for an object that cannot be
    canonicalized or nests too deep.
    """
    if isinstance(record, dict):
        if too_deep(record):
            return None
        try:
            return mb64(transparency.entry_digest(signed_form(record)))
        except (transparency.TransparencyError, ValueError, TypeError, RecursionError):
            return None
    if not isinstance(record, str):
        return None
    parsed = as_record(record)
    if parsed is not None:
        return position_key(parsed)
    try:
        return mb64(transparency.entry_digest(record))
    except (transparency.TransparencyError, ValueError, UnicodeError):
        return None


def evidence_key(record: Any) -> Optional[str]:
    """
    The key a record's evidence is filed under: its :func:`position_key`.

    Evidence maps and scans are keyed by where a signed record sits, so an entry
    files evidence only for records it would verify as. Which records are the
    same record (identity, duplicates) is decided by their content
    (``vouch.crypto.data_integrity.content_digest``), not by this key.
    """
    return position_key(record)


def content_key(record: Any) -> Optional[str]:
    """
    A record's identity: the multibase SHA-256 of its canonical JSON without its proof.

    Two forms of one signed record, and two signatures over the same content,
    share it. Returns None for anything that is not a JSON object with a
    canonical form.
    """
    if not isinstance(record, dict) or too_deep(record):
        return None
    try:
        return content_digest_of(record)
    except PacingError:
        return None


def _leaf(entry: Any) -> Optional[bytes]:
    """
    The exact log entry (32 bytes) for something the log holds, or None.

    An object or a string is hashed the way ``TransparencyLog.append`` hashes
    it, however deep it nests. A 32-byte value is taken as the stored digest
    itself, for an entry the verifier holds only by its digest.
    """
    if isinstance(entry, (bytes, bytearray)):
        return bytes(entry) if len(entry) == 32 else None
    if not isinstance(entry, (dict, str)):
        return None
    try:
        return transparency.entry_digest(entry)
    except (transparency.TransparencyError, ValueError, TypeError, RecursionError, UnicodeError):
        return None


def _evidence_items(evidence: Any) -> List[Any]:
    """One evidence object, or a list of them, as a list. Anything else is empty."""
    if isinstance(evidence, dict):
        return [evidence]
    if isinstance(evidence, list):
        return [item for item in evidence if isinstance(item, dict)]
    return []


def _prove_one(entry: Any, evidence: Dict[str, Any], log: TrustedLog) -> Optional[LogPosition]:
    """
    Verify one piece of evidence for one log entry (an object or a string).

    When the evidence carries the ``entry`` that was logged, inclusion is proven
    for those bytes and that entry must have the same position key as ``entry``
    (the same signed record, with or without a proof ``@context`` equal to the
    document's).
    """
    index = evidence.get("index")
    path = evidence.get("inclusionProof")
    tree_head = evidence.get("treeHead")
    if not isinstance(index, int) or isinstance(index, bool) or index < 0:
        return None
    if not isinstance(path, list) or not all(isinstance(step, str) for step in path):
        return None
    head_size = log.current_size()
    if head_size is None or index >= head_size:
        return None
    subject = log.verified_head(tree_head)
    if subject is None:
        return None
    if not log.consistent_with_head(tree_head, evidence.get("consistencyProof")):
        return None
    logged = entry
    if "entry" in evidence:
        logged = evidence["entry"]
        key = position_key(entry)
        if key is None or position_key(logged) != key:
            return None
    leaf = _leaf(logged)
    if leaf is None or isinstance(logged, (bytes, bytearray)):
        return None
    try:
        failure = transparency.check_inclusion(
            leaf, index, log.ed25519_head(tree_head), path, log_public_key=log.public_key
        )
        logged_by = parse_iso(str(tree_head.get("validFrom")))
    except (
        PacingError,
        transparency.TransparencyError,
        ValueError,
        TypeError,
        RecursionError,
        UnicodeError,
    ):
        return None
    if failure is not None:
        return None
    return LogPosition(index=index, tree_size=strict_int(subject["treeSize"]), logged_by=logged_by)


def proven_positions(entry: Any, evidence: Any, log: TrustedLog) -> List[LogPosition]:
    """
    Every index at which ``entry``, in any of its forms, is proven to sit in the trusted log.

    ``evidence`` is one evidence object or a list of them, since one record can
    be appended more than once and in more than one form. Evidence that does
    not verify is ignored. The result is sorted by index, with each index once.
    ``entry`` is a record (a JSON object) or a plain string entry.
    """
    if isinstance(entry, dict):
        if too_deep(entry):
            return []
    elif not isinstance(entry, str):
        return []
    found: Dict[int, LogPosition] = {}
    for item in _evidence_items(evidence):
        position = _prove_one(entry, item, log)
        if position is None:
            continue
        known = found.get(position.index)
        if known is None or position.logged_by < known.logged_by:
            found[position.index] = position
    return [found[index] for index in sorted(found)]


def prove_position(record: Any, evidence: Any, log: TrustedLog) -> Optional[LogPosition]:
    """
    Verify that ``record`` is in the trusted log, and return its first position.

    Inclusion is proven for the exact entry that was logged: the record itself,
    or the form the evidence carries as ``entry``, which must have the same
    position key (:func:`position_key`). An unsigned draft of the record, or a
    copy signed again, never proves its position. ``evidence`` is one evidence object or a list of them (a record
    appended twice sits at two indexes), and the lowest proven index is
    returned, because a record's place in the log is where any form of it first
    appeared. Each evidence head must be signed by the trusted log for its
    ``log_id``, be no larger than the verifier's own head and consistent with
    it, and the index must sit below that head. Default-deny: any malformed
    input returns None.
    """
    if not isinstance(record, dict):
        return None
    positions = proven_positions(record, evidence, log)
    return positions[0] if positions else None


def scan_evidence(
    log: transparency.TransparencyLog,
    entries: Sequence[Any],
    tree_head: Dict[str, Any],
    *,
    trusted_head: Optional[Dict[str, Any]] = None,
    every_index: bool = False,
) -> Dict[str, Any]:
    """
    Build an evidence map from a scan of the log, the first index of each record winning.

    Entries are grouped by :func:`position_key`, so two forms of one signed
    record (with and without a proof ``@context`` equal to the document's) share
    one key and the first index of either counts. Each piece of evidence carries the exact entry logged at its index
    as ``entry``.

    Args:
        log: The log, as the verifier read it.
        entries: The records (objects or strings) the log holds, in log order
            from index 0, so ``entries[i]`` is the entry at index ``i``. Only
            entries inside ``tree_head`` are used.
        tree_head: The Signed Tree Head the inclusion proofs are built against.
        trusted_head: The verifier's own head, when it differs from
            ``tree_head`` (see :func:`log_evidence`).
        every_index: Keep a list of evidence for every index a record sits at,
            in any form, instead of the first one only.

    Returns:
        A map from :func:`evidence_key` to evidence (or, with ``every_index``,
        to a list of evidence in index order).
    """
    size = (tree_head.get("credentialSubject") or {}).get("treeSize")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise PacingError("tree_head carries no tree size")
    found: Dict[str, Any] = {}
    for index, entry in enumerate(entries):
        if index >= size:
            break
        key = position_key(entry)
        if key is None:
            continue
        if every_index:
            found.setdefault(key, []).append(
                log_evidence(log, index, tree_head, trusted_head=trusted_head, entry=entry)
            )
        elif key not in found:
            found[key] = log_evidence(log, index, tree_head, trusted_head=trusted_head, entry=entry)
    return found


class LogScan:
    """
    The verifier's own read of its trusted log, checked against its own head.

    ``entries`` is every entry of the log from index 0, in order, as the
    verifier read it: records (objects), plain strings, or 32-byte digests for
    entries it holds only by digest. Entries past the head are ignored. The
    first ``treeSize`` entries must hash to the head's root, so the scan is the
    log exactly as the head commits to it: no entry can be dropped from it or
    added to it. Indexes then come from the scan: :meth:`first_index` gives the
    first index at which a signed record sits, in any of its forms
    (:func:`position_key`).

    A scan can only show what the verifier can read. ``opaque`` lists the
    indexes of entries it holds only by digest, or as JSON object text that is
    not canonical (:func:`is_opaque`): each could be any record. A check that
    must see every entry in a range refuses with ``log_scan_incomplete`` when
    one of these indexes lies in it (:meth:`opaque_below`,
    :meth:`opaque_between`).

    Build one with :func:`read_log`, which returns the refusal reason instead
    of raising.
    """

    def __init__(self, log: TrustedLog, entries: Sequence[Any]) -> None:
        failure = log.head_failure()
        if failure is not None:
            raise LogScanError(failure)
        subject = log.verified_head(log.head)
        if subject is None:
            raise LogScanError(REASON_TRUSTED_HEAD_MISSING)
        size = strict_int(subject["treeSize"])
        if isinstance(entries, (str, bytes, dict)) or not isinstance(entries, Sequence):
            raise LogScanError(REASON_LOG_SCAN_MISMATCH)
        if len(entries) < size:
            raise LogScanError(REASON_LOG_SCAN_MISMATCH)
        kept = list(entries[:size])
        leaves: List[bytes] = []
        for index, entry in enumerate(kept):
            leaf = _leaf(entry)
            if leaf is None:
                raise LogScanError(REASON_LOG_SCAN_MISMATCH, index)
            leaves.append(leaf)
        try:
            root = unmb64(str(subject["rootHash"]))
        except PacingError as exc:
            raise LogScanError(REASON_LOG_SCAN_MISMATCH) from exc
        if transparency.merkle_tree_hash(leaves) != root:
            raise LogScanError(REASON_LOG_SCAN_MISMATCH)
        try:
            logged_by = parse_iso(str((log.head or {}).get("validFrom")))
        except PacingError as exc:
            raise LogScanError(REASON_LOG_SCAN_MISMATCH) from exc
        self.log = log
        self.size = size
        self.entries: Tuple[Any, ...] = tuple(kept)
        self.logged_by = logged_by
        self._first: Dict[str, int] = {}
        opaque: List[int] = []
        for index, entry in enumerate(kept):
            if is_opaque(entry):
                opaque.append(index)
                continue
            key = position_key(entry)
            if key is not None and key not in self._first:
                self._first[key] = index
        self.opaque: Tuple[int, ...] = tuple(opaque)

    def first_index(self, record: Any) -> Optional[int]:
        """The first index at which ``record``, in any of its signed forms, sits in the scan, or None."""
        key = position_key(record)
        return None if key is None else self._first.get(key)

    def position(self, record: Any) -> Optional[LogPosition]:
        """The record's first position, logged by the verifier head's time, or None."""
        index = self.first_index(record)
        if index is None:
            return None
        return LogPosition(index=index, tree_size=self.size, logged_by=self.logged_by)

    def opaque_below(self, index: int) -> bool:
        """True when an entry the verifier cannot read sits at an index below ``index``."""
        return any(found < index for found in self.opaque)

    def opaque_between(self, low: int, high: int) -> bool:
        """True when an entry the verifier cannot read sits strictly between two indexes."""
        return any(low < found < high for found in self.opaque)

    def records(self) -> Iterator[Tuple[int, Dict[str, Any]]]:
        """
        Every entry that is a JSON object, with its index, in log order.

        Each is given in its :func:`signed_form` (a proof ``@context`` equal to
        the document's read as absent), so a check that verifies what it reads
        counts every form that gives a record its position.
        """
        for index, entry in enumerate(self.entries):
            record = as_record(entry)
            if record is not None:
                yield index, signed_form(record)


class LogScanError(PacingError):
    """
    A log scan could not be built. ``reason`` is the refusal reason.

    ``index`` names the entry that could not be read, when one entry is the cause.
    """

    def __init__(self, reason: str, index: Optional[int] = None) -> None:
        message = reason if index is None else f"{reason} (entry {index})"
        super().__init__(message)
        self.reason = reason
        self.index = index


def read_log(log: TrustedLog, entries: Any) -> Tuple[Optional[LogScan], Optional[str]]:
    """
    Build the verifier's :class:`LogScan`, or say why it cannot be built.

    Returns ``(scan, None)``, or ``(None, reason)``: ``trusted_head_missing``
    or ``trusted_head_empty`` for the verifier's head, ``log_scan_not_supplied``
    when ``entries`` is None, and ``log_scan_mismatch`` when the entries do not
    hash to the head's root.
    """
    if entries is None:
        failure = log.head_failure()
        return None, failure or REASON_LOG_SCAN_MISSING
    try:
        return LogScan(log, entries), None
    except LogScanError as exc:
        return None, exc.reason


def asserted_index(subject: Any, field_name: str = "logIndex") -> Optional[int]:
    """A signer-written log index, if it is a well-formed non-negative int."""
    if not isinstance(subject, dict):
        return None
    value = subject.get(field_name)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        return None
    return value


def claimed_index_conflicts(subject: Any, proven: int, field_name: str = "logIndex") -> bool:
    """True when a record names a log index and it is not the proven one."""
    if not isinstance(subject, dict) or field_name not in subject:
        return False
    return asserted_index(subject, field_name) != proven


def evidence_for(evidence: Optional[Dict[str, Any]], record: Any) -> Any:
    """
    Look up a record's evidence by its position key (:func:`position_key`).

    The value may be one evidence object or a list of them. The signer-chosen
    credential ``id`` is never used, so a rival record that reuses an ``id``
    cannot take another record's evidence.
    """
    if not isinstance(evidence, dict) or not isinstance(record, (dict, str)):
        return None
    key = position_key(record)
    return evidence.get(key) if key is not None else None
