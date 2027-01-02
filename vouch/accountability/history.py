"""
One agent's history: every record about one agent DID, from every local
source, in one ordered timeline, each record checked before it is shown.

An agent leaves traces in many places: the hash-chained audit trail, the
flight recorder's log, transparency log receipts, the delegation grants it
issued and received, the revocations a vitals service saw, and the heartbeat
sessions, live_passes and equivocation proofs a vitals service keeps. Answering
"what did this agent do, and can I trust what I am reading" means opening
each one with its own tool. :func:`build_history` reads them all for one DID
and merges them by time.

Every record gets a status:

- ``verified``: its integrity check passed against something the caller
  vouched for: a signature by a key the caller gave (or the agent's own
  did:key), an audit trail entry covered by a signed head checked with a
  key the caller gave, an inclusion proof under a signed tree head.
- ``failed``: the check ran and failed. ``reason`` says which check, in a
  fixed word. Such a record is shown, marked, never dropped: a forged or
  edited record is exactly what an investigator needs to see.
- ``unverifiable``: nothing here can vouch for it. It is signed, but no key
  for its signer was given; or it is an audit trail entry whose hash chain
  holds but no signed head covers it (anyone can write a hash chain, so an
  intact chain proves nothing about who wrote it); or it was signed by a
  did:key that is neither the agent nor a key the caller gave (anyone can
  make a did:key and sign a grant or a live pass with it).
- ``unsigned``: the format carries no signature or hash to check (the
  flight recorder's log, a vitals service's local revocation list and journal
  bookkeeping). It is shown as written.

Nothing here contacts the network: the agent's own did:key is checked from
its DID, any other signer needs its key passed in (``keys``). Call arguments
and key material are never copied into the timeline.

``vouch history <did>`` is the command line front for this module.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from vouch.crypto.record_proofs import (
    MLDSA_KEY_MISSING,
    POST_QUANTUM_REASONS,
    POST_QUANTUM_REQUIRED,
    READ_ONE_SIGNATURE,
    check_rule,
    signer_keys,
)

__all__ = [
    "HistoryRecord",
    "build_history",
    "history_json",
    "render_table",
    "VERIFIED",
    "FAILED",
    "UNVERIFIABLE",
    "UNSIGNED",
]

#: How to read a head with one signature, for the log.
READ_OLDER_HEADS = f"{READ_ONE_SIGNATURE} (vouch history --no-require-post-quantum)"

VERIFIED = "verified"
FAILED = "failed"
UNVERIFIABLE = "unverifiable"
UNSIGNED = "unsigned"

#: The most bytes read from any one source file.
MAX_SOURCE_BYTES = 64 * 1024 * 1024
#: The most records one source may add (the rest are reported as one record).
MAX_RECORDS_PER_SOURCE = 100_000


@dataclass
class HistoryRecord:
    """One line of the timeline.

    Attributes:
      time: when it happened (protocol time, UTC), or None when the source
        does not say.
      source: where it came from: ``audit-trail``, ``flight-recorder``,
        ``transparency``, ``grant``, ``revocation``, ``lineage``,
        ``live_pass``.
      event: what happened, in a few words (``grant issued``, ``session
        opened``, ``equivocation proven`` ...).
      status: ``verified``, ``failed``, ``unverifiable`` or ``unsigned``.
      reason: why it failed or could not be checked (a fixed word), else None.
      summary: a short, plain description (no call arguments, no keys).
      ref: where to find it: ``file:line`` or an id.
    """

    time: Optional[str]
    source: str
    event: str
    status: str
    summary: str = ""
    reason: Optional[str] = None
    ref: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "time": self.time,
            "source": self.source,
            "event": self.event,
            "status": self.status,
            "summary": self.summary,
        }
        if self.reason is not None:
            out["reason"] = self.reason
        if self.ref is not None:
            out["ref"] = self.ref
        return out


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _short(value: Any, limit: int = 80) -> str:
    """Plain printable text, at most ``limit`` characters."""
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    text = "".join(ch if ch.isprintable() else "?" for ch in text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# A date, or a date and time with no timezone, as some logs write them: read as
# UTC. One fixed form, so a file gives the same timeline on every Python.
_PLAIN_TIME = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2})(?:[T ]([0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?)"
    r"(Z|[+-][0-9]{2}:[0-9]{2})?)?"
)


def _time(value: Any) -> Optional[str]:
    """A time as protocol time (UTC, whole seconds), from protocol-time text,
    a date with or without a time (UTC when it names no timezone, a space for
    the ``T`` accepted), or a Unix timestamp. None when unreadable."""
    from vouch import timefmt

    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            moment = datetime.fromtimestamp(value, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return timefmt.format_protocol_time(moment)
    match = _PLAIN_TIME.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    day, clock, zone = match.groups()
    try:
        return timefmt.format_protocol_time(
            timefmt.parse_protocol_time(f"{day}T{clock or '00:00:00'}{zone or 'Z'}")
        )
    except ValueError:
        return None


def _read(path: str, *, trail: bool = False) -> bytes:
    """A source file's bytes. ``trail``: an audit trail, read between its
    writer's writes."""
    from vouch.accountability.audit_trail import _locked

    with open(path, "rb") as handle:
        if trail:
            with _locked(handle.fileno(), shared=True):
                handle.seek(0)
                data = handle.read(MAX_SOURCE_BYTES + 1)
        else:
            data = handle.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise ValueError("the file is larger than 64 MiB")
    return data


def _loads(text: str) -> Any:
    """JSON read as the core reads it: a name given twice, or NaN or
    Infinity, is not JSON, because readers differ on which copy wins."""
    from vouch.keys import _unique_members

    def _no_constant(name: str) -> Any:
        raise ValueError(f"{name} is not a JSON number")

    return json.loads(text, object_pairs_hook=_unique_members, parse_constant=_no_constant)


def _json_items(path: str) -> List[Tuple[str, Any]]:
    """A JSON file of one object, a JSON list, or JSON lines: (ref, item)."""
    data = _read(path).decode("utf-8", errors="replace")
    stripped = data.strip()
    if not stripped:
        return []
    try:
        whole = _loads(stripped)
    except ValueError:
        whole = None
    else:
        if isinstance(whole, list):
            return [(f"{path}#{i}", item) for i, item in enumerate(whole)]
        return [(path, whole)]
    out = []
    for number, line in enumerate(data.split("\n"), start=1):
        if not line.strip():
            continue
        try:
            out.append((f"{path}:{number}", _loads(line)))
        except ValueError:
            out.append((f"{path}:{number}", _Unreadable()))
    return out


class _Unreadable:
    """A line that is not JSON."""


def _files(paths: Iterable[str]) -> List[str]:
    """Files named, and the ``.json``/``.jsonl`` files inside folders named."""
    out: List[str] = []
    for path in paths:
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                full = os.path.join(path, name)
                if os.path.isfile(full) and name.endswith((".json", ".jsonl")):
                    out.append(full)
        else:
            out.append(path)
    return out


def _issuer(credential: Mapping[str, Any]) -> Optional[str]:
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) else None


class _Keys:
    """Ed25519 keys by DID: those passed in, then did:key's own. ML-DSA keys
    only as passed in, on their own or with the Ed25519 key."""

    def __init__(
        self,
        keys: Optional[Mapping[str, Any]],
        resolver: Optional[Callable],
        mldsa_keys: Optional[Mapping[str, Any]] = None,
        require_post_quantum: bool = True,
    ) -> None:
        from vouch.verifier import _coerce_any_public_key

        self._keys: Dict[str, Any] = {}
        self._mldsa: Dict[str, bytes] = {}
        for did, given in (keys or {}).items():
            key, own = signer_keys(given, None, did)
            if own is not None:
                self._mldsa[did] = _mldsa_key(did, own)
            coerced = _coerce_any_public_key(key)
            if coerced is None:
                raise ValueError(f"the key given for {_short(did)} is not an Ed25519 public key")
            self._keys[did] = coerced
        self._resolver = resolver
        self.require_post_quantum = check_rule(require_post_quantum)
        # The ML-DSA keys that came with audit_head_key and log_public_key.
        self.head_mldsa: Any = None
        self.log_mldsa: Any = None
        for did, key in (mldsa_keys or {}).items():
            self._mldsa[did] = _mldsa_key(did, key)

    def mldsa(self, did: Optional[str]) -> Optional[bytes]:
        """The ML-DSA-44 key the caller gave for ``did``, if any."""
        return self._mldsa.get(did) if isinstance(did, str) else None

    def given(self, did: Optional[str]) -> Any:
        """The key the caller gave for ``did`` (in ``keys`` or through the
        resolver), never one read from a did:key itself."""
        from vouch.verifier import _coerce_any_public_key

        if not isinstance(did, str):
            return None
        if did in self._keys:
            return self._keys[did]
        if self._resolver is not None:
            found = self._resolver(did)
            if found is not None:
                return _coerce_any_public_key(found)
        return None

    def get(self, did: Optional[str]) -> Any:
        from vouch.verifier import _coerce_any_public_key, _resolve_did_key

        if not isinstance(did, str):
            return None
        if did in self._keys:
            return self._keys[did]
        if self._resolver is not None:
            found = self._resolver(did)
            if found is not None:
                return _coerce_any_public_key(found)
        return _resolve_did_key(did)


def _mldsa_key(did: str, key: Any) -> bytes:
    """An ML-DSA public key (any level) given as a Multikey string (or its
    raw bytes)."""
    from vouch.crypto import multikey

    if isinstance(key, (bytes, bytearray)) and multikey.mldsa_algorithm_of_length(len(key)):
        return bytes(key)
    try:
        alg, raw = multikey.decode(key) if isinstance(key, str) else (None, b"")
    except ValueError as e:
        if str(e) == multikey.REASON_PQ_KEY_NOT_BASE64URL:
            raise ValueError(f"the ML-DSA key given for {_short(did)}: {e}") from None
        alg, raw = None, b""
    if alg not in multikey.MLDSA_ALGORITHMS:
        raise ValueError(f"the ML-DSA key given for {_short(did)} is not an ML-DSA Multikey")
    return raw


def _proof_check(
    document: Mapping[str, Any],
    signer_did: Optional[str],
    keys: _Keys,
    *,
    missing: str = "no_key_for_signer",
    given_only: bool = False,
) -> Tuple[str, Optional[str]]:
    """(status, reason) for a document's eddsa-jcs-2022 proof by ``signer_did``.

    A proof set must be a well-formed set (one eddsa-jcs-2022 proof and at
    least one post-quantum proof). With no ML-DSA-44 key given for the
    signer, history checks its eddsa-jcs-2022 proof only, so a proof set
    whose Ed25519 proof verifies is ``unverifiable`` with
    ``post_quantum_proof_not_checked``, never ``verified``. History cannot
    tell on its own that a post-quantum proof was expected: a proof set cut
    down to its Ed25519 proof reads as a plain signed record. Give the
    signer's ML-DSA-44 key to close that: then an Ed25519 and ML-DSA-44
    proof set is checked whole, and a record from that signer with no
    post-quantum proof fails (``post_quantum_proof_missing``)."""
    from vouch.crypto import data_integrity
    from vouch.crypto.data_integrity_hybrid import (
        CRYPTOSUITE_EDDSA,
        CRYPTOSUITE_SLHDSA128,
        mldsa_suite_of_public,
        proof_suites,
        verify_proof_set,
    )

    proof = document.get("proof")
    proof_set = isinstance(proof, list)
    mldsa_key = keys.mldsa(signer_did)
    whole = document
    if proof_set:
        suites = proof_suites(dict(document))
        if not suites:
            return FAILED, "proof_malformed"
        if mldsa_key is not None and mldsa_suite_of_public(mldsa_key) not in suites:
            return FAILED, "post_quantum_proof_missing"
        classical = [
            p for p in proof if isinstance(p, dict) and p.get("cryptosuite") == "eddsa-jcs-2022"
        ]
        if len(classical) != 1:
            return FAILED, "proof_malformed"
        document = dict(document, proof=classical[0])
        proof = classical[0]
    if not isinstance(proof, dict):
        return FAILED, "proof_missing"
    # The full check's rule: a proof for assertionMethod naming the signer.
    if not data_integrity._proof_bound_to_issuer(proof, signer_did):
        return FAILED, "proof_not_by_signer"
    key = keys.given(signer_did) if given_only else keys.get(signer_did)
    if key is None:
        return UNVERIFIABLE, missing
    try:
        ok = data_integrity.verify_proof(dict(document), key)
    except (ValueError, TypeError):
        ok = False
    if not ok:
        return FAILED, "signature_invalid"
    if not proof_set:
        if mldsa_key is not None:
            return FAILED, "post_quantum_proof_missing"
        return VERIFIED, None
    if mldsa_key is None:
        return UNVERIFIABLE, "post_quantum_proof_not_checked"
    # Check the Ed25519 and ML-DSA-44 proofs together. Each proof signs the
    # document on its own, so a member left out (an SLH-DSA proof, whose key
    # history does not take) does not change what the others sign.
    checked = [
        p
        for p in whole["proof"]
        if isinstance(p, dict) and p.get("cryptosuite") != CRYPTOSUITE_SLHDSA128
    ]
    try:
        pair_ok = verify_proof_set(
            dict(whole, proof=checked), ed25519_public_key=key, mldsa_public_key=mldsa_key
        )
    except (ValueError, TypeError):
        pair_ok = False
    if not pair_ok:
        return FAILED, "signature_invalid"
    if len(checked) != len(whole["proof"]):
        # Its Ed25519 and ML-DSA-44 proofs hold; the SLH-DSA proof is not checked.
        return UNVERIFIABLE, "post_quantum_proof_not_checked"
    return VERIFIED, None


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------


def _head_document(head: Any) -> Any:
    """A signed head: as given (a dict), or read from a JSON file."""
    if isinstance(head, Mapping):
        return dict(head)
    return _loads(_read(str(head)).decode("utf-8"))


def _raw_key(key: Any) -> Optional[bytes]:
    try:
        from cryptography.hazmat.primitives import serialization

        return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except Exception:  # noqa: BLE001 - not an Ed25519 key object
        return None


def _post_quantum_verdict(
    problem: Optional[str], mldsa_key: Any
) -> Optional[Tuple[str, Optional[str]]]:
    """(status, reason) for a signed head, or a log's tree head, when all that
    is wrong is its post-quantum proof. A head with the Ed25519 proof alone
    failed when its signer's ML-DSA key is known, and
    is not verified when it is not. A head with both proofs and no ML-DSA key
    to check the second is not verified either. None for any other problem."""
    if problem == POST_QUANTUM_REQUIRED:
        return FAILED if mldsa_key is not None else UNVERIFIABLE, "post_quantum_proof_missing"
    if problem == MLDSA_KEY_MISSING:
        return UNVERIFIABLE, "post_quantum_proof_not_checked"
    return None


def _head_verdict(
    entries: List[Any],
    head: Any,
    head_key: Any,
    keys: _Keys,
    did: str,
    head_signers: Sequence[str],
) -> Tuple[str, Optional[str], int]:
    """(status, reason, count) the signed head gives the entries it covers.

    ``entries`` is the trail as read, None for a line that could not be
    read. ``count`` is how many entries, from the start, the head covers.

    The head counts only when it is checked with a key the caller vouched for
    (``head_key``, or the key ``keys`` gives a DID in ``head_signers``) and its
    proof names a key of the party in ``signedBy``. It never counts when the
    agent signed it: an agent vouching for its own trail proves nothing. Then
    every entry from the first to the ``count``-th must
    link to the one before and hash to what it says, recomputed here, and the
    last one's recomputed hash must be the head. One break anywhere in that
    range fails the whole range (``head_chain_broken``): a forged prefix
    followed by the genuine last entry must not pass as covered.
    """
    from vouch.accountability import audit_trail as at
    from vouch.accountability._owner import proof_problem

    if head is None:
        return UNVERIFIABLE, "no_signed_head", 0
    try:
        doc = _head_document(head)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return FAILED, "signed_head_unreadable", 0
    if not isinstance(doc, dict) or doc.get("type") != at.TRAIL_HEAD_TYPE:
        return FAILED, "signed_head_unreadable", 0
    count = doc.get("count")
    declared = doc.get("head")
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        return FAILED, "signed_head_unreadable", 0
    if not isinstance(declared, str):
        return FAILED, "signed_head_unreadable", 0
    signer = doc.get("signedBy")
    if signer == did:
        return UNVERIFIABLE, "head_signed_by_agent", 0
    if head_key is not None:
        key = head_key
    elif isinstance(signer, str) and signer in head_signers:
        key = keys.given(signer)
    else:
        key = None
    if key is None:
        return UNVERIFIABLE, "no_key_for_signed_head", 0
    agent_key = _raw_key(keys.get(did))
    if agent_key is not None and agent_key == _raw_key(key):
        return UNVERIFIABLE, "head_signed_by_agent", 0
    mldsa = keys.mldsa(signer) or (keys.head_mldsa if head_key is not None else None)
    problem = proof_problem(
        doc,
        signer,
        key,
        mldsa_public_key=mldsa,
        require_post_quantum=keys.require_post_quantum,
        option=READ_OLDER_HEADS,
    )
    if problem is not None:
        found = _post_quantum_verdict(problem, mldsa)
        return (*(found or (FAILED, "signed_head_invalid")), 0)
    if len(entries) < count:
        return FAILED, "truncated", 0
    prev = at.GENESIS_HASH
    for index in range(count):
        entry = entries[index]
        if entry is None or entry.seq != index or entry.prev_hash != prev:
            return FAILED, "head_chain_broken", count
        try:
            computed = entry.compute_hash()
        except (TypeError, ValueError, RecursionError):
            return FAILED, "head_chain_broken", count
        if computed != entry.entry_hash:
            return FAILED, "head_chain_broken", count
        prev = computed
    if prev != declared:
        return FAILED, "head_mismatch", 0
    return VERIFIED, None, count


def _audit_trail(
    did: str,
    path: str,
    keys: _Keys,
    head: Any = None,
    head_key: Any = None,
    head_signers: Sequence[str] = (),
) -> List[HistoryRecord]:
    """The hash-chained audit trail: every entry's link is checked; entries
    after a broken link are marked failed too (their place in the chain can
    no longer be trusted).

    A hash chain alone proves nothing about who wrote it: anyone can write a
    fresh, intact chain with any entries in it. So an entry is ``verified``
    only when a signed head (see
    :func:`vouch.accountability.audit_trail.signed_head`) covers it and the
    head checks with a key the caller gave. An intact entry with no such head
    is ``unverifiable`` (``no_signed_head``); one appended after the head was
    signed is ``unverifiable`` (``after_signed_head``)."""
    from vouch.accountability import audit_trail as at

    text = _read(path, trail=True).decode("utf-8", errors="replace")
    parsed: List[Tuple[str, Any]] = []
    for number, line in enumerate(text.split("\n"), start=1):
        if not line:
            continue
        ref = f"{path}:{number}"
        try:
            parsed.append((ref, at._parse_line(line)))
        except (ValueError, RecursionError):
            parsed.append((ref, None))
    head_status, head_reason, covered = _head_verdict(
        [entry for _, entry in parsed], head, head_key, keys, did, head_signers
    )

    out: List[HistoryRecord] = []
    prev = at.GENESIS_HASH
    index = 0
    broken: Optional[int] = None
    for ref, entry in parsed:
        if entry is None:
            out.append(
                HistoryRecord(
                    None, "audit-trail", "unreadable entry", FAILED, "", "entry_malformed", ref
                )
            )
            if broken is None:
                broken = index
            index += 1
            continue
        reason: Optional[str] = None
        if broken is not None:
            reason = "after_broken_link"
        elif entry.seq != index:
            reason = "sequence_broken"
        elif entry.prev_hash != prev:
            reason = "link_broken"
        else:
            try:
                computed = entry.compute_hash()
            except (TypeError, ValueError, RecursionError):
                computed = ""
            if computed != entry.entry_hash:
                reason = "hash_mismatch"
        if reason is not None and broken is None:
            broken = index
        prev = entry.entry_hash
        index += 1
        meta = entry.metadata if isinstance(entry.metadata, dict) else {}
        if entry.actor != did and meta.get("did") != did:
            continue
        if head_reason == "head_chain_broken" and index <= covered:
            # The head covers this entry, and the covered range does not hold.
            status, reason = FAILED, head_reason
        elif reason is not None:
            status = FAILED
        elif head_status == VERIFIED and index > covered:
            status, reason = UNVERIFIABLE, "after_signed_head"
        else:
            status, reason = head_status, head_reason
        summary = entry.action
        if entry.decision:
            summary += f" -> {entry.decision}"
        if entry.resource:
            summary += f" on {_short(entry.resource, 60)}"
        out.append(
            HistoryRecord(
                _time(entry.timestamp),
                "audit-trail",
                "audit entry",
                status,
                _short(summary, 120),
                reason,
                f"{ref} seq {entry.seq}",
            )
        )
    return out


def _flight_recorder(did: str, path: str) -> List[HistoryRecord]:
    """The flight recorder's JSON lines: no hash, no signature."""
    out: List[HistoryRecord] = []
    for ref, item in _json_items(path):
        if not isinstance(item, dict):
            out.append(
                HistoryRecord(
                    None, "flight-recorder", "unreadable line", FAILED, "", "line_malformed", ref
                )
            )
            continue
        if item.get("did") != did:
            continue
        event = item.get("event")
        summary = _short(event if isinstance(event, str) else "?", 20)
        if isinstance(item.get("tool"), str):
            summary += f" {_short(item['tool'], 60)}"
        if isinstance(item.get("reason"), str):
            summary += f" ({_short(item['reason'], 60)})"
        out.append(
            HistoryRecord(
                _time(item.get("timestamp")),
                "flight-recorder",
                "tool call logged",
                UNSIGNED,
                summary,
                "log_has_no_signature",
                ref,
            )
        )
    return out


def _transparency(did: str, path: str, keys: _Keys, log_key: Any) -> List[HistoryRecord]:
    """Transparency log receipts: ``{"entry", "index", "proof", "sth"}``.
    The inclusion proof is checked against the tree head; the tree head's
    signature with ``log_key``; the entry's own proof with its issuer's key."""
    from vouch.accountability import transparency as tl
    from vouch.accountability._owner import proof_problem, unkeyed_problem

    out: List[HistoryRecord] = []
    for ref, item in _json_items(path):
        entry = item.get("entry") if isinstance(item, dict) else None
        if not isinstance(entry, dict):
            out.append(
                HistoryRecord(
                    None, "transparency", "unreadable receipt", FAILED, "", "receipt_malformed", ref
                )
            )
            continue
        subject = entry.get("credentialSubject")
        subject_id = subject.get("id") if isinstance(subject, dict) else None
        issuer = _issuer(entry)
        if issuer != did and subject_id != did:
            continue
        sth = item.get("sth")
        index = item.get("index")
        proof = item.get("proof")
        status, reason = VERIFIED, None
        if (
            not isinstance(sth, dict)
            or isinstance(index, bool)
            or not isinstance(index, int)
            or not isinstance(proof, list)
        ):
            status, reason = FAILED, "receipt_malformed"
        else:
            log = _issuer(sth)
            log_mldsa = keys.mldsa(log) or keys.log_mldsa
            rule = {
                "mldsa_public_key": log_mldsa,
                "require_post_quantum": keys.require_post_quantum,
                "option": READ_OLDER_HEADS,
            }
            unproved = _post_quantum_verdict(
                proof_problem(sth, log, log_key, **rule)
                if log_key is not None
                else unkeyed_problem(sth, log, **rule),
                log_mldsa,
            )
            problem = None
            if unproved is None:
                problem = tl.check_inclusion(
                    entry,
                    index,
                    sth,
                    proof,
                    log_public_key=log_key,
                    log_mldsa_public_key=log_mldsa,
                    require_post_quantum=keys.require_post_quantum,
                )
            if unproved is not None:
                status, reason = unproved
            elif problem is not None and problem != tl.REASON_LOG_KEY_REQUIRED:
                status, reason = FAILED, problem
            elif log_key is None:
                status, reason = UNVERIFIABLE, "no_log_key"
        if status != FAILED and (issuer is None or "proof" not in entry):
            # A log takes whatever is submitted: an inclusion proof says the
            # entry is in the log, never who wrote it. With no signature on
            # the entry itself, nothing does.
            status, reason = UNVERIFIABLE, "entry_not_signed"
        elif status != FAILED:
            # Anyone can make a did:key, sign a credential naming the agent
            # and get it logged: only the agent's own key, or a key the
            # caller gave, says who wrote the entry.
            entry_status, entry_reason = _proof_check(
                entry, issuer, keys, missing="issuer_not_given", given_only=issuer != did
            )
            if entry_status == FAILED or (entry_status == UNVERIFIABLE and status == VERIFIED):
                status, reason = entry_status, entry_reason
        intent = subject.get("intent") if isinstance(subject, dict) else None
        action = intent.get("action") if isinstance(intent, dict) else None
        summary = f"logged at index {index}" if isinstance(index, int) else "logged"
        if isinstance(action, str):
            summary = f"{_short(action, 40)}, {summary}"
        out.append(
            HistoryRecord(
                _time(entry.get("validFrom"))
                or _time(sth.get("validFrom") if isinstance(sth, dict) else None),
                "transparency",
                "action logged",
                status,
                summary,
                reason,
                ref,
            )
        )
    return out


def _grants(did: str, paths: Sequence[str], keys: _Keys) -> List[HistoryRecord]:
    """Delegation grants (credentials whose intent names a delegatee), alone
    or in grant chains, issued by or to ``did``."""
    out: List[HistoryRecord] = []
    seen = set()
    for path in _files(paths):
        for ref, item in _json_items(path):
            grants = item if isinstance(item, list) else [item]
            for position, grant in enumerate(grants):
                where = ref if len(grants) == 1 else f"{ref}[{position}]"
                if not isinstance(grant, dict):
                    if isinstance(item, _Unreadable):
                        out.append(
                            HistoryRecord(
                                None,
                                "grant",
                                "unreadable grant",
                                FAILED,
                                "",
                                "grant_malformed",
                                where,
                            )
                        )
                    continue
                subject = grant.get("credentialSubject")
                intent = subject.get("intent") if isinstance(subject, dict) else None
                delegatee = intent.get("delegatee") if isinstance(intent, dict) else None
                issuer = _issuer(grant)
                if not isinstance(delegatee, str) or did not in (issuer, delegatee):
                    continue
                key = json.dumps([grant.get("id"), grant.get("proof")], sort_keys=True, default=str)
                if key in seen:
                    continue
                seen.add(key)
                # The agent's own did:key speaks for the agent. Anyone can
                # make a did:key and sign a grant to the agent with it, so a
                # grant from someone else counts only under a key the caller
                # gave for that issuer.
                status, reason = _proof_check(
                    grant,
                    issuer,
                    keys,
                    missing="issuer_not_given",
                    given_only=issuer != did,
                )
                action = intent.get("action")
                actions = action if isinstance(action, list) else [action]
                what = ", ".join(_short(a, 30) for a in actions if isinstance(a, str)) or "?"
                if issuer == did:
                    event, summary = "grant issued", f"{what} to {_short(delegatee, 60)}"
                else:
                    event, summary = "grant received", f"{what} from {_short(issuer, 60)}"
                until = _time(grant.get("validUntil"))
                if until:
                    summary += f", until {until}"
                out.append(
                    HistoryRecord(
                        _time(grant.get("validFrom")),
                        "grant",
                        event,
                        status,
                        summary,
                        reason,
                        where,
                    )
                )
    return out


def _revocations(did: str, directory: str) -> List[HistoryRecord]:
    """The vitals service's revocation list: the operator's own records, unsigned."""
    path = os.path.join(directory, "revocations.json")
    if not os.path.isfile(path):
        return []
    try:
        data = _loads(_read(path).decode("utf-8"))
        items = data.get("revocations") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise ValueError("no revocations list")
    except (ValueError, UnicodeDecodeError):
        return [
            HistoryRecord(
                None, "revocation", "unreadable revocation list", FAILED, "", "file_malformed", path
            )
        ]
    out = []
    for number, item in enumerate(items):
        if not isinstance(item, dict) or item.get("did") != did:
            continue
        reason_text = item.get("reason")
        by = item.get("revoked_by")
        summary = "revoked"
        if isinstance(reason_text, str) and reason_text:
            summary += f": {_short(reason_text, 60)}"
        if isinstance(by, str):
            summary += f" (by {_short(by, 60)})"
        out.append(
            HistoryRecord(
                _time(item.get("revoked_at")),
                "revocation",
                "revocation seen",
                UNSIGNED,
                summary,
                "local_record_has_no_signature",
                f"{path}#{number}",
            )
        )
    return out


def _opening_check(opening: Mapping[str, Any], did: str, keys: _Keys) -> Tuple[str, Optional[str]]:
    from vouch.heartbeat.lineage import strip_sidecars

    if opening.get("subject_did") != did:
        return FAILED, "opening_names_another_agent"
    return _proof_check(strip_sidecars(dict(opening)), did, keys)


def _lineage(did: str, directory: str, keys: _Keys) -> List[HistoryRecord]:
    """The vitals service's lineage journal: sessions opened (each signed opening
    checked with the agent's key), freezes with their equivocation proofs,
    and the operator's resets."""
    from vouch.heartbeat.lineage import verify_equivocation_proof

    path = os.path.join(directory, "lineage.jsonl")
    if not os.path.isfile(path):
        return []
    out: List[HistoryRecord] = []
    # A session's opening is journalled as the head and as a succession;
    # the same opening is shown once, with what it follows when the journal
    # says. A different opening text for the same session is its own record.
    openings: Dict[Any, HistoryRecord] = {}
    # Each opening is written once, so the other line of its session holds
    # none: that line is shown only when no line holds the opening.
    with_opening = set()
    without: List[Tuple[str, HistoryRecord]] = []
    for ref, entry in _json_items(path):
        if not isinstance(entry, dict):
            out.append(
                HistoryRecord(
                    None, "lineage", "unreadable journal line", FAILED, "", "line_malformed", ref
                )
            )
            continue
        if entry.get("did") != did:
            continue
        op = entry.get("op")
        record = entry.get("entry")
        if op in ("head", "succ") and isinstance(record, dict):
            session = record.get("session")
            text = record.get("opening")
            pred = entry.get("pred")
            follows = ""
            if isinstance(pred, str):
                follows = f" follows {_short(pred[len('session:') :] if pred.startswith('session:') else pred, 60)}"
            known = isinstance(session, str) and (text is None or isinstance(text, str))
            held = openings.get((session, text)) if known else None
            if held is not None:
                if follows and " follows " not in held.summary:
                    held.summary += follows
                continue
            summary = f"session {_short(session, 60)}{follows}"
            if not isinstance(text, str):
                shown = HistoryRecord(
                    None, "lineage", "session opened", UNSIGNED, summary, "opening_not_kept", ref
                )
            else:
                try:
                    opening = _loads(text)
                except ValueError:
                    opening = None
                if not isinstance(opening, dict):
                    shown = HistoryRecord(
                        None, "lineage", "session opened", FAILED, summary, "opening_malformed", ref
                    )
                else:
                    status, reason = _opening_check(opening, did, keys)
                    if opening.get("session_id") != session and status != FAILED:
                        status, reason = FAILED, "opening_names_another_session"
                    shown = HistoryRecord(
                        _time(opening.get("issued_at")),
                        "lineage",
                        "session opened",
                        status,
                        summary,
                        reason,
                        ref,
                    )
            out.append(shown)
            if known:
                openings[(session, text)] = shown
                if text is None:
                    without.append((session, shown))
                else:
                    with_opening.add(session)
        elif op == "freeze" and isinstance(record, dict) and isinstance(record.get("keys"), dict):
            agent_key = keys.get(did)
            for frozen_key, proof in record["keys"].items():
                beats = proof.get("heartbeats") if isinstance(proof, dict) else None
                beats = [b for b in beats if isinstance(b, dict)] if isinstance(beats, list) else []
                times = [_time(b.get("issued_at")) for b in beats]
                when = max([t for t in times if t], default=None)
                sessions = [_short(b.get("session_id"), 40) for b in beats]
                summary = "key held twice: sessions " + " and ".join(sessions)
                if agent_key is not None:
                    ok, why = verify_equivocation_proof(
                        proof,
                        agent_key,
                        mldsa_public_key=keys.mldsa(did),
                        require_post_quantum=keys.require_post_quantum,
                    )
                    status, reason = (VERIFIED, None) if ok else (FAILED, why)
                    if why in POST_QUANTUM_REASONS:
                        status, reason = _post_quantum_verdict(why, keys.mldsa(did))
                else:
                    # No key of the agent's own was given, so this only asks
                    # whether the proof holds together.
                    ok, why = verify_equivocation_proof(
                        proof, frozen_key, require_post_quantum=False
                    )
                    status = UNVERIFIABLE if ok else FAILED
                    reason = "no_key_for_agent" if ok else why
                out.append(
                    HistoryRecord(
                        when, "lineage", "equivocation proven", status, summary, reason, ref
                    )
                )
        elif op == "drop_head":
            out.append(
                HistoryRecord(
                    None,
                    "lineage",
                    "lineage reset",
                    UNSIGNED,
                    "the vitals service dropped its chain head",
                    "journal_entry_has_no_signature",
                    ref,
                )
            )
        elif op == "unfreeze":
            out.append(
                HistoryRecord(
                    None,
                    "lineage",
                    "freeze dropped",
                    UNSIGNED,
                    "the vitals service dropped a freeze",
                    "journal_entry_has_no_signature",
                    ref,
                )
            )
    for session, shown in without:
        if session in with_opening:
            out.remove(shown)
    return out


def _live_passes(did: str, paths: Sequence[str], keys: _Keys) -> List[HistoryRecord]:
    """LivePasses for ``did``: each proof checked with its vitals service's
    key at the live pass's own start time (an old live pass is history, not a
    failure)."""
    from vouch import timefmt
    from vouch.heartbeat.live_pass import _verify_live_pass

    out: List[HistoryRecord] = []
    for path in _files(paths):
        for ref, item in _json_items(path):
            live_passes = item if isinstance(item, list) else [item]
            for position, live_pass in enumerate(live_passes):
                where = ref if len(live_passes) == 1 else f"{ref}[{position}]"
                if not isinstance(live_pass, dict):
                    out.append(
                        HistoryRecord(
                            None,
                            "livePass",
                            "unreadable live pass",
                            FAILED,
                            "",
                            "live_pass_malformed",
                            where,
                        )
                    )
                    continue
                subject = live_pass.get("credentialSubject")
                if not isinstance(subject, dict) or subject.get("id") != did:
                    continue
                # A live pass names one vitals service, or several (a quorum).
                named_issuers = live_pass.get("issuer")
                issuers = named_issuers if isinstance(named_issuers, list) else [_issuer(live_pass)]
                issuers = [i for i in issuers if isinstance(i, str)]
                # Anyone can make a did:key and vouch for the agent with it:
                # only a vitals service whose key the caller gave counts.
                issuer = next((i for i in issuers if keys.given(i) is not None), None)
                key = keys.given(issuer)
                start = live_pass.get("validFrom")
                if key is None:
                    status, reason = UNVERIFIABLE, "vitals_not_given"
                elif not timefmt.is_protocol_time(start):
                    status, reason = FAILED, "live_pass_malformed"
                else:
                    ok, why = _verify_live_pass(
                        live_pass,
                        key,
                        at_time=timefmt.parse_protocol_time(start),
                        clock_skew_seconds=0,
                        allow_self_issued=False,
                        subject_public_key=None,
                        mldsa_public_key=keys.mldsa(issuer),
                        require_post_quantum=keys.require_post_quantum,
                    )
                    status, reason = (VERIFIED, None) if ok else (FAILED, why.split(":", 1)[0])
                    if why in POST_QUANTUM_REASONS:
                        status, reason = _post_quantum_verdict(why, keys.mldsa(issuer))
                summary = f"from {_short(', '.join(issuers) or '?', 60)}"
                session = subject.get("sessionId")
                if isinstance(session, str):
                    summary += f", session {_short(session, 40)}"
                until = _time(live_pass.get("validUntil"))
                if until:
                    summary += f", until {until}"
                out.append(
                    HistoryRecord(
                        _time(start), "livePass", "live pass issued", status, summary, reason, where
                    )
                )
    return out


# ---------------------------------------------------------------------------
# The timeline
# ---------------------------------------------------------------------------


def build_history(
    did: str,
    *,
    audit_trails: Sequence[str] = (),
    audit_heads: Sequence[Any] = (),
    audit_head_key: Any = None,
    audit_head_signers: Sequence[str] = (),
    flight_recorders: Sequence[str] = (),
    transparency: Sequence[str] = (),
    grants: Sequence[str] = (),
    vitals_dirs: Sequence[str] = (),
    live_passes: Sequence[str] = (),
    keys: Optional[Mapping[str, Any]] = None,
    key_resolver: Optional[Callable[[str], Any]] = None,
    log_public_key: Any = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> List[HistoryRecord]:
    """Every record about ``did`` from the given sources, checked and
    ordered by time (records whose source gives no time come last, in the
    order read).

    Args:
      did: the agent DID.
      audit_trails: audit trail JSONL files (vouch.accountability.audit_trail).
      audit_heads: signed heads (``signed_head`` output, as dicts or JSON
        files), one per audit trail, in the same order. The n-th head covers
        the n-th trail; a trail with no head has its entries marked
        ``unverifiable`` (``no_signed_head``).
      audit_head_key: the public key the heads are checked with.
      audit_head_signers: DIDs you trust to sign audit heads; a head whose
        ``signedBy`` is one of them is checked with the key ``keys`` gives
        for it. A head is checked only through one of these two, never with
        a key read from a did:key alone, and never when the agent itself
        signed it (``head_signed_by_agent``).
      flight_recorders: flight recorder logs (JSON lines).
      transparency: files of transparency log receipts, each
        ``{"entry": <credential>, "index": n, "proof": [...], "sth": <SignedTreeHead>}``.
      grants: grant files or folders of them (a grant, or a grant chain).
      vitals_dirs: heartbeat vitals service data directories (``revocations.json``
        and ``lineage.jsonl``).
      live_passes: LivePass files (one, a list, or JSON lines).
      keys: ``{did: public key}`` for the signers you vouch for: grant
        issuers, vitals services, log entry issuers, the DIDs in
        ``audit_head_signers``, and the agent itself when
        it is not a did:key. A grant from another did:key, or a live pass from
        a vitals service, is verified only with a key given here.
      key_resolver: ``did -> public key`` asked after ``keys``.
      log_public_key: the transparency log's key, to check its tree heads.
      mldsa_keys: ``{did: ML-DSA-44 public key}`` (a Multikey string) for
        signers that sign with a post-quantum proof set. History cannot know
        a post-quantum proof was expected without it. With a key here, that
        signer's Ed25519 and ML-DSA-44 proof sets are checked whole, and a
        record from it without a post-quantum proof fails
        (``post_quantum_proof_missing``). The signer of an audit head, and a
        transparency log, sign with both keys, so give their ML-DSA keys here
        too. A signer given as its identity in ``keys``, ``audit_head_key`` or
        ``log_public_key`` brings its own.
      require_post_quantum: A signed head and a tree head need both signatures.
        False checks the Ed25519 signature of each alone, for heads made with
        an older version.

    A source that cannot be read at all becomes one ``failed`` record; the
    other sources are still read.

    Raises:
      ValueError: ``did`` is not a DID, a key in ``keys`` is not an
        Ed25519 public key, or a key in ``mldsa_keys`` is not an ML-DSA-44
        Multikey.
    """
    if not isinstance(did, str) or not did.startswith("did:"):
        raise ValueError("history needs an agent DID, such as did:key:z6Mk...")
    if len(audit_heads) > len(audit_trails):
        raise ValueError("each signed audit head goes with one audit trail: name the trails too")
    resolved = _Keys(keys, key_resolver, mldsa_keys, require_post_quantum)
    head_key = None
    if audit_head_key is not None:
        from vouch.verifier import _coerce_any_public_key

        given, resolved.head_mldsa = signer_keys(audit_head_key)
        head_key = _coerce_any_public_key(given)
        if head_key is None:
            raise ValueError("the audit head key is not an Ed25519 public key")
    log_key = None
    if log_public_key is not None:
        from vouch.verifier import _coerce_any_public_key

        given, resolved.log_mldsa = signer_keys(log_public_key)
        log_key = _coerce_any_public_key(given)
        if log_key is None:
            raise ValueError("the transparency log key is not an Ed25519 public key")

    jobs: List[Tuple[str, str, Callable[[], List[HistoryRecord]]]] = []
    heads = list(audit_heads) + [None] * (len(audit_trails) - len(audit_heads))
    for path, head in zip(audit_trails, heads):
        jobs.append(
            (
                "audit-trail",
                path,
                lambda p=path, h=head: _audit_trail(
                    did, p, resolved, h, head_key, tuple(audit_head_signers)
                ),
            )
        )
    for path in flight_recorders:
        jobs.append(("flight-recorder", path, lambda p=path: _flight_recorder(did, p)))
    for path in transparency:
        jobs.append(("transparency", path, lambda p=path: _transparency(did, p, resolved, log_key)))
    if grants:
        jobs.append(("grant", ", ".join(grants), lambda: _grants(did, grants, resolved)))
    for directory in vitals_dirs:
        jobs.append(("revocation", directory, lambda d=directory: _revocations(did, d)))
        jobs.append(("lineage", directory, lambda d=directory: _lineage(did, d, resolved)))
    if live_passes:
        jobs.append(
            ("livePass", ", ".join(live_passes), lambda: _live_passes(did, live_passes, resolved))
        )

    records: List[HistoryRecord] = []
    for source, where, job in jobs:
        try:
            found = job()
        except (OSError, ValueError, UnicodeDecodeError, RecursionError) as exc:
            found = [
                HistoryRecord(
                    None,
                    source,
                    "source not readable",
                    FAILED,
                    _short(type(exc).__name__),
                    "source_unreadable",
                    where,
                )
            ]
        if len(found) > MAX_RECORDS_PER_SOURCE:
            kept = found[:MAX_RECORDS_PER_SOURCE]
            kept.append(
                HistoryRecord(
                    None,
                    source,
                    "more records",
                    FAILED,
                    f"{len(found) - len(kept)} more not shown",
                    "too_many_records",
                    where,
                )
            )
            found = kept
        records.extend(found)
    order = {id(r): n for n, r in enumerate(records)}
    records.sort(key=lambda r: (r.time is None, r.time or "", order[id(r)]))
    return records


def history_json(did: str, records: Sequence[HistoryRecord]) -> Dict[str, Any]:
    """The timeline as one JSON object: the DID, a count per status and the
    records."""
    counts = {VERIFIED: 0, FAILED: 0, UNVERIFIABLE: 0, UNSIGNED: 0}
    for record in records:
        counts[record.status] = counts.get(record.status, 0) + 1
    return {"did": did, "counts": counts, "records": [r.to_dict() for r in records]}


_MARK = {VERIFIED: "ok", FAILED: "FAILED", UNVERIFIABLE: "unchecked", UNSIGNED: "unsigned"}


def render_table(did: str, records: Sequence[HistoryRecord]) -> str:
    """The timeline as a plain text table, one record per line, failures
    marked ``FAILED`` with their reason."""
    lines = [f"History of {did}", ""]
    if not records:
        lines.append("No records found for this DID in the sources given.")
        return "\n".join(lines) + "\n"
    rows = []
    for r in records:
        status = _MARK.get(r.status, r.status)
        if r.reason and r.status in (FAILED, UNVERIFIABLE):
            status += f" ({r.reason})"
        rows.append((r.time or "-", r.source, r.event, status, r.summary))
    headers = ("TIME", "SOURCE", "EVENT", "CHECK", "DETAIL")
    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers[:4])]

    def line(cells: Sequence[str]) -> str:
        return "  ".join(c.ljust(widths[i]) for i, c in enumerate(cells[:4])) + "  " + cells[4]

    lines.append(line(headers))
    lines.extend(line(row) for row in rows)
    counts = history_json(did, records)["counts"]
    lines.append("")
    lines.append(
        f"{len(records)} records: {counts[VERIFIED]} verified, {counts[FAILED]} failed, "
        f"{counts[UNVERIFIABLE]} not checkable here, {counts[UNSIGNED]} unsigned"
    )
    return "\n".join(lines) + "\n"
