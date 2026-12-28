"""
Reputation ledger and signed snapshot (reputation Phase 3a, free SDK tier).

A `ReputationLedger` is an in-process, Merkle-backed, append-only store of
verified receipts about agents. On append it verifies each receipt's signature
against a caller-supplied key resolver, so only authentic receipts enter. It
computes a score with the Phase 2 aggregation function and exposes a Merkle root
over an agent's receipts, so a consumer can be handed the receipts plus inclusion
proofs and recompute the score rather than trust the ledger.

`build_reputation_credential` issues a signed `ReputationCredential`: a snapshot
of an agent's score plus the evidence Merkle root, signed by whoever runs the
ledger. The hosted registry and HTTP API are a separate (commercial) layer on
top; this module is self-hostable and open.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from vouch.crypto import data_integrity
from vouch.crypto.jcs import canonicalize
from vouch.crypto.merkle import MerkleTree
from vouch.profiles.reputation.receipts import (
    ReceiptError,
    _in_force,
    _type_list,
    normalize_receipt,
    _claim_digest,
    receipt_subject,
)
from vouch.profiles.reputation.aggregate import ReputationScore, aggregate_receipts
from vouch import timefmt
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
REPUTATION_CREDENTIAL_TYPE = "ReputationCredential"

KeyResolver = Callable[[str], Any]  # issuer DID -> public key (or None if unknown)


class LedgerError(Exception):
    """Raised on a receipt the ledger will not admit."""


def _iso(dt: datetime) -> str:
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]


def _verify(credential: Dict[str, Any], public_key: Any) -> bool:
    from vouch.verifier import _coerce_ed25519_public_key

    pub = _coerce_ed25519_public_key(public_key) if public_key is not None else None
    if pub is None:
        return False
    try:
        return data_integrity.verify_proof(credential, pub)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return False


def _whole_digest(receipt: Dict[str, Any]) -> str:
    """The older dispute digest: SHA-256 of the whole canonical receipt, proof included."""
    raw = hashlib.sha256(canonicalize(receipt)).digest()
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _attach_proof(credential: Dict[str, Any], signer: Any) -> Dict[str, Any]:
    raw = getattr(signer, "_raw_priv", None)
    if raw is None:
        raise LedgerError("signing requires a Signer with an Ed25519 key")
    credential["proof"] = data_integrity.build_proof(
        credential, raw, signer.verification_method_id()
    )
    return credential


def receipt_digest(receipt: Dict[str, Any]) -> str:
    """
    A receipt's content digest: multibase SHA-256 of its canonical JSON without its proof.

    A proof may carry the document's ``@context`` or not without changing what
    was signed, so two copies of one signed receipt can differ in their bytes.
    They share this digest.

    Raises:
        ValueError: The receipt is not a JSON object with a canonical form.
    """
    try:
        raw = data_integrity.content_digest(receipt)
    except (TypeError, RecursionError) as exc:
        raise ValueError("receipt has no canonical form") from exc
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class ReputationLedger:
    """
    Append-only, Merkle-backed store of verified receipts, with scoring.

    Each signed receipt counts once. A receipt whose issuer and ``id`` are
    already in the ledger, or whose content digest (:func:`receipt_digest`) is,
    is a resend of one already admitted: ``append`` ignores it and returns
    False instead of raising, so sending a receipt twice is harmless.
    """

    def __init__(self, *, resolver: KeyResolver, **agg_kwargs: Any) -> None:
        self._resolver = resolver
        self._agg = agg_kwargs
        self._receipts: Dict[str, List[Dict[str, Any]]] = {}
        self._excluded: Set[str] = set()
        self._excluded_digests: Set[str] = set()
        self._excluded_whole_digests: Set[str] = set()
        self._excluded_claims: Set[str] = set()
        self._seen_ids: Set[Tuple[str, str]] = set()
        self._seen_digests: Set[str] = set()

    def append(self, receipt: Dict[str, Any]) -> bool:
        """
        Verify and admit a receipt.

        Returns True when the receipt was admitted, and False when it was
        ignored because the ledger already holds it: the same issuer and ``id``,
        or the same content digest (the receipt without its proof). Raises
        LedgerError if it cannot be admitted: no subject or issuer, no key for
        the issuer, or a signature that does not verify.
        """
        agent = receipt_subject(receipt)
        if not agent:
            raise LedgerError("receipt has no subject DID")
        issuer = receipt.get("issuer")
        if not issuer:
            raise LedgerError("receipt has no issuer")
        key = self._resolver(issuer)
        if key is None:
            raise LedgerError(f"no key resolved for issuer {issuer}")
        if not _verify(receipt, key):
            raise LedgerError("receipt signature did not verify")
        try:
            digest = receipt_digest(receipt)
        except ValueError as exc:
            raise LedgerError("receipt has no canonical form") from exc
        try:
            normalize_receipt(receipt)
            _claim_digest(receipt)
        except ReceiptError as exc:
            raise LedgerError(str(exc)) from exc
        except (TypeError, ValueError, AttributeError, RecursionError) as exc:
            raise LedgerError("receipt cannot be read") from exc
        receipt_id = receipt.get("id")
        id_key = (str(issuer), receipt_id) if isinstance(receipt_id, str) and receipt_id else None
        if digest in self._seen_digests or (id_key is not None and id_key in self._seen_ids):
            return False
        self._seen_digests.add(digest)
        if id_key is not None:
            self._seen_ids.add(id_key)
        self._receipts.setdefault(agent, []).append(receipt)
        return True

    def _is_excluded(self, receipt: Dict[str, Any]) -> bool:
        return (
            receipt.get("id") in self._excluded
            or receipt_digest(receipt) in self._excluded_digests
            or bool(self._excluded_whole_digests)
            and _whole_digest(receipt) in self._excluded_whole_digests
        )

    def _active(self, agent: str) -> List[Dict[str, Any]]:
        held = self._receipts.get(agent, [])
        # Excluding a receipt excludes what it says: a copy signed again under
        # a new id or date does not count either, also when the ledger never
        # held the disputed receipt itself.
        claims = {_claim_digest(r) for r in held if self._is_excluded(r)}
        claims |= self._excluded_claims
        return [r for r in held if not self._is_excluded(r) and _claim_digest(r) not in claims]

    def receipts(self, agent: str) -> List[Dict[str, Any]]:
        return list(self._active(agent))

    def count(self, agent: str) -> int:
        return len(self._active(agent))

    def merkle(self, agent: str) -> Optional[MerkleTree]:
        leaves = [canonicalize(r) for r in self._active(agent)]
        return MerkleTree(leaves) if leaves else None

    def root(self, agent: str) -> Optional[str]:
        tree = self.merkle(agent)
        return tree.root_multibase() if tree is not None else None

    def score(self, agent: str, *, at: Optional[datetime] = None, **kw: Any) -> ReputationScore:
        merged = {**self._agg, **kw}
        return aggregate_receipts(self._active(agent), agent=agent, at=at, **merged)

    def exclude(self, receipt_id: str) -> None:
        """Drop a receipt from scoring and the evidence root by its id."""
        self._excluded.add(receipt_id)

    def exclude_digest(self, digest: str) -> None:
        """Drop the receipt with this content digest (:func:`receipt_digest`)."""
        self._excluded_digests.add(digest)

    def apply_resolution(self, resolution: Dict[str, Any], arbiter_public_key: Any) -> bool:
        """
        Verify an arbiter's DisputeResolution; if it is upheld, exclude the disputed
        receipt. Returns True when a receipt the ledger holds now was excluded.

        A resolution that names the receipt's digest excludes exactly the
        receipts with that content (or, for a dispute made before content
        digests, the receipt whose whole canonical JSON has that digest). The
        ledger remembers the digest, so a matching receipt that arrives after
        the resolution is excluded too, whatever order the two came in. It
        returns False when the ledger holds no matching receipt yet. One that
        names only an id excludes by id. One that names the receipt's claim
        also excludes a copy signed again under a new id or date, even when the
        ledger never sees the disputed receipt itself.
        """
        if not _verify(resolution, arbiter_public_key):
            raise LedgerError("dispute resolution did not verify")
        subject = resolution.get("credentialSubject") or {}
        if not subject.get("upheld"):
            return False
        named = subject.get("receipt") or {}
        receipt_id = named.get("id") if isinstance(named, dict) else None
        if not receipt_id:
            raise LedgerError("resolution names no receipt")
        claim = named.get("claim")
        if isinstance(claim, str) and claim:
            self._excluded_claims.add(claim)
        digest = named.get("digest")
        if isinstance(digest, str) and digest:
            self._excluded_digests.add(digest)
            self._excluded_whole_digests.add(digest)
            matched = False
            for receipts in self._receipts.values():
                for receipt in receipts:
                    if digest in (receipt_digest(receipt), _whole_digest(receipt)):
                        self.exclude_digest(receipt_digest(receipt))
                        matched = True
            return matched
        self.exclude(receipt_id)
        return True

    def snapshot(
        self,
        signer: Any,
        agent: str,
        *,
        at: Optional[datetime] = None,
        valid_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Issue a signed ReputationCredential for the agent's current standing."""
        check_valid_seconds(valid_seconds)
        score = self.score(agent, at=at)
        return build_reputation_credential(
            signer,
            agent,
            score,
            evidence_root=self.root(agent),
            receipt_count=self.count(agent),
            valid_from=at,
            valid_seconds=valid_seconds,
        )


def build_reputation_credential(
    signer: Any,
    agent: str,
    score: ReputationScore,
    *,
    evidence_root: Optional[str] = None,
    receipt_count: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Issue a signed snapshot of an agent's reputation score."""
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": agent,
        "score": {
            "version": score.version,
            "composite": score.composite,
            "dimensions": score.dimensions,
        },
    }
    if evidence_root is not None:
        subject["evidenceRoot"] = evidence_root
    if receipt_count is not None:
        subject["receiptCount"] = receipt_count

    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", REPUTATION_CREDENTIAL_TYPE],
        "id": f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _attach_proof(credential, signer)


def verify_reputation_credential(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    at: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
):
    """
    Verify a ReputationCredential snapshot. Returns (ok, subject).

    A snapshot is refused outside its ``validFrom`` and ``validUntil``. One
    issued with no ``validUntil`` has no end.

    Args:
        credential: The signed snapshot.
        public_key: The issuer's public key.
        at: The moment to check the dates at (aware datetime), default now.
            Give a past moment to check a snapshot kept as a record.
        clock_skew_seconds: How far the issuer's clock may differ from yours,
            a whole number from 0 to 120. The default is 30, as elsewhere in
            the SDK, so a fresh snapshot from another machine verifies at once.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``at`` is a naive datetime, or the
            clock skew is not allowed.
    """
    at = timefmt.resolve_now(at, "at")
    skew = timefmt.check_clock_skew(clock_skew_seconds)
    ok, subject = _signed_snapshot(credential, public_key)
    if not ok or not _in_force(credential, at, skew):
        return False, None
    return True, subject


def _signed_snapshot(credential: Any, public_key: Any):
    """Check a snapshot's type and signature, and not its dates. Returns (ok, subject)."""
    if not isinstance(credential, dict):
        return False, None
    if REPUTATION_CREDENTIAL_TYPE not in _type_list(credential):
        return False, None
    if not _verify(credential, public_key):
        return False, None
    subject = credential.get("credentialSubject") or {}
    if not isinstance(subject, dict):
        return False, None
    return True, subject


__all__ = [
    "REPUTATION_CREDENTIAL_TYPE",
    "KeyResolver",
    "LedgerError",
    "ReputationLedger",
    "build_reputation_credential",
    "receipt_digest",
    "verify_reputation_credential",
]
