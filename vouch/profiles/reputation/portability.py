"""
Privacy-preserving reputation portability (reputation Phase 5).

A `ReputationThresholdProof` lets an agent prove a predicate over its reputation
(composite >= 75, or reliability >= 0.9) without revealing the score or the
underlying receipts. The registry evaluates the predicate and signs the boolean
result, optionally bound to an `audience` so proofs are not linkable across
verifiers.

This is selective disclosure: the verifier trusts the issuer's signature on the
predicate result rather than recomputing it from hidden data. A full
zero-knowledge range proof, which would hide the score even from the issuer and
need no trusted issuer, is a later cryptographic upgrade. The credential shape
here is forward-compatible: the signed assertion can be swapped for a zk proof
object without changing how it is referenced.
"""

from __future__ import annotations

import operator
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from vouch.crypto.record_proofs import issuer_problem, sign_record
from vouch import timefmt
from vouch.profiles.reputation.aggregate import ReputationScore
from vouch.profiles.reputation.receipts import _in_force, _subject, _type_list
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
REPUTATION_PROOF_TYPE = "ReputationThresholdProof"

_OPS = {">=": operator.ge, ">": operator.gt, "<=": operator.le, "<": operator.lt, "==": operator.eq}

ScoreLike = Union[ReputationScore, Dict[str, Any]]


class PortabilityError(Exception):
    """Raised on a malformed predicate or proof."""


def _iso(dt: datetime) -> str:
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]


def _composite(score: ScoreLike) -> Optional[float]:
    if isinstance(score, ReputationScore):
        return score.composite
    return score.get("composite")


def _dimensions(score: ScoreLike) -> Dict[str, float]:
    if isinstance(score, ReputationScore):
        return dict(score.dimensions)
    return dict(score.get("dimensions") or {})


def _resolve(score: ScoreLike, path: str) -> Optional[float]:
    if path == "composite":
        return _composite(score)
    if path.startswith("dimensions."):
        return _dimensions(score).get(path.split(".", 1)[1])
    return None


def _eval(score: ScoreLike, predicate: Dict[str, Any]) -> bool:
    op = _OPS.get(predicate.get("op"))
    if op is None:
        raise PortabilityError(f"unsupported op: {predicate.get('op')!r}")
    val = _resolve(score, predicate.get("path", ""))
    if val is None:
        return False
    return bool(op(float(val), float(predicate["value"])))


def build_reputation_proof(
    signer: Any,
    agent: str,
    score: ScoreLike,
    *,
    predicates: List[Dict[str, Any]],
    audience: Optional[str] = None,
    evidence_root: Optional[str] = None,
    valid_from: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a ReputationThresholdProof. Each predicate is `{path, op, value}` where
    `path` is "composite" or "dimensions.<name>". The proof carries only the
    predicate and whether it is satisfied, never the score itself.

    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    check_valid_seconds(valid_seconds)
    if not predicates:
        raise PortabilityError("at least one predicate is required")
    assertions = [
        {
            "path": p["path"],
            "op": p["op"],
            "value": p["value"],
            "satisfied": _eval(score, p),
        }
        for p in predicates
    ]
    subject: Dict[str, Any] = {"id": agent, "assertions": assertions}
    if audience is not None:
        subject["audience"] = audience
    if evidence_root is not None:
        subject["evidenceRoot"] = evidence_root

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", REPUTATION_PROOF_TYPE],
        "id": f"urn:uuid:{uuid.uuid4()}",
        "issuer": signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return sign_record(signer, credential, post_quantum=post_quantum, error=PortabilityError)


def verify_reputation_proof(
    proof: Dict[str, Any],
    public_key: Any,
    *,
    require: Optional[List[Dict[str, Any]]] = None,
    audience: Optional[str] = None,
    at: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
):
    """
    Verify the issuer's signature and the proof's dates and, optionally, that the
    required predicates are present and satisfied and the audience matches.
    Returns (ok, assertions).

    A proof is refused before its ``validFrom`` and after its ``validUntil``. One
    issued with no ``validUntil`` has no end, so give ``valid_seconds`` when you
    build a proof.

    Args:
        proof: The signed ReputationThresholdProof.
        public_key: The issuer's public key.
        require: The predicates that must be in the proof and satisfied.
        audience: The audience the proof must name.
        at: The moment to check the dates at (aware datetime), default now.
        clock_skew_seconds: How far the issuer's clock may differ from yours,
            a whole number from 0 to 120. The default is 30, as elsewhere in
            the SDK, so a fresh proof from another machine verifies at once.
        mldsa_public_key: The issuer's ML-DSA key (raw bytes or a "u"
            Multikey), pinned or from its DID document. The proof must carry
            both signatures.
        require_post_quantum: Both signatures are needed. False checks the
            Ed25519 one alone, for a record made with an older version.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``at`` is a naive datetime, or the
            clock skew is not allowed.
    """
    at = timefmt.resolve_now(at, "at")
    skew = timefmt.check_clock_skew(clock_skew_seconds)
    if not isinstance(proof, dict) or REPUTATION_PROOF_TYPE not in _type_list(proof):
        return False, None

    problem = issuer_problem(
        proof,
        public_key,
        mldsa_public_key=mldsa_public_key,
        require_post_quantum=require_post_quantum,
        lone_names_party=False,
    )
    if problem is not None:
        return False, None

    if not _in_force(proof, at, skew):
        return False, None

    if not isinstance(proof.get("credentialSubject"), dict):
        return False, None  # a proof of the wrong shape shows nothing
    subject = _subject(proof)
    if audience is not None and subject.get("audience") != audience:
        return False, None

    assertions = subject.get("assertions") or []
    if not isinstance(assertions, list):
        return False, None
    if require is not None:
        index: Dict[Any, bool] = {}
        for a in assertions:
            try:
                key = (a["path"], a["op"], str(a["value"]))
                # Stated twice, a predicate holds only when both statements say so.
                index[key] = index.get(key, True) and a["satisfied"] is True
            except (KeyError, TypeError, IndexError):
                continue  # not a statement, so it shows nothing
        for p in require:
            if not index.get((p["path"], p["op"], str(p["value"])), False):
                return False, assertions

    return True, assertions


__all__ = [
    "REPUTATION_PROOF_TYPE",
    "PortabilityError",
    "build_reputation_proof",
    "verify_reputation_proof",
]
