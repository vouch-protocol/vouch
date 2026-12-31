"""
Reasoned Action Proofs: bind an agent's justification to the action it takes.

Vouch answers *who* acted and *under what authority*. A standard credential says
nothing about *why* the agent did it. After an incident, "was this a bug or
deliberate misuse?" is unanswerable, which blocks liability, insurance, and
regulatory audit.

This module adds the missing "why" layer without pretending to read the agent's
mind. Before executing, an agent states a structured **justification**: the intent
plus a set of **evidence anchors**, each a claim tied to a real artifact (a
delegation link, a user message, a retrieved document) by that artifact's hash.
The justification is committed by digest, optionally deposited with a neutral
**escrow** that timestamps it, and the executed action credential carries the
commitment. Four properties then hold:

  - No fabrication. Each reason names an artifact; a verifier re-resolves the
    artifact and checks its hash. "The user told me to" fails if no such message
    exists or its hash does not match.
  - No post-hoc rewrite. The action credential carries the justification digest.
    A justification presented later must recompute to that same digest.
  - No borrowed reason. The justification names the action it is for, and that
    must be the action in the credential, down to the last member. This is
    checked when signing and when the justification is opened.
  - Committed before execution. When escrow is used, the receipt's deposit time
    must not be after the action's execution time, so reasoning cannot be
    invented after seeing the outcome.

This does not make deception impossible: a capable deceiver can still write a
plausible reason anchored to real evidence. What it does is put the agent on the
record, so a false justification is provable perjury with downstream cost. It is
the on-protocol form of prior-art disclosures PAD-017 (evidence-anchored
reasoning, sealed-verdict escrow) and PAD-071 (commit-before-outcome), and it
composes with them and with the rest of Vouch: everything here is an ordinary
``eddsa-jcs-2022`` Verifiable Credential and verifies across the language SDKs.
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from vouch import timefmt
from vouch.crypto.jcs import canonicalize

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

REASONED_ACTION_TYPE = "ReasonedActionCredential"

JUSTIFICATION_ALGORITHM = "sha-256-jcs"

# Structured verification reasons (stable strings, mirrored by the SDKs).
REASON_INVALID_PROOF = "invalid_proof"
REASON_NOT_REASONED_ACTION = "not_reasoned_action"
REASON_MISSING_COMMITMENT = "missing_commitment"
REASON_MISSING_ESCROW = "missing_escrow"
REASON_JUSTIFICATION_DIGEST_MISMATCH = "justification_digest_mismatch"
REASON_EVIDENCE_UNRESOLVED = "evidence_unresolved"
REASON_EVIDENCE_HASH_MISMATCH = "evidence_hash_mismatch"
REASON_UNANCHORED_CLAIM = "unanchored_claim"
REASON_SEAL_AFTER_EXECUTION = "seal_after_execution"
REASON_SEAL_IN_FUTURE = "seal_in_future"
# The justification names another action than the one it is given for.
REASON_JUSTIFICATION_INTENT_MISMATCH = "justification_intent_mismatch"


from vouch.heartbeat.intent import (  # noqa: E402  (the core owns the error class and escrow-receipt checks)
    ESCROW_RECEIPT_TYPE,
    REASON_ESCROW_AFTER_EXECUTION,
    REASON_ESCROW_AGENT_MISMATCH,
    REASON_ESCROW_DIGEST_MISMATCH,
    REASON_ESCROW_INVALID,
    REASON_MALFORMED_TIME,
    REASON_SEAL_AFTER_DEPOSIT,
    ReasonedActionError,
    _type_list,
    verify_escrow_receipt,
)


# ---------------------------------------------------------------------------
# Low-level helpers (kept local so the module stands alone, matching
# vouch.accountability.outcomes)
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _parse_iso(s: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt)."""
    try:
        return timefmt.parse_protocol_time(s)
    except timefmt.ProtocolTimeError as exc:
        raise ReasonedActionError(f"malformed timestamp: {str(s)[:64]!r}") from exc


def _ns(value: Any) -> int:
    """A protocol time in exact nanoseconds (comparisons use every digit)."""
    try:
        return timefmt.parse_protocol_time_ns(value)
    except timefmt.ProtocolTimeError as exc:
        raise ReasonedActionError(f"malformed timestamp: {str(value)[:64]!r}") from exc


def _raw_priv(signer: Any):
    raw = getattr(signer, "_raw_priv", None)
    if raw is None:
        raise ReasonedActionError("signing requires a Signer with an Ed25519 key")
    return raw


def _attach_proof(
    credential: Dict[str, Any], signer: Any, post_quantum: bool = True
) -> Dict[str, Any]:
    """Sign with two proofs, Ed25519 and ML-DSA, or with
    ``post_quantum=False`` the Ed25519 proof alone."""
    from vouch.identity.root_of_trust import _sign

    _raw_priv(signer)
    try:
        return _sign(signer, credential, post_quantum=post_quantum)
    except ValueError as exc:
        raise ReasonedActionError(str(exc)) from None


def artifact_digest(artifact: Any) -> str:
    """Multibase SHA-256 of an evidence artifact (computed in the Rust core)."""
    from vouch.heartbeat.intent import strict_rules

    if isinstance(artifact, (bytes, bytearray)):
        request = {"fn": "artifactDigest", "artifactBytes": base64.b64encode(artifact).decode()}
    elif isinstance(artifact, (str, dict)):
        request = {"fn": "artifactDigest", "artifact": artifact}
    else:
        raise ReasonedActionError("evidence artifact must be a dict, str, or bytes")
    return str(strict_rules(request)["digest"])


# ---------------------------------------------------------------------------
# Justification: the structured "why", anchored to real evidence
# ---------------------------------------------------------------------------


def evidence_anchor(
    claim: str,
    ref: str,
    *,
    evidence: Any = None,
    evidence_hash: Optional[str] = None,
    anchor_type: str = "artifact",
) -> Dict[str, Any]:
    """
    Build one evidence anchor: a claim tied to a verifiable artifact.

    Args:
        claim: The assertion the agent is making (e.g. "user requested cleanup").
        ref: A resolvable reference to the artifact (a URN, a URL, a message id,
            a delegation-chain locator) the verifier will re-fetch.
        evidence: The artifact itself; its hash is computed and stored. Supply
            this OR ``evidence_hash``.
        evidence_hash: A precomputed multibase SHA-256 of the artifact, when the
            artifact is large or already content-addressed.
        anchor_type: Free-form label (``artifact``, ``user_message``,
            ``delegation``, ``retrieval``, ``policy``, ...).

    Returns:
        An anchor dict with ``type``, ``claim``, ``ref``, and ``evidenceHash``.
    """
    if not claim or not ref:
        raise ReasonedActionError("an evidence anchor needs a claim and a ref")
    if evidence_hash is None:
        if evidence is None:
            raise ReasonedActionError("supply evidence or evidence_hash for the anchor")
        evidence_hash = artifact_digest(evidence)
    return {"type": anchor_type, "claim": claim, "ref": ref, "evidenceHash": evidence_hash}


def build_justification(
    intent: Dict[str, Any],
    anchors: List[Dict[str, Any]],
    *,
    commitment_level: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Assemble a justification: the intent plus its evidence anchors.

    Args:
        intent: The action being justified. Must carry at least ``action`` and
            ``target`` (``resource`` recommended, matching the action credential).
        anchors: Evidence anchors from :func:`evidence_anchor`. At least one is
            required; an empty set is an unanchored justification, which
            :func:`verify_justification` rejects.
        commitment_level: Optional impact level (0..4, per PAD-017 adaptive
            commitment depth) recorded alongside the justification.
    """
    if not isinstance(intent, dict) or not intent.get("action") or not intent.get("target"):
        raise ReasonedActionError("intent must be a dict with at least action and target")
    if not anchors:
        raise ReasonedActionError("a justification needs at least one evidence anchor")
    justification: Dict[str, Any] = {"intent": dict(intent), "evidenceAnchors": list(anchors)}
    if commitment_level is not None:
        justification["commitmentLevel"] = int(commitment_level)
    return justification


def justification_digest(justification: Dict[str, Any]) -> str:
    """Multibase SHA-256 over the JCS-canonical justification."""
    from vouch.heartbeat.intent import strict_rules

    if not isinstance(justification, dict):
        raise ReasonedActionError("justification must be a JSON object")
    answer = strict_rules({"fn": "justificationDigest", "justification": justification})
    return str(answer["digest"])


# ---------------------------------------------------------------------------
# Escrow: a neutral timestamp that fixes the commitment before execution
# ---------------------------------------------------------------------------


def build_escrow_receipt(
    escrow_signer: Any,
    *,
    agent_did: str,
    committed_digest: str,
    deposited_at: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a signed ``JustificationEscrowReceipt`` fixing a commitment in time.

    The receipt carries two proofs, Ed25519 and ML-DSA, so the escrow signer
    needs its ML-DSA key; ``post_quantum=False`` signs with the Ed25519 key
    alone.

    The escrow sees only the justification *digest*, never the plaintext, so an
    agent's reasoning stays private while its commitment time is witnessed by a
    party distinct from the agent. In production this is a hosted escrow service or
    a transparency log; :class:`LocalEscrow` is the reference local stand-in.
    """
    from vouch.heartbeat.intent import strict_rules

    deposited = timefmt.resolve_now(deposited_at, "deposited_at")
    receipt = strict_rules(
        {
            "fn": "buildEscrowReceipt",
            "escrowDid": escrow_signer.get_did(),
            "escrowVerificationMethod": escrow_signer.verification_method_id(),
            "agentDid": agent_did,
            "committedDigest": committed_digest,
            "depositedAt": _iso(deposited),
            "credentialId": credential_id or f"urn:uuid:{uuid.uuid4()}",
        }
    )
    return _attach_proof(receipt, escrow_signer, post_quantum)


class LocalEscrow:
    """
    Reference local escrow: wraps an escrow Signer and issues receipts.

    Suitable for tests, demos, and self-hosted single-party deployments. A hosted,
    multi-party, retention-managed escrow is a managed-deployment concern; the
    receipt format it issues is identical, so callers verify both the same way.
    """

    def __init__(self, escrow_signer: Any, *, post_quantum: bool = True):
        self._signer = escrow_signer
        self._post_quantum = post_quantum

    @property
    def did(self) -> str:
        return self._signer.get_did()

    def deposit(
        self,
        *,
        agent_did: str,
        committed_digest: str,
        deposited_at: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        return build_escrow_receipt(
            self._signer,
            agent_did=agent_did,
            committed_digest=committed_digest,
            deposited_at=deposited_at,
            post_quantum=self._post_quantum,
        )


# ---------------------------------------------------------------------------
# Reasoned action credential: the executed action, carrying its commitment
# ---------------------------------------------------------------------------


def sign_reasoned_action(
    signer: Any,
    *,
    intent: Dict[str, Any],
    justification: Dict[str, Any],
    escrow_receipt: Optional[Dict[str, Any]] = None,
    include_reasoning: bool = True,
    valid_from: Optional[datetime] = None,
    sealed_at: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Issue a ``ReasonedActionCredential``: the action bound to its justification.

    The credential carries two proofs, Ed25519 and ML-DSA, so the signer needs
    its ML-DSA key; ``post_quantum=False`` signs with the Ed25519 key alone.

    The credential subject carries the ``intent`` and a ``justification`` block
    holding the commitment digest, the optional commitment level, the optional
    escrow receipt, and (unless ``include_reasoning`` is False) the evidence
    anchors themselves. The digest always covers the full justification, so
    withholding the anchors for privacy does not weaken the binding: they can be
    revealed later and checked against the digest.

    Args:
        signer: The acting agent's ``Signer``.
        intent: The action taken. It must be ``justification["intent"]``: the
            same members with the same values.
        justification: The object from :func:`build_justification`.
        escrow_receipt: A receipt from :func:`build_escrow_receipt`, proving the
            commitment was fixed before this action. Recommended for consequential
            actions; verifiers can require it.
        include_reasoning: If False, publish only the digest (private reasoning),
            revealing anchors out of band at audit time.
        valid_from: Execution time (defaults to now, UTC). Must not precede the
            escrow deposit when a receipt is attached.
        sealed_at: The moment the intent was sealed, recorded as ``sealedAt`` in
            the justification block. Read by the intent recheck
            (:mod:`vouch.heartbeat.intent`) to bind seal freshness to the action.
            When escrow is used this SHOULD equal the receipt's ``depositedAt``.
            Omitted by default, so existing callers are unaffected.
        credential_id: Optional credential id (defaults to a ``urn:uuid``).

    Raises:
        ReasonedActionError: the input is not usable, or the justification is
            for another action (the message starts with
            ``justification_intent_mismatch``).
    """
    if not isinstance(intent, dict) or not intent.get("action") or not intent.get("target"):
        raise ReasonedActionError("intent must be a dict with at least action and target")

    from vouch.heartbeat.intent import strict_rules

    justification_digest(justification)  # a justification that is not a JSON object
    executed = timefmt.resolve_now(valid_from, "valid_from")
    request: Dict[str, Any] = {
        "fn": "signReasonedAction",
        "issuerDid": signer.get_did(),
        "verificationMethod": signer.verification_method_id(),
        "intent": intent,
        "justification": justification,
        "validFrom": _iso(executed),
        "credentialId": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "includeReasoning": bool(include_reasoning),
        "escrowReceipt": escrow_receipt,
    }
    if sealed_at is not None:
        request["sealedAt"] = _iso(sealed_at)
    return _attach_proof(strict_rules(request), signer, post_quantum)


def check_reasoned_action(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    escrow_public_key: Any = None,
    require_escrow: bool = False,
    now: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    mldsa_public_key: Any = None,
    escrow_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Optional[str]:
    """
    Verify a reasoned-action credential; return None on success or a structured
    reason string on failure (one of the ``REASON_*`` constants).

    Checks, in order:

    1. The type, and the agent's proofs (``proofPurpose: assertionMethod``, a
       key of the issuer's DID): the Ed25519 proof valid under ``public_key``
       and the ML-DSA proof valid under ``mldsa_public_key`` (raw bytes or a
       "u" Multikey) -> ``invalid_proof``. A credential with the Ed25519 proof
       alone is refused unless ``require_post_quantum=False`` and no ML-DSA
       key is given: a known ML-DSA key always needs its proof. The escrow
       receipt follows the same rule with ``escrow_mldsa_public_key``.
    2. A commitment digest -> ``missing_commitment``. ``validFrom`` and any
       ``sealedAt`` follow the strict time grammar -> ``malformed_time``.
       Times are compared at full (nanosecond) precision.
    3. ``sealedAt``, when present, is no later than ``validFrom``
       (``seal_after_execution``) and no later than ``now`` + skew
       (``seal_in_future``).
    4. With an escrow receipt: the receipt verifies under
       ``escrow_public_key`` (``escrow_receipt_invalid``), names this
       credential's issuer as its agent (``escrow_agent_mismatch``) and its
       commitment (``escrow_digest_mismatch``); ``sealedAt <= depositedAt``
       (``seal_after_deposit``), ``depositedAt <= validFrom``
       (``escrow_after_execution``) and ``depositedAt`` no later than ``now`` +
       skew (``seal_in_future``).

    Set ``require_escrow`` to reject actions with no escrow receipt
    (``missing_escrow``). An ``escrowReceipt`` that is present but null is
    malformed (``escrow_receipt_invalid``), never "no receipt". A credential
    nested too deeply to canonicalize is ``invalid_proof``.

    This does not open the justification. Whether it is for this action, and
    whether its evidence is real, is checked by :func:`verify_justification`,
    which needs the justification and a resolver for the artifacts.

    Raises:
        vouch.timefmt.ProtocolTimeError: ``now`` is naive or the skew is outside
            0..120 (a caller error).
    """
    from vouch._limits import too_deep
    from vouch.heartbeat.intent import _raw_key_b64, post_quantum_rule, reasoning_rules

    moment = timefmt.resolve_now(now)
    skew = timefmt.check_clock_skew(clock_skew_seconds)

    if not isinstance(credential, dict) or REASONED_ACTION_TYPE not in _type_list(credential):
        return REASON_NOT_REASONED_ACTION
    if too_deep(credential):
        return REASON_INVALID_PROOF
    request: Dict[str, Any] = {
        "fn": "checkReasonedAction",
        "credential": credential,
        "publicKey": _raw_key_b64(public_key),
        "requireEscrow": bool(require_escrow),
        "now": (
            f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:"
            f"{moment.minute:02d}:{moment.second:02d}.{moment.microsecond:06d}Z"
        ),
        "clockSkewSeconds": skew,
    }
    if escrow_public_key is not None:
        request["escrowPublicKey"] = _raw_key_b64(escrow_public_key)
    request.update(
        post_quantum_rule(
            require_post_quantum,
            mldsaPublicKey=mldsa_public_key,
            escrowMldsaPublicKey=escrow_mldsa_public_key,
        )
    )
    answer = reasoning_rules(request)
    if answer is None:
        return REASON_INVALID_PROOF
    return answer["reason"]


def verify_reasoned_action(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    escrow_public_key: Any = None,
    require_escrow: bool = False,
    now: Optional[datetime] = None,
    clock_skew_seconds: Union[int, float] = 30,
    mldsa_public_key: Any = None,
    escrow_mldsa_public_key: Any = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """
    Convenience wrapper over :func:`check_reasoned_action` returning
    ``(ok, credentialSubject)`` in the style of the rest of the SDK.
    """
    reason = check_reasoned_action(
        credential,
        public_key,
        escrow_public_key=escrow_public_key,
        require_escrow=require_escrow,
        now=now,
        clock_skew_seconds=clock_skew_seconds,
        mldsa_public_key=mldsa_public_key,
        escrow_mldsa_public_key=escrow_mldsa_public_key,
        require_post_quantum=require_post_quantum,
    )
    if reason is not None:
        return False, None
    return True, credential.get("credentialSubject") or {}


def _same_action(taken: Any, named: Any) -> bool:
    """True when both are JSON objects for the same action.

    Uses the one rule for "the same action" in this package: the deliberation
    module's action digest, so a justification check and an execution check
    always agree.
    """
    from vouch.profiles.reasoning.deliberation import DeliberationError, _is_action, action_digest

    if not isinstance(named, dict):
        return False
    try:
        return _is_action(taken, action_digest(named))
    except (DeliberationError, TypeError, ValueError, RecursionError):
        return False


def verify_justification(
    presented_justification: Dict[str, Any],
    credential_subject: Dict[str, Any],
    *,
    resolver: Callable[[str], Any],
) -> Tuple[bool, Optional[str]]:
    """
    Check a revealed justification against a verified credential's commitment.

    Confirms, in this order:

    1. the presented justification recomputes to the committed digest (no
       post-hoc rewrite) -> ``justification_digest_mismatch``;
    2. it is for the action in the credential: its ``intent`` is the
       credential's ``intent``, down to the last member (no borrowed reason)
       -> ``justification_intent_mismatch``;
    3. every evidence anchor resolves via ``resolver`` and its artifact hashes
       to the recorded value (no fabricated evidence).

    Args:
        presented_justification: The full justification the agent now discloses.
        credential_subject: The ``credentialSubject`` returned by
            :func:`verify_reasoned_action`.
        resolver: A callable mapping an anchor ``ref`` to its artifact (dict, str,
            or bytes), or None if it cannot be resolved.

    Returns:
        ``(True, None)`` on success, else ``(False, reason)``.
    """
    commitment = (credential_subject.get("justification") or {}).get("commitment") or {}
    committed = commitment.get("digest")
    if not committed:
        return False, REASON_MISSING_COMMITMENT

    if justification_digest(presented_justification) != committed:
        return False, REASON_JUSTIFICATION_DIGEST_MISMATCH
    if not _same_action(credential_subject.get("intent"), presented_justification.get("intent")):
        return False, REASON_JUSTIFICATION_INTENT_MISMATCH

    anchors = presented_justification.get("evidenceAnchors") or []
    if not anchors:
        return False, REASON_UNANCHORED_CLAIM
    for anchor in anchors:
        ref = anchor.get("ref")
        artifact = resolver(ref) if ref is not None else None
        if artifact is None:
            return False, REASON_EVIDENCE_UNRESOLVED
        try:
            if artifact_digest(artifact) != anchor.get("evidenceHash"):
                return False, REASON_EVIDENCE_HASH_MISMATCH
        except ReasonedActionError:
            return False, REASON_EVIDENCE_HASH_MISMATCH
    return True, None


def reseal_intent(
    signer: Any,
    *,
    intent: Dict[str, Any],
    anchors: List[Dict[str, Any]],
    commitment_level: Optional[int] = None,
    now: Optional[datetime] = None,
    credential_id: Optional[str] = None,
    include_reasoning: bool = True,
    escrow: Any = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Execution-time reseal helper (it uses :mod:`vouch.heartbeat.intent` tiers): seal the intent right now and issue a fresh
    ``ReasonedActionCredential`` whose ``sealedAt`` and ``validFrom`` are both
    ``now``, so a sensitive action carries a seal made in the current pulse window.

    High and critical tiers only accept a seal an escrow witnessed, so pass
    ``escrow`` (a :class:`LocalEscrow`, or anything with the
    same ``deposit`` method): the justification digest is deposited at ``now``
    and the receipt attached.

    Call this immediately before a sensitive action. It reuses
    :func:`vouch.profiles.build_justification` and
    :func:`vouch.profiles.sign_reasoned_action`; no new cryptography.
    """
    stamped = timefmt.resolve_now(now)
    justification = build_justification(intent, anchors, commitment_level=commitment_level)
    receipt = None
    if escrow is not None:
        receipt = escrow.deposit(
            agent_did=signer.get_did(),
            committed_digest=justification_digest(justification),
            deposited_at=stamped,
        )
    return sign_reasoned_action(
        signer,
        intent=intent,
        justification=justification,
        escrow_receipt=receipt,
        include_reasoning=include_reasoning,
        valid_from=stamped,
        sealed_at=stamped,
        credential_id=credential_id,
        post_quantum=post_quantum,
    )


__all__ = [
    "reseal_intent",
    "ReasonedActionError",
    "REASON_INVALID_PROOF",
    "REASON_NOT_REASONED_ACTION",
    "REASON_MISSING_COMMITMENT",
    "REASON_MISSING_ESCROW",
    "REASON_ESCROW_INVALID",
    "REASON_ESCROW_DIGEST_MISMATCH",
    "REASON_ESCROW_AFTER_EXECUTION",
    "REASON_ESCROW_AGENT_MISMATCH",
    "REASON_SEAL_AFTER_DEPOSIT",
    "REASON_SEAL_AFTER_EXECUTION",
    "REASON_SEAL_IN_FUTURE",
    "REASON_MALFORMED_TIME",
    "REASON_JUSTIFICATION_INTENT_MISMATCH",
    "REASONED_ACTION_TYPE",
    "ESCROW_RECEIPT_TYPE",
    "JUSTIFICATION_ALGORITHM",
    "artifact_digest",
    "evidence_anchor",
    "build_justification",
    "justification_digest",
    "build_escrow_receipt",
    "verify_escrow_receipt",
    "LocalEscrow",
    "sign_reasoned_action",
    "check_reasoned_action",
    "verify_reasoned_action",
    "verify_justification",
]
