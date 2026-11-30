"""
Verifiable Credential envelope for Vouch Protocol.

Builds a `VouchCredential` per Specification §5: a VC Data Model 2.0
credential carrying an agent's intent, optional reputation, and optional
delegation chain, secured by a Data Integrity proof (eddsa-jcs-2022).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional


VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

VC_TYPE = "VerifiableCredential"
VOUCH_CREDENTIAL_TYPE = "VouchCredential"
SESSION_VOUCHER_TYPE = "SessionVoucher"

PROTOCOL_VERSION = "1.0"


def build_vouch_credential(
    issuer_did: str,
    intent: Dict[str, Any],
    *,
    valid_seconds: int = 300,
    reputation_score: Optional[int] = None,
    delegation_chain: Optional[List[Dict[str, Any]]] = None,
    credential_id: Optional[str] = None,
    valid_from: Optional[datetime] = None,
    credential_status: Optional[Dict[str, Any]] = None,
    parent_grant_digest: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Construct an unsigned Vouch Credential. Caller is responsible for attaching
    a Data Integrity proof via `data_integrity.build_proof`.

    Args:
      issuer_did: DID of the issuing agent (e.g., "did:web:agent.example.com").
      intent: Intent payload. MUST contain `action`, `target`, `resource`.
      valid_seconds: Validity window in seconds. Default 300 (5 minutes).
      reputation_score: Optional self-reported score in [0, 100].
      delegation_chain: Optional ordered list of delegation links.
      credential_id: Optional credential ID. Defaults to a fresh UUID URN.
      valid_from: Optional override for `validFrom`. Defaults to current UTC.
      credential_status: Optional W3C `credentialStatus` entry, typically built
        via `status_list.build_status_list_entry` to reference a
        BitstringStatusListCredential (Specification §11.2).
      parent_grant_digest: For a sub-grant, the digest of the grant it is
        made under (`vouch.grant_digest`), written to
        `credentialSubject.parentGrantDigest`.

    Returns:
      A dict suitable for proof attachment.

    Raises:
      ValueError: the intent is missing a required field, or both
        `parent_grant_digest` and a `delegation_chain` are given (a grant
        names its parent one way, never both).
    """
    _validate_intent(intent)
    if parent_grant_digest is not None:
        if not isinstance(parent_grant_digest, str) or not parent_grant_digest:
            raise ValueError("parent_grant_digest must be a grant digest string")
        if delegation_chain:
            raise ValueError(
                "a credential carries parentGrantDigest or a delegationChain, never both"
            )

    issued_at = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_at = issued_at + timedelta(seconds=valid_seconds)

    subject: Dict[str, Any] = {
        "id": issuer_did,
        "vouchVersion": PROTOCOL_VERSION,
        "intent": intent,
    }

    if reputation_score is not None:
        subject["reputationScore"] = max(0, min(100, int(reputation_score)))

    if parent_grant_digest is not None:
        subject["parentGrantDigest"] = parent_grant_digest

    if delegation_chain:
        subject["delegationChain"] = delegation_chain

    vc: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": credential_id or _new_uuid_urn(),
        "type": [VC_TYPE, VOUCH_CREDENTIAL_TYPE],
        "issuer": issuer_did,
        "validFrom": _iso(issued_at),
        "validUntil": _iso(expires_at),
        "credentialSubject": subject,
    }

    if credential_status is not None:
        vc["credentialStatus"] = credential_status

    return vc


def build_session_voucher(
    subject_did: str,
    validator_dids: List[str],
    *,
    decay_lambda: float,
    initial_trust: float,
    max_ttl_seconds: int,
    scope: List[str],
    valid_seconds: int = 60,
    authority_epoch: Optional[int] = None,
    issued_at: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Construct an unsigned SessionVoucher credential (Specification §11.4).
    Each validator in `validator_dids` signs it with `sign_session_voucher`,
    which gives that validator's copy one proof. A verifier MUST reject a
    voucher that carries no proof it can verify.

    When `authority_epoch` is supplied, the voucher records the authority-state
    epoch it was minted under (Authority Freshness, `vouch.authority_state`). A
    verifier compares it against the highest epoch it has seen and collapses the
    freshness window on a stale epoch. Omitting it keeps the pre-Authority-
    Freshness wire shape unchanged.

    `issued_at` overrides the issuance time (default: now, UTC). Validators
    running on an injected clock pass it so the voucher window matches that
    clock.
    """
    issued_at = (issued_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_at = issued_at + timedelta(seconds=valid_seconds)
    subject: Dict[str, Any] = {
        "id": subject_did,
        "decayLambda": decay_lambda,
        "initialTrust": initial_trust,
        "maxTtl": max_ttl_seconds,
        "scope": scope,
    }
    if authority_epoch is not None:
        if not isinstance(authority_epoch, int) or isinstance(authority_epoch, bool):
            raise ValueError("authority_epoch must be an integer")
        if authority_epoch < 0:
            raise ValueError("authority_epoch must be non-negative")
        subject["authorityEpoch"] = authority_epoch
    return {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": _new_uuid_urn(),
        "type": [VC_TYPE, SESSION_VOUCHER_TYPE],
        "issuer": validator_dids,
        "validFrom": _iso(issued_at),
        "validUntil": _iso(expires_at),
        "credentialSubject": subject,
    }


def sign_session_voucher(voucher: Dict[str, Any], signer: Any) -> Dict[str, Any]:
    """
    Sign a SessionVoucher with one validator's `eddsa-jcs-2022` proof.

    The signer's DID must be one of the voucher's issuers. Returns a new dict
    whose `proof` is this one proof: any proof the voucher already carried is
    replaced, not added to. (For several validators, each signs its own copy
    of the unsigned voucher.) The input is not modified. A verifier checks
    the proof with `trust_entropy.verify_session_voucher`.
    """
    from . import data_integrity

    issuers = voucher.get("issuer")
    issuer_list = issuers if isinstance(issuers, list) else [issuers]
    if signer.did not in issuer_list:
        raise ValueError(f"signer {signer.did!r} is not an issuer of this voucher")
    key = getattr(signer, "_raw_priv", None) or getattr(signer, "_sign_func", None)
    if key is None:
        raise ValueError("signer cannot sign: no private key or sign callback available")
    signed = {k: v for k, v in voucher.items() if k != "proof"}
    signed["proof"] = data_integrity.build_proof(signed, key, signer.verification_method_id())
    return signed


def _validate_intent(intent: Dict[str, Any]) -> None:
    if not isinstance(intent, dict):
        raise TypeError("intent must be a dict")
    # A delegation grant (it names a delegatee) may leave target out: a
    # dimension a grant does not state is open, and each credential signed
    # under it narrows it with its own target. Everything else states all
    # three.
    delegatee = intent.get("delegatee")
    is_grant = isinstance(delegatee, str) and bool(delegatee)
    required_fields = ("action", "resource") if is_grant else ("action", "target", "resource")
    for required in required_fields:
        if required not in intent or intent[required] in (None, ""):
            raise ValueError(
                f"intent.{required} is REQUIRED (Specification §5.4.1): "
                "Vouch credentials MUST bind to a concrete resource"
            )
    # Verifiers refuse anything but a non-empty string here, so it is never
    # issued in another form.
    if not isinstance(intent["resource"], str):
        raise ValueError("intent.resource must be a non-empty string naming the resource")


def _new_uuid_urn() -> str:
    return f"urn:uuid:{uuid.uuid4()}"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
