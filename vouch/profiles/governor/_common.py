"""Helpers shared by the governor profile's modules: content hashing, and a
Reasoned Action Proof justification (sealed first when an escrow is given)
attached to a signed credential."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from vouch import timefmt
from vouch.crypto import data_integrity, jcs
from vouch.profiles.reasoning import build_justification, justification_digest, sign_reasoned_action


#: The one cryptosuite :func:`with_justification` re-signs with.
ED25519_SUITE = "eddsa-jcs-2022"
_NO_HYBRID = (
    "hybrid signers are not supported on governed calls yet: adding the justification "
    "would re-sign with Ed25519 alone and drop the post-quantum proof"
)


class Malformed(Exception):
    """Hostile or malformed input (never raised out of a public check)."""


def content_bytes(value: Any) -> bytes:
    """The exact bytes an input's hash covers: UTF-8 for text, the bytes as
    given, or the JCS form of a JSON object or list.

    Raises:
      ValueError: the value has none of those forms.
    """
    try:
        if isinstance(value, str):
            return value.encode("utf-8")
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if isinstance(value, (dict, list)):
            return jcs.canonicalize(value)
    except (TypeError, ValueError, RecursionError, UnicodeError) as exc:
        raise ValueError(f"content has no canonical form ({type(exc).__name__})") from None
    raise ValueError("content must be text, bytes, or a JSON object or list")


def content_hash(value: Any) -> str:
    """``"sha256:<hex>"`` of :func:`content_bytes`. A justification anchors an
    input by this value (its ``ref``)."""
    return "sha256:" + hashlib.sha256(content_bytes(value)).hexdigest()


def ed25519_key(signer: Any) -> Any:
    """The signer's local Ed25519 key, for re-signing.

    The signer of an :class:`~vouch.agent.AgentIdentity` is taken, also when its
    identity holds post-quantum keys: those keys stay with the identity, and a
    governed call carries the Ed25519 proof alone. The answer is the same
    before and after the Agent signs post-quantum.

    Raises:
      ValueError: the signer holds no local Ed25519 key, or holds or can
        fetch a post-quantum key of its own (a hybrid signer).
    """
    raw = getattr(signer, "_raw_priv", None)
    if raw is None:
        raise ValueError("signing needs a Signer that holds its Ed25519 key")
    if getattr(signer, "_no_key_of_its_own", None) is not None:
        return raw  # an AgentIdentity's signer
    pq_keys = ("_mldsa_provider", "_slhdsa128_secret", "_mldsa_secret")
    if any(getattr(signer, name, None) is not None for name in pq_keys):
        raise ValueError(_NO_HYBRID)
    return raw


def _now(clock: Optional[Callable[[], datetime]]) -> datetime:
    return timefmt.resolve_now(clock() if clock is not None else None)


def reasoned_action(
    signer: Any,
    intent: Dict[str, Any],
    anchors: List[Dict[str, Any]],
    *,
    escrow: Any = None,
    clock: Optional[Callable[[], datetime]] = None,
    commitment_level: Optional[int] = None,
) -> Tuple[Dict[str, Any], datetime]:
    """The Reasoned Action Proof for ``intent``, and the moment the action
    may be signed at.

    With ``escrow`` the justification is sealed first: its digest is
    deposited, and the action time is no earlier than the receipt's
    ``depositedAt``, so a credential signed at that time never looks
    executed before it was sealed. The deposit carries no time from the
    worker: the escrow stamps its own. ``clock`` (returning an aware
    datetime) replaces the worker's clock.

    Raises:
      ValueError: the signer is not a local Ed25519 signer, or the anchors
        are not a valid justification.
    """
    ed25519_key(signer)
    try:
        justification = build_justification(intent, anchors, commitment_level=commitment_level)
    except Exception as exc:  # noqa: BLE001 - the reasoning profile's own error
        raise ValueError(f"not a valid justification: {exc}") from None
    moment = _now(clock)
    receipt, sealed, act_at = None, None, moment
    if escrow is not None:
        receipt = escrow.deposit(
            agent_did=signer.get_did(), committed_digest=justification_digest(justification)
        )
        try:
            deposited = timefmt.parse_protocol_time(receipt["credentialSubject"]["depositedAt"])
        except (KeyError, TypeError, timefmt.ProtocolTimeError):
            raise ValueError("the escrow receipt has no readable depositedAt") from None
        sealed, act_at = min(moment, deposited), max(_now(clock), deposited)
    reasoned = sign_reasoned_action(
        signer,
        intent=intent,
        justification=justification,
        escrow_receipt=receipt,
        valid_from=act_at,
        sealed_at=sealed,
        post_quantum=False,
    )
    return reasoned, act_at


def attach_justification(
    credential: Dict[str, Any], signer: Any, reasoned: Dict[str, Any]
) -> Dict[str, Any]:
    """``credential`` with the Reasoned Action Proof's ``justification``
    block in its ``credentialSubject`` (where the guard's intent seal check
    reads it), signed again by the same key with one Ed25519 proof.

    Re-signing would drop a post-quantum proof, so a hybrid signer, or a
    credential with any proof but one ``eddsa-jcs-2022`` proof, is refused,
    never downgraded.

    Raises:
      ValueError: the signer or the credential is hybrid, or the proof says
        a different intent.
    """
    raw = ed25519_key(signer)
    proof = credential.get("proof")
    if not (isinstance(proof, dict) and proof.get("cryptosuite") == ED25519_SUITE):
        raise ValueError(_NO_HYBRID)
    if reasoned["credentialSubject"]["intent"] != credential["credentialSubject"]["intent"]:
        raise ValueError("the Reasoned Action Proof is for another intent")
    body = {k: v for k, v in credential.items() if k != "proof"}
    subject = dict(body["credentialSubject"])
    subject["justification"] = reasoned["credentialSubject"]["justification"]
    body["credentialSubject"] = subject
    body["proof"] = data_integrity.build_proof(body, raw, signer.verification_method_id())
    return body


def with_justification(
    credential: Dict[str, Any],
    signer: Any,
    anchors: List[Dict[str, Any]],
    *,
    commitment_level: Optional[int] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Attach a Reasoned Action Proof justification to a credential signed
    already (:func:`reasoned_action`, then :func:`attach_justification`).
    No escrow here: a seal must be deposited before the credential is
    signed, as :func:`vouch.profiles.governor.sign_governed_call` does.
    Returns ``(credential, reasoned_action)``.

    Raises:
      ValueError: the signer or the credential is hybrid, or the anchors are
        not a valid justification.
    """
    ed25519_key(signer)
    proof = credential.get("proof")
    if not (isinstance(proof, dict) and proof.get("cryptosuite") == ED25519_SUITE):
        raise ValueError(_NO_HYBRID)
    intent = credential["credentialSubject"]["intent"]
    reasoned, _ = reasoned_action(signer, intent, anchors, commitment_level=commitment_level)
    return attach_justification(credential, signer, reasoned), reasoned
