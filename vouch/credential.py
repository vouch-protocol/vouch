"""
Building Vouch Credentials and reading them back.

Part 1, building (was ``vouch.credential``):

Verifiable Credential envelope for Vouch Protocol.

Builds a `VouchCredential` per Specification §5: a VC Data Model 2.0
credential carrying an agent's intent, optional reputation, and optional
delegation chain, secured by a Data Integrity proof (eddsa-jcs-2022).

Part 2, reading (the ``Credential`` wrapper):

A thin, read-friendly wrapper over a Vouch Credential dict.

The dict produced by :meth:`Signer.sign` (and :func:`vouch.sign`) is
the canonical, on-the-wire form. This wrapper does not replace it; it sits on
top so you can read back what a credential authorizes without digging through
``credentialSubject.intent`` by hand, and verify it in one call::

    c = vouch.Credential(signed)
    c.action, c.target, c.resource      # what it authorizes
    c.issuer                            # who signed it
    ok, passport = c.verify()           # resolve issuer key and verify
    c.to_json()                         # back to the wire form

``Credential`` is sugar only. ``c.to_dict()`` returns the exact same dict you
passed in (not a copy), so nothing about the wire format changes.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from vouch._lifetime import check_valid_seconds


VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"

VC_TYPE = "VerifiableCredential"
VOUCH_CREDENTIAL_TYPE = "VouchCredential"
LIVE_PASS_TYPE = "LivePass"

PROTOCOL_VERSION = "1.0"

# The largest integer every JSON reader holds exactly.
_MAX_SAFE_INTEGER = 2**53 - 1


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
    from vouch._corecall import CoreError, call, message
    from vouch.timefmt import resolve_now

    check_valid_seconds(valid_seconds)
    if not isinstance(intent, dict):
        raise TypeError("intent must be a dict")
    if parent_grant_digest is not None:
        if not isinstance(parent_grant_digest, str) or not parent_grant_digest:
            raise ValueError("parent_grant_digest must be a grant digest string")
        if delegation_chain:
            raise ValueError(
                "a credential carries parentGrantDigest or a delegationChain, never both"
            )
    start = resolve_now(valid_from, "valid_from") if valid_from is not None else None
    request: Dict[str, Any] = {
        "issuer": issuer_did,
        "intent": intent,
        "now": _micro(start or datetime.now(timezone.utc)),
        "validSeconds": valid_seconds,
        "prepare": True,
    }
    if reputation_score is not None:
        request["reputationScore"] = max(0, min(100, int(reputation_score)))
    if delegation_chain:
        request["delegationChain"] = delegation_chain
    if credential_id:
        request["credentialId"] = credential_id
    if credential_status is not None:
        request["credentialStatus"] = credential_status
    try:
        vc = call("issue_credential_prepare", request)["credential"]
    except CoreError as e:
        raise ValueError(message(e)) from None
    if parent_grant_digest is not None:
        vc["credentialSubject"]["parentGrantDigest"] = parent_grant_digest
    return vc


def _micro(moment: datetime) -> str:
    """A protocol time to the microsecond, as a datetime holds it."""
    t = moment.astimezone(timezone.utc)
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ" % (
        t.year,
        t.month,
        t.day,
        t.hour,
        t.minute,
        t.second,
        t.microsecond,
    )


def build_live_pass(
    subject_did: str,
    vitals_dids: List[str],
    *,
    decay_lambda: float,
    initial_trust: float,
    max_ttl_seconds: int,
    scope: List[str],
    valid_seconds: int = 60,
    authority_epoch: Optional[int] = None,
    issued_at: Optional[datetime] = None,
    live_pass_id: Optional[str] = None,
    authority: Optional[Dict[str, Any]] = None,
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Construct an unsigned LivePass credential (Specification §11.4).
    Each vitals service in `vitals_dids` signs it with `sign_live_pass`:
    alone (one proof), or with `co_sign=True` adding its proof to the ones
    already there, for an M-of-N live pass. A verifier MUST reject a live pass
    that carries no proof it can verify, and a live pass whose subject is one
    of its own issuers (an agent cannot vouch for itself).

    When `authority_epoch` is supplied, the live pass records the authority-state
    epoch it was minted under (Authority Freshness, `vouch.status.authority`). A
    verifier compares it against the highest epoch it has seen and collapses the
    freshness window on a stale epoch. Omitting it keeps the pre-Authority-
    Freshness wire shape unchanged.

    `issued_at` overrides the issuance time (default: now, UTC). Vitals services
    running on an injected clock pass it so the live pass window matches that
    clock.

    `live_pass_id` overrides the random `id`. Vitals services of a quorum run apart
    pass `quorum_live_pass_id(...)`, so each builds the same live pass body.

    `authority` records a verified AuthorityState: {"digest", "epoch",
    "status", "issuer", "valid_until"} (all required; `valid_until` a
    datetime). The live pass then carries `authorityStateDigest`,
    `authorityEpoch`, `authorityStatus` and `authorityIssuer` (all four or
    none), and its validUntil is no later than the state's. A vitals service fills
    it only from a state it verified itself, never from what an agent says.

    `session_id` records the heartbeat session the live pass renews
    (`sessionId`), so a verifier can see two sessions of one agent overlap.
    """
    check_valid_seconds(valid_seconds)
    issued_at = (issued_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_at = issued_at + timedelta(seconds=valid_seconds)
    if authority is not None:
        if authority_epoch is not None:
            raise ValueError("pass the epoch inside `authority`, not as authority_epoch")
        missing = [
            k for k in ("digest", "epoch", "status", "issuer", "valid_until") if k not in authority
        ]
        if missing:
            raise ValueError(f"authority needs {', '.join(missing)}")
        cap = authority["valid_until"].astimezone(timezone.utc)
        if cap < expires_at:
            expires_at = cap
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
        if authority_epoch > _MAX_SAFE_INTEGER:
            raise ValueError("authority_epoch must be at most 2^53 - 1")
        subject["authorityEpoch"] = authority_epoch
    if authority is not None:
        epoch = authority["epoch"]
        if (
            not isinstance(epoch, int)
            or isinstance(epoch, bool)
            or not 0 <= epoch <= _MAX_SAFE_INTEGER
        ):
            raise ValueError("authority epoch must be a whole number from 0 to 2^53 - 1")
        for key in ("digest", "status", "issuer"):
            if not isinstance(authority[key], str) or not authority[key]:
                raise ValueError(f"authority {key} must be a non-empty string")
        subject["authorityStateDigest"] = authority["digest"]
        subject["authorityEpoch"] = epoch
        subject["authorityStatus"] = authority["status"]
        subject["authorityIssuer"] = authority["issuer"]
    if session_id is not None:
        subject["sessionId"] = session_id
    return {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": live_pass_id if live_pass_id is not None else _new_uuid_urn(),
        "type": [VC_TYPE, LIVE_PASS_TYPE],
        "issuer": vitals_dids,
        "validFrom": _iso(issued_at),
        "validUntil": _iso(expires_at),
        "credentialSubject": subject,
    }


def quorum_live_pass_id(heartbeat_digest: str, vitals_dids: List[str]) -> str:
    """
    The `id` every vitals service of a quorum gives the live pass for one heartbeat.

    It is a UUID URN made from SHA-256 over the JCS form of
    {"heartbeat": <heartbeat content digest>, "vitals services": <sorted DIDs>},
    with the RFC 9562 version 8 (custom) and variant bits set. The heartbeat
    content digest is `HeartbeatRequest.content_digest()`: everything the
    heartbeat reports except when it was sent, so a resend gets the same id.
    Each vitals service computes it alone and gets the same answer.

    Raises:
      ValueError: the digest is not a string or no vitals service is named.
    """
    import hashlib

    from vouch.crypto import jcs

    if not isinstance(heartbeat_digest, str) or not heartbeat_digest:
        raise ValueError("heartbeat_digest must be a non-empty string")
    members = sorted(set(vitals_dids))
    if not members or not all(isinstance(d, str) and d for d in members):
        raise ValueError("vitals_dids must name at least one vitals service DID")
    material = jcs.canonicalize({"heartbeat": heartbeat_digest, "vitals": members})
    raw = bytearray(hashlib.sha256(material).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x80  # version 8: custom
    raw[8] = (raw[8] & 0x3F) | 0x80  # RFC 9562 variant
    return f"urn:uuid:{uuid.UUID(bytes=bytes(raw))}"


def sign_live_pass(
    live_pass: Dict[str, Any], signer: Any, *, co_sign: bool = False
) -> Dict[str, Any]:
    """
    Sign a LivePass with one vitals service's `eddsa-jcs-2022` proof.

    The signer's DID must be one of the live pass's issuers. The input is not
    modified; a new dict is returned.

    By default the new proof replaces any proof the live pass already carried.
    With `co_sign=True` it is added to them instead (a proof set: every proof
    signs the live pass without its proofs), so the approving vitals services of a
    quorum each add their own proof to one live pass. A proof this signer made
    before is replaced, so signing twice never counts twice. A verifier
    checks one proof with `vouch.heartbeat.live_pass.verify_live_pass` and M of N
    with `vouch.heartbeat.live_pass.verify_live_pass_quorum`.
    """
    from vouch.crypto import data_integrity

    issuers = live_pass.get("issuer")
    issuer_list = issuers if isinstance(issuers, list) else [issuers]
    if signer.did not in issuer_list:
        raise ValueError(f"signer {signer.did!r} is not an issuer of this live pass")
    key = getattr(signer, "_raw_priv", None) or getattr(signer, "_sign_func", None)
    if key is None:
        raise ValueError("signer cannot sign: no private key or sign callback available")
    unsigned = {k: v for k, v in live_pass.items() if k != "proof"}
    proof = data_integrity.build_proof(unsigned, key, signer.verification_method_id())
    signed = dict(unsigned)
    if not co_sign:
        signed["proof"] = proof
        return signed
    existing = live_pass.get("proof")
    if existing is None:
        earlier: List[Any] = []
    elif isinstance(existing, list):
        earlier = list(existing)
    else:
        earlier = [existing]
    mine = signer.verification_method_id().split("#", 1)[0]
    kept = [
        p
        for p in earlier
        if not (
            isinstance(p, dict)
            and isinstance(p.get("verificationMethod"), str)
            and p["verificationMethod"].split("#", 1)[0] == mine
        )
    ]
    signed["proof"] = kept + [proof] if kept else proof
    return signed


def _new_uuid_urn() -> str:
    return f"urn:uuid:{uuid.uuid4()}"


def _iso(dt: datetime) -> str:
    # Four year digits always (strftime writes year 999 as "999" on some systems).
    return "%04d-%02d-%02dT%02d:%02d:%02dZ" % dt.astimezone(timezone.utc).timetuple()[:6]


# --- the Credential wrapper ---


import copy
import json
from typing import Tuple, Union

from vouch.verifier import (
    CredentialDelegationLink,
    CredentialPassport,
    _issuer_did,
    _parse_iso8601,
    verify,
)


def _link_from_grant(grant: Any) -> CredentialDelegationLink:
    """One delegation link read from the grant it embeds, never from the
    link's own fields: the same fields a verified passport takes from each
    grant. A grant that is not an object, or a field of the wrong type,
    reads as empty."""
    from vouch.signer import _parent_proof_binding_value

    if not isinstance(grant, dict):
        return CredentialDelegationLink(issuer="", subject="", intent={})
    subject = grant.get("credentialSubject")
    intent = subject.get("intent") if isinstance(subject, dict) else None
    intent = copy.deepcopy(intent) if isinstance(intent, dict) else {}
    delegatee = intent.get("delegatee")
    valid_from = grant.get("validFrom")
    valid_until = grant.get("validUntil")
    binding = _parent_proof_binding_value(grant)
    return CredentialDelegationLink(
        issuer=_issuer_did(grant) or "",
        subject=delegatee if isinstance(delegatee, str) else "",
        intent=intent,
        valid_from=valid_from if isinstance(valid_from, str) else None,
        valid_until=valid_until if isinstance(valid_until, str) else None,
        parent_proof_value=binding[:64] if isinstance(binding, str) else "",
    )


class Credential:
    """Ergonomic accessor over a Vouch Credential dict.

    Accepts a credential dict or its JSON string. All accessors are read-only;
    the underlying dict is never mutated.
    """

    def __init__(self, credential: Union[Dict[str, Any], str]) -> None:
        if isinstance(credential, Credential):
            credential = credential._cred
        if isinstance(credential, str):
            credential = json.loads(credential)
        if not isinstance(credential, dict):
            raise TypeError("Credential expects a dict or JSON string")
        self._cred: Dict[str, Any] = credential

    # -- intent ---------------------------------------------------------------

    @property
    def intent(self) -> Dict[str, Any]:
        """The full intent payload (action, target, resource, and any extras)."""
        subject = self._cred.get("credentialSubject") or {}
        return subject.get("intent") or {}

    @property
    def action(self) -> Optional[str]:
        return self.intent.get("action")

    @property
    def target(self) -> Optional[str]:
        return self.intent.get("target")

    @property
    def resource(self) -> Optional[str]:
        return self.intent.get("resource")

    # -- issuer / identity ----------------------------------------------------

    @property
    def issuer(self) -> str:
        """The issuer DID (the ``issuer`` field, first entry if it is a list)."""
        issuer = self._cred.get("issuer")
        if isinstance(issuer, list):
            return issuer[0] if issuer else ""
        return issuer or ""

    @property
    def subject(self) -> str:
        """The credentialSubject id (the agent's DID)."""
        return (self._cred.get("credentialSubject") or {}).get("id", "")

    @property
    def credential_id(self) -> str:
        return self._cred.get("id", "")

    # -- validity -------------------------------------------------------------

    @property
    def valid_from(self) -> str:
        return self._cred.get("validFrom", "")

    @property
    def valid_until(self) -> str:
        return self._cred.get("validUntil", "")

    @property
    def is_expired(self) -> bool:
        """True if the credential's validity window has passed (no skew)."""
        expires = _parse_iso8601(self.valid_until)
        if expires is None:
            return False
        return datetime.now(timezone.utc) > expires

    # -- extras ---------------------------------------------------------------

    @property
    def reputation_score(self) -> Optional[int]:
        score = (self._cred.get("credentialSubject") or {}).get("reputationScore")
        if score is None:
            return None
        try:
            return int(score)
        except (TypeError, ValueError):
            return None

    @property
    def delegation_chain(self) -> List[CredentialDelegationLink]:
        """The delegation links, root first, one per link.

        Every field is read from the signed grant the link embeds
        (``parentCredential``), the way a verified passport reads it: who
        granted (the grant's issuer DID), to whom (its delegatee), what it
        allows (its intent), for how long (its ``validFrom`` and
        ``validUntil``) and the binding to its proof (the first 64 characters
        of its proof value). Nothing is taken from a link's own fields, which
        only the outer credential's signature covers. A link that carries no
        grant object reads as empty (``""``, ``{}`` and None).

        Nothing is verified here; :meth:`verify` checks the chain.
        """
        subject = self._cred.get("credentialSubject")
        raw = subject.get("delegationChain") if isinstance(subject, dict) else None
        if not isinstance(raw, list):
            return []
        return [
            _link_from_grant(link.get("parentCredential") if isinstance(link, dict) else None)
            for link in raw
        ]

    @property
    def proof(self) -> Dict[str, Any]:
        proof = self._cred.get("proof")
        return proof if isinstance(proof, dict) else {}

    # -- verification ---------------------------------------------------------

    def verify(
        self,
        public_key: Optional[Any] = None,
        *,
        allow_did_resolution: bool = True,
        trusted_roots: Optional[Any] = None,
        trusted_root: Optional[Any] = None,
    ) -> Tuple[bool, Optional[CredentialPassport]]:
        """Verify this credential.

        With ``public_key`` it verifies offline against that key. Without it,
        the issuer key is resolved from trusted roots, ``did:web``, or
        ``did:key`` (set ``allow_did_resolution=False`` to forbid the network).
        ``trusted_root`` says who you trust to start a delegation chain, as
        for :func:`vouch.verify`: one DID, a list of DIDs, or a
        ``{did: key}`` map (when omitted there are none, and an empty list
        trusts nobody). ``trusted_roots`` is its earlier name and means the
        same. Give one of the two: both in one call is a ``TypeError``.
        Returns ``(is_valid, CredentialPassport | None)``.

        Which signatures: the key here is an Ed25519 key, and the Ed25519
        signature is always checked. This call takes no ML-DSA-44 or SLH-DSA
        key. A credential that carries one of those signatures is checked
        with the key its issuer's DID document publishes. To give that key
        yourself, use :func:`vouch.verify` (``mldsa44_public_key``,
        ``slhdsa128_public_key``).

        Raises:
          TypeError: ``trusted_root`` and ``trusted_roots`` are both given.
          vouch.verifier.MissingMLDSA44KeyError: ``public_key`` is given and
            the credential carries a post-quantum signature.
        """
        return verify(
            self._cred,
            public_key=public_key,
            allow_did_resolution=allow_did_resolution,
            trusted_roots=trusted_roots,
            trusted_root=trusted_root,
        )

    # -- serialization --------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Return the underlying credential dict (the canonical wire form)."""
        return self._cred

    def to_json(self) -> str:
        """Return the credential as a compact JSON string for transport."""
        return json.dumps(self._cred, separators=(",", ":"))

    def __getitem__(self, key: str) -> Any:
        return self._cred[key]

    def __contains__(self, key: str) -> bool:
        return key in self._cred

    def __repr__(self) -> str:
        return f"Credential(issuer={self.issuer!r}, action={self.action!r}, resource={self.resource!r})"


__all__ = ["Credential"]
