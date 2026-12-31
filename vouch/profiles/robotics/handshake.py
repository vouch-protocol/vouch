"""
Robot-to-robot trust handshake protocol (Phase 5.4).

Two robots in different trust domains authenticate each other and establish a
bounded-trust session before cooperating. The protocol is three signed messages:

  1. HELLO    (initiator A -> responder B): A's DID, a fresh nonce, and the
     scope A proposes to operate under.
  2. ACCEPT   (B -> A): B verifies A's identity and that A's domain is allowed by
     B's trust policy, intersects the proposed scope with what B offers, and
     signs an acceptance binding the nonce and the bounded scope.
  3. CONFIRM  (A -> B): A verifies B's identity and acceptance (and that the
     nonce echoes), and signs a confirmation. B checks the confirmation against
     its own ACCEPT, so both sides end up with matching session terms (the
     same session id, nonce and scope), each held in its own BoundedSession.

Each message is an eddsa-jcs-2022 signed object. Its proof must be an
assertionMethod proof by a key of the DID in its ``from`` field, and that key
must belong to that DID (the key inside a did:key, or the caller's
``{did: key}`` map or resolver for any other DID), so a peer cannot claim
another peer's DID. "Bounded trust" means the session scope is a subset of what
the initiator proposed and of what the responder offers, never the union. Each
message is checked for freshness and addressing: the HELLO must be recent and
addressed to the responder (or to nobody), the ACCEPT must answer that HELLO,
come from the peer it was addressed to and not have expired, and the CONFIRM
must come from the initiator for the same session and scope while the session
is still valid.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    now_ns,
    time_ns,
)

HELLO = "handshake_hello"
ACCEPT = "handshake_accept"
CONFIRM = "handshake_confirm"


class HandshakeError(Exception):
    """Raised on handshake protocol failures."""


@dataclass
class TrustPolicy:
    """
    Cross-domain trust policy. A peer is trusted when its did:web or did:webvh
    name is in `trusted_domains`, or when `accept_unknown` is set (open
    cooperation).

    The name is the domain plus any path, joined with colons the way did:web
    writes them. An entry "partner.example.com" trusts did:web:partner.example.com
    and nothing under it; did:web:partner.example.com:agents is trusted only
    when the policy names "partner.example.com:agents". A did:web with an
    empty segment has no name and is never trusted.
    """

    trusted_domains: Set[str] = field(default_factory=set)
    accept_unknown: bool = False

    def is_trusted(self, did: str) -> bool:
        if not isinstance(did, str):
            return False
        return (
            _core.check("trust_policy_is_trusted", {"params": {"policy": self._json(), "did": did}})
            is True
        )

    def _json(self) -> Dict[str, Any]:
        return {
            "trustedDomains": sorted(d for d in self.trusted_domains if isinstance(d, str)),
            "acceptUnknown": bool(self.accept_unknown),
        }


@dataclass
class BoundedSession:
    session_id: str
    initiator: str
    responder: str
    scope: List[str]
    nonce: str
    valid_until: Optional[str] = None

    def is_current(self, now: Optional[datetime] = None) -> bool:
        """True while `now` is at or before the session's validUntil (required)."""
        until = time_ns(self.valid_until)
        if until is None:
            return False
        try:
            return now_ns(now) <= until
        except Exception:  # noqa: BLE001 - a naive or malformed now is not current
            return False


# How far apart two clocks may be (seconds) and how old a HELLO may be.
DEFAULT_CLOCK_SKEW_SECONDS = 30
DEFAULT_MAX_HELLO_AGE_SECONDS = 300
# The longest session an ACCEPT may grant (validUntil - issuedAt).
DEFAULT_MAX_SESSION_SECONDS = 3600


def _message_key(message: Any, keys: Any) -> "Optional[Tuple[str, Optional[str]]]":
    """The (publicKey, senderDid) request fields for a handshake message: the
    key that belongs to the DID in its ``from`` field (a map or resolver is
    asked for that DID; with no key, the sender is pinned, so a did:key
    sender verifies under the key inside its DID)."""
    sender = message.get("from") if isinstance(message, dict) else None
    sender = sender if isinstance(sender, str) else None
    key = _core.issuer_key({"issuer": sender}, keys, issuer_did=sender)
    if key is None:
        return None
    return key[0], key[1] if key[1] is not None else sender


def _session_json(session: BoundedSession) -> Dict[str, Any]:
    return {
        "sessionId": session.session_id,
        "initiator": session.initiator,
        "responder": session.responder,
        "scope": list(session.scope),
        "nonce": session.nonce,
        "validUntil": session.valid_until,
    }


def build_hello(
    signer: Any,
    *,
    proposed_scope: List[str],
    nonce: Optional[str] = None,
    peer_did: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A: open the handshake with a proposed scope and a fresh nonce, addressed to
    `peer_did` when known.

    ``post_quantum`` (True by default) signs the HELLO with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone."""
    how = _core.signing_params(signer, post_quantum)
    return _core.call(
        "build_hello",
        {
            "signerSeed": _core.seed_of(signer),
            "params": {
                "fromDid": signer.get_did(),
                "proposedScope": list(proposed_scope),
                "nonce": nonce or uuid.uuid4().hex,
                "peerDid": peer_did,
                "issuedAt": _iso(datetime.now(timezone.utc)),
                **how,
            },
        },
    )


def build_accept(
    signer: Any,
    *,
    hello: Dict[str, Any],
    hello_public_key: Any,
    policy: TrustPolicy,
    offered_scope: List[str],
    valid_seconds: int = 300,
    session_id: Optional[str] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    max_hello_age_seconds: int = DEFAULT_MAX_HELLO_AGE_SECONDS,
    post_quantum: bool = True,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    B: verify A's HELLO, check A's domain, intersect the scope, and sign an acceptance.

    The HELLO's proof must be bound to its ``from`` DID (`hello_public_key` is a
    ``{did: key}`` map, a resolver, or the bare key of a did:key initiator), it
    must be addressed to this responder (``to`` unset or equal to this signer's
    DID), and its ``issuedAt`` must be within `max_hello_age_seconds` (plus the
    clock skew) of `now`. The trust policy is applied to the verified ``from``.

    ``post_quantum`` (True by default) signs the ACCEPT with two proofs, the
    Ed25519 one and an ML-DSA one; ``post_quantum=False`` signs with the
    Ed25519 key alone. The HELLO must carry both proofs by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the initiator's ML-DSA
    key, and ``require_post_quantum=False`` accepts a HELLO with the Ed25519
    proof alone (unless the initiator's ML-DSA key is in ``mldsa_keys``).

    Raises:
        HandshakeError: The HELLO is invalid, stale, misaddressed, or from an
            untrusted peer.
        ValueError: The signer holds no ML-DSA key (add one, or pass
            ``post_quantum=False``), or a post-quantum argument is unusable.
    """
    if type(valid_seconds) is not int or valid_seconds <= 0:
        raise HandshakeError("valid_seconds must be a positive integer")
    how = _core.signing_params(signer, post_quantum)
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _message_key(hello, hello_public_key)
    if key is None:
        raise HandshakeError("HELLO is not signed by the DID it is from")
    issued = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        return _core.call(
            "build_accept",
            {
                "signerSeed": _core.seed_of(signer),
                "hello": hello,
                "helloPublicKey": key[0],
                "policy": policy._json(),
                "params": {
                    "fromDid": signer.get_did(),
                    "offeredScope": list(offered_scope),
                    "sessionId": session_id or f"urn:uuid:{uuid.uuid4()}",
                    "validUntil": _iso(issued + timedelta(seconds=valid_seconds)),
                    "created": _iso(issued),
                    "helloFromDid": key[1],
                    "clockSkewSeconds": clock_skew_seconds,
                    "maxHelloAgeSeconds": max_hello_age_seconds,
                    **how,
                },
                **rule,
            },
        )
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise HandshakeError(message(exc)) from None


def verify_accept(
    accept: Dict[str, Any],
    accept_public_key: Any,
    *,
    hello: Dict[str, Any],
    expected_nonce: Optional[str] = None,
    policy: Optional[TrustPolicy] = None,
    now: Optional[datetime] = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
    max_accept_age_seconds: int = DEFAULT_MAX_HELLO_AGE_SECONDS,
    max_session_seconds: int = DEFAULT_MAX_SESSION_SECONDS,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[BoundedSession]]":
    """
    A: verify B's ACCEPT against the HELLO that A sent.

    The ACCEPT's proof must be bound to its ``from`` DID. It must answer `hello`:
    addressed to A (``to`` == the HELLO's ``from``), from the node the HELLO was
    addressed to (``from`` == the HELLO's ``to``; a HELLO addressed to nobody
    needs a `policy` that trusts the responder), echo the HELLO's nonce (and
    `expected_nonce` when given), carry a bounded scope that is a subset of
    what A proposed, and not have expired (strict validUntil). `policy`, when
    given, must trust the responder.

    The ACCEPT must carry ``issuedAt``: no older than `max_accept_age_seconds`
    and not in the future (both with `clock_skew_seconds`). Its session may
    last at most `max_session_seconds` from ``issuedAt``, so a responder
    cannot hand out a session that never ends.

    The ACCEPT must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the responder's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof
    alone, unless the responder's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, BoundedSession).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(hello, dict) or not isinstance(accept, dict):
        return False, None
    key = _message_key(accept, accept_public_key)
    if key is None:
        return False, None
    session = _core.check(
        "verify_accept_params",
        {
            "acceptPublicKey": key[0],
            "params": {
                "accept": accept,
                "hello": hello,
                "expectedNonce": expected_nonce,
                "policy": None if policy is None else policy._json(),
                "responderDid": key[1],
                "clockSkewSeconds": clock_skew_seconds,
                "maxAcceptAgeSeconds": max_accept_age_seconds,
                "maxSessionSeconds": max_session_seconds,
            },
            **rule,
        },
        now,
    )
    if not isinstance(session, dict):
        return False, None
    return True, BoundedSession(
        session_id=session["sessionId"],
        initiator=session["initiator"],
        responder=session["responder"],
        scope=list(session["scope"]),
        nonce=session["nonce"],
        valid_until=session.get("validUntil"),
    )


def build_confirm(
    signer: Any,
    *,
    session: BoundedSession,
    now: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """A: confirm the bounded session to B. Refuses an expired session.

    ``post_quantum`` (True by default) signs the CONFIRM with two proofs, the
    Ed25519 one and an ML-DSA one; ``post_quantum=False`` signs with the
    Ed25519 key alone."""
    how = _core.signing_params(signer, post_quantum)
    if not session.is_current(now):
        raise HandshakeError("the session has expired")
    created = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        return _core.call(
            "build_confirm",
            {
                "signerSeed": _core.seed_of(signer),
                "fromDid": signer.get_did(),
                "session": _session_json(session),
                "created": _iso(created),
                "params": how,
            },
        )
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise HandshakeError(message(exc)) from None


def verify_confirm(
    confirm: Dict[str, Any],
    confirm_public_key: Any,
    *,
    accept: Dict[str, Any],
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> bool:
    """
    B: verify A's CONFIRM closes the session B accepted.

    `accept` is the ACCEPT that B sent. The CONFIRM's proof must be bound to
    its ``from`` DID, which must be the initiator (the ACCEPT's ``to``); it
    must be addressed to B, name the same session and nonce, accept a scope
    within the bounded scope, and arrive while the session is still valid.

    The CONFIRM must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the initiator's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof
    alone, unless the initiator's ML-DSA key is in ``mldsa_keys``.
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(accept, dict) or not isinstance(confirm, dict):
        return False
    key = _message_key(confirm, confirm_public_key)
    if key is None:
        return False
    return (
        _core.check(
            "verify_confirm",
            {
                "confirm": confirm,
                "confirmPublicKey": key[0],
                "accept": accept,
                "initiatorDid": key[1],
                **rule,
            },
            now,
        )
        is True
    )


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "HELLO",
    "ACCEPT",
    "CONFIRM",
    "HandshakeError",
    "TrustPolicy",
    "BoundedSession",
    "build_hello",
    "build_accept",
    "verify_accept",
    "build_confirm",
    "verify_confirm",
]
