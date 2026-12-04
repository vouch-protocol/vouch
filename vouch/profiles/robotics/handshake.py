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
from typing import Any, Dict, List, Optional, Set

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    input_too_large,
    now_ns,
    proof_unbound_reason,
    resolve_issuer_key,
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
        if self.accept_unknown:
            return True
        name = _did_web_domain(did)
        return name is not None and name in self.trusted_domains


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


def _did_web_domain(did: str) -> Optional[str]:
    """The name a did:web or did:webvh DID is trusted under, or None: the
    domain, then each path segment after a colon (did:web:a.example:agents
    gives "a.example:agents"). Each prefix keeps its trailing colon, so a
    did:webvh DID never reads as did:web. A did:webvh DID is parsed strictly
    (its host lower-cased, its path percent-decoded); one that does not parse
    has no name. A did:web with an empty segment has no name."""
    if not isinstance(did, str):
        return None
    if did.startswith("did:webvh:"):
        from vouch.did import webvh as did_webvh

        try:
            parsed = did_webvh.parse_did_webvh(did)
        except did_webvh.DIDWebVHError:
            return None
        return ":".join([parsed.host, *parsed.path])
    if did.startswith("did:web:"):
        segments = did[len("did:web:") :].split(":")
        if any(segment == "" for segment in segments):
            return None
        return ":".join(segments)
    return None


def _sign(signer: Any, obj: Dict[str, Any]) -> Dict[str, Any]:
    return attach_proof(obj, signer)


def _verify(obj: Any, keys: Any, expected_type: str) -> bool:
    """The message is `expected_type` and its proof is bound to the DID in ``from``."""
    from vouch.crypto import data_integrity

    if not isinstance(obj, dict) or obj.get("type") != expected_type:
        return False
    if input_too_large(obj):
        return False
    sender = obj.get("from")
    if not isinstance(sender, str) or not sender.startswith("did:"):
        return False
    if proof_unbound_reason(obj.get("proof"), sender):
        return False
    # The handshake binds each message to the DID in ``from``; whether that
    # party is trusted is the policy's decision (or the caller's own HELLO or
    # ACCEPT pins it), so ``from`` is the pinned issuer here.
    key, _ = resolve_issuer_key(sender, keys, issuer_did=sender)
    if key is None:
        return False
    try:
        return bool(data_integrity.verify_proof(obj, key))
    except Exception:  # noqa: BLE001 - a malformed proof is a failed proof
        return False


def _scope_list(value: Any) -> Optional[List[str]]:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        return None
    return list(value)


def _issued_recently(value: Any, now: Optional[datetime], skew: int, max_age: int) -> bool:
    issued = time_ns(value)
    if issued is None:
        return False
    try:
        current = now_ns(now)
    except Exception:  # noqa: BLE001
        return False
    second = 1_000_000_000
    return current - (max_age + skew) * second <= issued <= current + skew * second


def build_hello(
    signer: Any,
    *,
    proposed_scope: List[str],
    nonce: Optional[str] = None,
    peer_did: Optional[str] = None,
) -> Dict[str, Any]:
    """A: open the handshake with a proposed scope and a fresh nonce, addressed to
    `peer_did` when known."""
    hello = {
        "type": HELLO,
        "from": signer.get_did(),
        "to": peer_did,
        "nonce": nonce or uuid.uuid4().hex,
        "proposedScope": list(proposed_scope),
        "issuedAt": _iso(datetime.now(timezone.utc)),
    }
    return _sign(signer, hello)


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
) -> Dict[str, Any]:
    """
    B: verify A's HELLO, check A's domain, intersect the scope, and sign an acceptance.

    The HELLO's proof must be bound to its ``from`` DID (`hello_public_key` is a
    ``{did: key}`` map, a resolver, or the bare key of a did:key initiator), it
    must be addressed to this responder (``to`` unset or equal to this signer's
    DID), and its ``issuedAt`` must be within `max_hello_age_seconds` (plus the
    clock skew) of `now`. The trust policy is applied to the verified ``from``.

    Raises:
        HandshakeError: The HELLO is invalid, stale, misaddressed, or from an
            untrusted peer.
    """
    if not _verify(hello, hello_public_key, HELLO):
        raise HandshakeError("HELLO is not signed by the DID it is from")
    own = signer.get_did()
    if hello.get("to") not in (None, own):
        raise HandshakeError("HELLO is addressed to another node")
    if not _issued_recently(hello.get("issuedAt"), now, clock_skew_seconds, max_hello_age_seconds):
        raise HandshakeError("HELLO is stale, from the future, or has no valid issuedAt")
    proposed = _scope_list(hello.get("proposedScope"))
    nonce = hello.get("nonce")
    if proposed is None or not isinstance(nonce, str) or not nonce:
        raise HandshakeError("HELLO is malformed")
    initiator = hello["from"]
    if not policy.is_trusted(initiator):
        raise HandshakeError(f"peer {initiator} is not in this trust domain's policy")
    if type(valid_seconds) is not int or valid_seconds <= 0:
        raise HandshakeError("valid_seconds must be a positive integer")

    bounded = sorted(set(proposed) & set(offered_scope))
    sid = session_id or f"urn:uuid:{uuid.uuid4()}"
    issued = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    accept = {
        "type": ACCEPT,
        "from": own,
        "to": initiator,
        "sessionId": sid,
        "nonce": nonce,
        "boundedScope": bounded,
        "issuedAt": _iso(issued),
        "validUntil": _iso(issued + timedelta(seconds=valid_seconds)),
    }
    return _sign(signer, accept)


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

    Returns:
        (ok, BoundedSession).
    """
    if not isinstance(hello, dict) or not isinstance(accept, dict):
        return False, None
    if not _verify(accept, accept_public_key, ACCEPT):
        return False, None
    responder = accept["from"]
    if accept.get("to") != hello.get("from"):
        return False, None
    if hello.get("to") is not None:
        if responder != hello.get("to"):
            return False, None
    elif policy is None:
        return False, None
    if policy is not None and not policy.is_trusted(responder):
        return False, None
    nonce = accept.get("nonce")
    if not isinstance(nonce, str) or nonce != hello.get("nonce"):
        return False, None
    if expected_nonce is not None and nonce != expected_nonce:
        return False, None
    bounded = _scope_list(accept.get("boundedScope"))
    proposed = _scope_list(hello.get("proposedScope"))
    if bounded is None or proposed is None or not set(bounded).issubset(set(proposed)):
        return False, None
    sid = accept.get("sessionId")
    if not isinstance(sid, str) or not sid:
        return False, None
    session = BoundedSession(
        session_id=sid,
        initiator=accept["to"],
        responder=responder,
        scope=bounded,
        nonce=nonce,
        valid_until=accept.get("validUntil"),
    )
    if not session.is_current(now):
        return False, None
    if not _issued_recently(
        accept.get("issuedAt"), now, clock_skew_seconds, max_accept_age_seconds
    ):
        return False, None
    issued = time_ns(accept.get("issuedAt"))
    until = time_ns(accept.get("validUntil"))
    if issued is None or until is None or until <= issued:
        return False, None
    if until - issued > max_session_seconds * 1_000_000_000:
        return False, None
    return True, session


def build_confirm(
    signer: Any, *, session: BoundedSession, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """A: confirm the bounded session to B. Refuses an expired session."""
    if not session.is_current(now):
        raise HandshakeError("the session has expired")
    confirm = {
        "type": CONFIRM,
        "from": signer.get_did(),
        "to": session.responder,
        "sessionId": session.session_id,
        "nonce": session.nonce,
        "acceptedScope": list(session.scope),
    }
    return _sign(signer, confirm)


def verify_confirm(
    confirm: Dict[str, Any],
    confirm_public_key: Any,
    *,
    accept: Dict[str, Any],
    now: Optional[datetime] = None,
) -> bool:
    """
    B: verify A's CONFIRM closes the session B accepted.

    `accept` is the ACCEPT that B sent. The CONFIRM's proof must be bound to
    its ``from`` DID, which must be the initiator (the ACCEPT's ``to``); it
    must be addressed to B, name the same session and nonce, accept a scope
    within the bounded scope, and arrive while the session is still valid.
    """
    if not isinstance(accept, dict) or not isinstance(confirm, dict):
        return False
    if not _verify(confirm, confirm_public_key, CONFIRM):
        return False
    if confirm["from"] != accept.get("to") or confirm.get("to") != accept.get("from"):
        return False
    if confirm.get("sessionId") != accept.get("sessionId"):
        return False
    if confirm.get("nonce") != accept.get("nonce"):
        return False
    accepted = _scope_list(confirm.get("acceptedScope"))
    bounded = _scope_list(accept.get("boundedScope"))
    if accepted is None or bounded is None or not set(accepted).issubset(set(bounded)):
        return False
    until = time_ns(accept.get("validUntil"))
    if until is None:
        return False
    try:
        return now_ns(now) <= until
    except Exception:  # noqa: BLE001
        return False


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
