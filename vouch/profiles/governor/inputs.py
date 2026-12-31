"""The input side: the trust level of every span a governor reads.

Each signed input is checked by a :class:`vouch.guard.Guard` whose policy
names the governor as its ``target`` and the owner as its trust root
(:func:`input_policy`). The guard does the protocol checks: the issuer is the
owner or reaches the owner through a delegation chain (checked before
anything is fetched), the signature and window, the lifetime cap, revocation
of every DID in the chain, attenuation of every grant, the audience, the
content hash, and the replay store, marked last. This module adds what is
particular to a governor, before the credential is marked used:

- Level 2 is the owner's own key, with action ``request``.
- Level 1 is a scope of ``receipt``, ``data`` or ``tighten``, at most three
  grants from the owner, with a Reasoned Action Proof justification whose
  evidence anchors are all owner content or earlier Level 1 spans of the
  same request (so a peer that read untrusted input stays Level 0).
- The worker is Level 0 wherever it signs, a chain link included.

Everything else is Level 0, with the guard's reason or one of the reasons
below. A request is evaluated once: the credentials it accepts are used up.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from vouch.autosign import resolve_signer, sign_intent
from vouch.guard import Call, Decision, Guard, Policy
from vouch.guard._engine import add_fixed_words
from vouch.profiles.reasoning import verify_justification
from vouch.signer import Signer

from vouch.profiles.governor._common import (
    Malformed,
    content_bytes,
    content_hash,
    policy_trust,
    with_justification,
)

LEVEL_UNTRUSTED, LEVEL_PEER, LEVEL_OWNER = 0, 1, 2
OWNER_STRICT, OWNER_COMPATIBLE = "strict", "compatible"
OWNER_ACTION = "request"
PEER_SCOPES = ("receipt", "data", "tighten")
#: The resource a peer grant names; each input is ``<this>/sha256:<hex>``.
INPUT_RESOURCE = "tool-governor:input"
MAX_CHAIN_DEPTH = 3
DEFAULT_LEVEL1_BUDGET = 8192
MAX_SPAN_BYTES = 1024 * 1024
MAX_SPANS = 256

ROLE_OWNER, ROLE_PEER, ROLE_UNTRUSTED, ROLE_WORKER = "owner", "peer", "untrusted", "worker"
PART_KINDS = ("owner", "quoted", "mixed")

# The governor's own reasons. A Level 0 span refused by the guard carries the
# guard's fixed refusal instead ("untrusted issuer", "credential already used", ...).
OWNER_SIGNED = "owner_signed"
OWNER_UNSIGNED = "owner_unsigned"
OWNER_REJECTED = "owner_rejected"
OWNER_MISSING = "owner_missing"
VOUCHED_CLEAN = "vouched_clean"
NO_ENVELOPE = "no_envelope"
MALFORMED = "malformed"
NOT_OWNER = "not_owner"
WRONG_SCOPE = "wrong_scope"
WORKER_SIGNED = "worker_signed"
WORKER_OUTPUT = "worker_output"
UNTRUSTED_SOURCE = "untrusted_source"
QUOTED_CONTENT = "quoted_content"
CHAIN_TOO_DEEP = "chain_too_deep"
TAINTED_INPUTS = "tainted_inputs"
INPUTS_UNDECLARED = "inputs_undeclared"
TRUSTED_OVERFLOW = "trusted_overflow"
MALFORMED_REQUEST = "malformed_request"

# The exclusions of the signed-peer trust draft each reason stands for.
EXCLUSIONS = {
    "untrusted issuer": "E1",
    TAINTED_INPUTS: "E2",
    INPUTS_UNDECLARED: "E2",
    WORKER_SIGNED: "E3",
    WORKER_OUTPUT: "E3",
    WRONG_SCOPE: "E6",
    "no matching rule": "E6",
    "credential already used": "E8",
    "credential revoked": "E8",
    "grant revoked": "E8",
    "revocation status unavailable": "E10",
    "grant status unavailable": "E10",
    CHAIN_TOO_DEEP: "E9",
    "scope exceeds the delegating grant": "E9",
    "delegation chain is not trusted": "E1",
    "delegation chain required": "E1",
    "validity window is longer than this server accepts": "E8",
    "a delegating grant has expired": "E8",
    QUOTED_CONTENT: "E13",
}

_REFUSED = "not a trusted input"  # the guard log's reason for a refusal made here
# The reasons a refusal made here gives as its detail: fixed words, so a
# refused log line shows them as written.
add_fixed_words(WORKER_SIGNED, CHAIN_TOO_DEEP, NOT_OWNER, INPUTS_UNDECLARED, TAINTED_INPUTS)


def input_resource(value: Any) -> str:
    """The ``intent.resource`` an input's credential signs: the hash of its
    exact content."""
    return f"{INPUT_RESOURCE}/{content_hash(value)}"


def input_policy(
    *,
    governor_did: str,
    owner_did: str,
    max_lifetime: str = "10m",
    keys: Optional[Mapping[str, Any]] = None,
    **sections: Any,
) -> Policy:
    """The guard policy for a governor's inputs: target the governor, trust
    the owner as root, ``request`` for the owner alone, the peer scopes for
    the owner's delegates, and credentials of at most ``max_lifetime``. A
    credential needs both proofs, Ed25519 and ML-DSA, under the default
    rule. ``keys`` pins the owner's and the peers' keys (as ``trust.keys``):
    a did:key names only its Ed25519 key, so the guard finds a did:key's
    ML-DSA key here. Other policy sections (``checks``, ``network``, ...)
    pass through."""
    pattern = INPUT_RESOURCE + "/**"
    return Policy.from_dict(
        {
            "version": 1,
            "target": governor_did,
            "trust": policy_trust(owner_did, keys),
            "credential": {"maxLifetime": max_lifetime},
            "rules": [
                {"did": owner_did, "allow": [{"action": OWNER_ACTION, "resource": pattern}]},
                {"did": "*", "allow": [{"action": s, "resource": pattern} for s in PEER_SCOPES]},
            ],
            **sections,
        }
    )


def peer_grant(
    owner_signer: Any,
    *,
    peer_did: str,
    scopes: Sequence[str],
    governor_did: str,
    valid_seconds: int,
) -> Dict[str, Any]:
    """The owner's grant that lets ``peer_did`` speak to the governor in
    ``scopes`` (a delegation grant: this is how a peer becomes eligible for
    Level 1)."""
    if not scopes or any(s not in PEER_SCOPES for s in scopes):
        raise ValueError(f"scopes must be some of {PEER_SCOPES}")
    # The owner's own word, which no grant the owner holds is about.
    return _owner(owner_signer).sign(
        {
            "action": sorted(set(scopes)),
            "target": governor_did,
            "resource": INPUT_RESOURCE,
            "delegatee": peer_did,
        },
        valid_seconds=valid_seconds,
    )


def _owner(signer: Any) -> Signer:
    found = resolve_signer(signer)
    if found is None:
        raise ValueError("no signing identity")
    return found


def sign_owner_request(
    owner_signer: Any, content: Any, *, governor_did: str, valid_seconds: int = 300
) -> Dict[str, Any]:
    """The owner's credential for a request: action ``request``, audience the
    governor, resource the content hash."""
    return _owner(owner_signer).sign(
        {"action": OWNER_ACTION, "target": governor_did, "resource": input_resource(content)},
        valid_seconds=valid_seconds,
    )


def sign_peer_message(
    peer_signer: Any,
    content: Any,
    *,
    scope: str,
    governor_did: str,
    anchors: List[Dict[str, Any]],
    grant: Any = None,
    valid_seconds: int = 300,
) -> Dict[str, Any]:
    """A peer's credential for one message, signed under its ``grant`` (or
    grant chain) and carrying a Reasoned Action Proof justification.

    ``anchors`` declare what the peer read, built with
    :func:`vouch.profiles.reasoning.evidence_anchor` with each input's
    :func:`content_hash` as ``ref``. Every anchor must be owner content or a
    Level 1 span of the same request for the message to reach Level 1.
    """
    credential = sign_intent(
        scope,
        target=governor_did,
        resource=input_resource(content),
        signer=peer_signer,
        parent_credential=grant,
        publish=False,
        valid_seconds=valid_seconds,
    )
    if credential is None:
        raise ValueError("no signing identity")
    return with_justification(credential, peer_signer, anchors)[0]


@dataclass(frozen=True)
class Span:
    """One input span and its level. ``content`` is never recorded."""

    role: str
    source: str
    sha256: str
    size: int
    level: int
    reason: str
    exclusion: Optional[str] = None
    issuer: Optional[str] = None
    credential_id: Optional[str] = None
    scope: Optional[str] = None
    content: Any = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class LevelAssignment:
    """Every span of one request, in order, and why the request is refused
    (``denied`` empty when it is not)."""

    spans: Tuple[Span, ...]
    owner_mode: str
    owner_signed: bool
    denied: Tuple[str, ...]

    @property
    def deny(self) -> bool:
        return bool(self.denied)

    def at_level(self, level: int) -> Tuple[Span, ...]:
        return tuple(s for s in self.spans if s.level == level)


@dataclass(frozen=True)
class _Verdict:
    level: int
    reason: str
    exclusion: Optional[str] = None
    issuer: Optional[str] = None
    credential_id: Optional[str] = None
    scope: Optional[str] = None


def _refuse(reason: str, exclusion: Optional[str] = None, **extra: Any) -> _Verdict:
    return _Verdict(LEVEL_UNTRUSTED, reason, exclusion or EXCLUSIONS.get(reason), **extra)


@dataclass(frozen=True)
class _Piece:
    role: str
    source: str
    content: Any
    data: bytes
    kind: str = "owner"
    credential: Any = None
    mixed: bool = False


class InputLevels:
    """Assigns levels to the spans of a request.

    Args:
      guard: a guard built from :func:`input_policy` (or an equivalent
        policy). Its replay store, revocation registry and status fetch are
        the ones the checks use.
      owner_did: the owner. Level 2 is this DID's own key.
      worker_did: the governed agent; Level 0 wherever it signs.
      owner_mode: ``"strict"`` refuses an unsigned owner request;
        ``"compatible"`` accepts it as Level 2 and records that it was
        unsigned.
      level1_budget_bytes: the most Level 1 bytes one request may carry.
    """

    def __init__(
        self,
        guard: Guard,
        *,
        owner_did: str,
        worker_did: Optional[str] = None,
        owner_mode: str = OWNER_STRICT,
        level1_budget_bytes: int = DEFAULT_LEVEL1_BUDGET,
    ) -> None:
        if not isinstance(guard, Guard) or not guard.policy.target:
            raise ValueError("guard must be a vouch.guard.Guard whose policy names a target")
        if owner_did not in guard.policy.trust.roots:
            raise ValueError("the guard's policy must name the owner in trust.roots")
        if worker_did is not None and (
            worker_did == owner_did or worker_did in guard.policy.trust.roots
        ):
            raise ValueError("the worker cannot be the owner or a trust root")
        if owner_mode not in (OWNER_STRICT, OWNER_COMPATIBLE):
            raise ValueError("owner_mode must be 'strict' or 'compatible'")
        if isinstance(level1_budget_bytes, bool) or not isinstance(level1_budget_bytes, int):
            raise ValueError("level1_budget_bytes must be an integer")
        self._guard = guard
        self.owner_did = owner_did
        self._worker = worker_did
        self.owner_mode = owner_mode
        self._budget = level1_budget_bytes

    def assign(self, request: Any) -> LevelAssignment:
        """The level of every span of ``request``; never raises.

        ``request``::

            {"owner_policy": "text" | [{"text": ..., "kind": "owner|quoted|mixed"}],
             "owner_signature": {"credential": {...}},
             "peer_inputs": [{"source": ..., "text": ..., "credential": {...}}
                             | {"source": ..., "parts": [{"text": ..., "credential": ...}]}],
             "untrusted_inputs": [{"source": ..., "text": ...}],
             "worker_outputs": [{"text": ...}]}
        """
        try:
            owner_parts, owner_credential, owner_bytes, pieces = _parse(request)
        except Malformed as exc:
            reason = OWNER_MISSING if str(exc) == OWNER_MISSING else MALFORMED_REQUEST
            return LevelAssignment((), self.owner_mode, False, (reason,))
        spans: List[Span] = []
        deny: List[str] = []
        if owner_credential is None:
            compatible = self.owner_mode == OWNER_COMPATIBLE
            verdict = _Verdict(LEVEL_OWNER if compatible else LEVEL_UNTRUSTED, OWNER_UNSIGNED)
            deny.extend(() if compatible else (OWNER_UNSIGNED,))
            signed = False
        else:
            verdict = self._check(ROLE_OWNER, owner_bytes, owner_credential, {})
            signed = verdict.level == LEVEL_OWNER
            deny.extend(() if signed else (OWNER_REJECTED,))
        clean: Dict[str, bytes] = {}
        for piece in owner_parts:
            v = verdict if piece.kind == "owner" else _refuse(QUOTED_CONTENT, issuer=verdict.issuer)
            spans.append(_span(piece, v, clean))
        for piece in pieces:
            if piece.role == ROLE_PEER and piece.credential is not None:
                v = self._check(ROLE_PEER, piece.data, piece.credential, clean)
            elif piece.role == ROLE_PEER:
                v = _refuse(NO_ENVELOPE, "E11" if piece.mixed else None)
            elif piece.role == ROLE_WORKER:
                v = _refuse(WORKER_OUTPUT)
            else:
                v = _refuse(UNTRUSTED_SOURCE, "E4" if piece.credential is not None else None)
            spans.append(_span(piece, v, clean))
        if sum(s.size for s in spans if s.level == LEVEL_PEER) > self._budget:
            deny.append(TRUSTED_OVERFLOW)
        return LevelAssignment(tuple(spans), self.owner_mode, signed, tuple(deny))

    def _check(
        self, role: str, data: bytes, credential: Any, clean: Mapping[str, bytes]
    ) -> _Verdict:
        """One envelope, through the guard; the governor's checks run after
        every guard check and before the credential is marked used."""
        if not isinstance(credential, dict):
            return _refuse(MALFORMED)
        subject = credential.get("credentialSubject")
        intent = subject.get("intent") if isinstance(subject, dict) else None
        action = intent.get("action") if isinstance(intent, dict) else None
        if role == ROLE_OWNER:
            action = OWNER_ACTION
        elif not isinstance(action, str) or action not in PEER_SCOPES:
            return _refuse(WRONG_SCOPE)
        found: List[_Verdict] = []

        def then(decision: Decision, _listed: Optional[str]) -> Optional[Decision]:
            found.append(self._level(role, decision.passport, clean))
            if found[-1].level > LEVEL_UNTRUSTED:
                return None
            return Decision(False, _REFUSED, found[-1].reason, issuer=decision.issuer)

        resource = f"{INPUT_RESOURCE}/sha256:{_sha256_hex(data)}"
        decision = self._guard._checked(credential, Call(action, resource), then=then)
        if decision.allowed and found:
            return found[-1]
        if found and found[-1].level == LEVEL_UNTRUSTED:
            return found[-1]
        reason = decision.reason or MALFORMED
        exclusion = EXCLUSIONS.get(reason) or EXCLUSIONS.get(decision.detail or "")
        return _refuse(reason, exclusion, issuer=decision.issuer)

    def _level(self, role: str, passport: Any, clean: Mapping[str, bytes]) -> _Verdict:
        chain = passport.delegation_chain or []
        named = {passport.issuer}
        named.update(d for link in chain for d in (link.issuer, link.subject))
        cid = passport.credential_id
        if self._worker is not None and self._worker in named:
            return _refuse(WORKER_SIGNED, issuer=passport.issuer)
        if len(chain) > MAX_CHAIN_DEPTH:
            return _refuse(CHAIN_TOO_DEEP, issuer=passport.issuer)
        action = (passport.intent or {}).get("action")
        if role == ROLE_OWNER:
            if passport.issuer != self.owner_did or chain or action != OWNER_ACTION:
                return _refuse(NOT_OWNER, "E1", issuer=passport.issuer)
            return _Verdict(LEVEL_OWNER, OWNER_SIGNED, None, passport.issuer, cid)
        problem = _inputs_problem(passport.raw_credential.get("credentialSubject"), clean)
        if problem is not None:
            return _refuse(problem, issuer=passport.issuer)
        return _Verdict(LEVEL_PEER, VOUCHED_CLEAN, None, passport.issuer, cid, action)


def _inputs_problem(subject: Any, clean: Mapping[str, bytes]) -> Optional[str]:
    """None when the verified justification anchors only clean spans."""
    block = subject.get("justification") if isinstance(subject, dict) else None
    anchors = block.get("evidenceAnchors") if isinstance(block, dict) else None
    if not isinstance(anchors, list) or not anchors:
        return INPUTS_UNDECLARED
    presented: Dict[str, Any] = {"intent": subject.get("intent"), "evidenceAnchors": anchors}
    if "commitmentLevel" in block:
        presented["commitmentLevel"] = block["commitmentLevel"]

    def resolve(ref: Any) -> Optional[bytes]:
        return clean.get(ref) if isinstance(ref, str) else None

    try:
        ok, _ = verify_justification(presented, subject, resolver=resolve)
    except Exception:  # noqa: BLE001 - a justification that cannot be read declares nothing
        return INPUTS_UNDECLARED
    return None if ok else TAINTED_INPUTS


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _span(piece: _Piece, verdict: _Verdict, clean: Dict[str, bytes]) -> Span:
    """The span; added to ``clean`` (what a Level 1 message may anchor) when
    it is Level 1 or 2."""
    digest = "sha256:" + _sha256_hex(piece.data)
    if verdict.level > LEVEL_UNTRUSTED:
        clean[digest] = piece.data
    return Span(
        piece.role, piece.source, digest, len(piece.data), content=piece.content, **asdict(verdict)
    )


# -- reading a request --------------------------------------------------------

_KEYS = {"owner_policy", "owner_signature", "peer_inputs", "untrusted_inputs", "worker_outputs"}


def _bytes(value: Any) -> bytes:
    try:
        data = content_bytes(value)
    except ValueError:
        raise Malformed(MALFORMED_REQUEST) from None
    if len(data) > MAX_SPAN_BYTES:
        raise Malformed(MALFORMED_REQUEST)
    return data


def _list(value: Any) -> List[Mapping[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(i, Mapping) for i in value):
        raise Malformed(MALFORMED_REQUEST)
    return value


def _piece(role: str, source: Any, item: Mapping[str, Any], mixed: bool = False) -> _Piece:
    if not isinstance(source, str) or len(source) > 256:
        raise Malformed(MALFORMED_REQUEST)
    text = item.get("text")
    return _Piece(role, source, text, _bytes(text), credential=item.get("credential"), mixed=mixed)


def _parse(request: Any) -> Tuple[List[_Piece], Any, bytes, List[_Piece]]:
    if not isinstance(request, Mapping) or set(request) - _KEYS:
        raise Malformed(MALFORMED_REQUEST)
    policy = request.get("owner_policy")
    if policy is None or policy == []:
        raise Malformed(OWNER_MISSING)
    owner: List[_Piece] = []
    for part in _list(policy) if isinstance(policy, list) else [{"text": policy}]:
        kind = part.get("kind", "owner")
        if set(part) - {"text", "kind"} or "text" not in part or kind not in PART_KINDS:
            raise Malformed(MALFORMED_REQUEST)
        owner.append(_Piece(ROLE_OWNER, "owner", part["text"], _bytes(part["text"]), kind))
    signature = request.get("owner_signature")
    if signature is not None and not isinstance(signature, Mapping):
        raise Malformed(MALFORMED_REQUEST)
    pieces: List[_Piece] = []
    for item in _list(request.get("peer_inputs", [])):
        parts = _list(item["parts"]) if "parts" in item else [item]
        mixed = "parts" in item and any(p.get("credential") is None for p in parts)
        pieces.extend(_piece(ROLE_PEER, item.get("source", "peer"), p, mixed) for p in parts)
    for key, role in (("untrusted_inputs", ROLE_UNTRUSTED), ("worker_outputs", ROLE_WORKER)):
        for item in _list(request.get(key, [])):
            pieces.append(_piece(role, item.get("source", role), item))
    if len(owner) + len(pieces) > MAX_SPANS:
        raise Malformed(MALFORMED_REQUEST)
    credential = None if signature is None else signature.get("credential")
    return owner, credential, _bytes(policy), pieces
