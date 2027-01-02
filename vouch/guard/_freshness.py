"""Step 8 of the guard: how live the caller's trust is, per consequence tier.

Three checks, each switched on by the tier in ``policy.freshness``:

- a LivePass must come with the call (``requireSession``), and one that
  comes counts only if enough of ``heartbeat.vitals`` signed it,
  it is inside its window, and it names the verified issuer as its subject;
- its decayed trust must reach the tier's ``trustThreshold`` (when a live pass
  is required or present);
- the authority state check (``authority``), only where the guard was given
  an :class:`AuthoritySource`;
- the intent seal check, on a tier whose policy sets ``intentSealMaxAge``:
  the credential's escrow receipt must verify under the guard's escrow key,
  and its ``depositedAt`` must be after the last pulse (when the guard knows
  it) and no older than the tier allows (Section 11.9).

Each check returns None or ``(reason, operator note)``; the note goes to the
log line only. The checks run in the Rust core (``vouch._core``, the same
code every Vouch Protocol SDK's guard runs); this module asks the host's
authority source and hands the core its answer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

__all__ = [
    "AuthorityFacts",
    "AuthoritySource",
    "REASON_NO_SESSION",
    "REASON_LOW_TRUST",
    "REASON_AUTHORITY",
    "REASON_INTENT",
    "freshness_refusal",
    "intent_refusal",
]

REASON_NO_SESSION = "no live session"
REASON_LOW_TRUST = "trust below threshold"
REASON_AUTHORITY = "authority not fresh"
REASON_INTENT = "intent not fresh"


@dataclass(frozen=True)
class AuthorityFacts:
    """What the host knows about the caller's authority right now.

    Attributes:
      last_seen_epoch: the highest authority epoch this verifier has learned.
      current_status: the authority's current status, when known.
      live_cosign_ok: whether a live co-sign came with the call and verified.
      state: the AuthorityState attached to the call (dict or JSON text).
      trusted_authorities: ``{authority DID: key}`` (what
        ``vouch.status.authority.trusted_authority_pins`` reads); with it,
        ``state`` must verify under a trusted authority and match the live pass's
        ``authorityStateDigest``.
      live_pass_epoch: the epoch the live pass was minted under, when the host
        knows it from elsewhere (otherwise it is read from a live pass that
        records a verified state; a lone ``authorityEpoch`` never counts).
      equivocations: equivocation proofs the host holds
        (``vouch.heartbeat.lineage``). A proof that holds for the caller, or for any DID
        in its delegation chain, refuses the call on every tier.
      equivocation_keys: ``{DID: key}`` for chain members whose key is not in
        their DID.
      require_post_quantum: A ``state`` needs both proofs. False checks the
        Ed25519 proof alone, for an authority on an older version.
    """

    last_seen_epoch: Optional[int] = None
    current_status: Optional[str] = None
    live_cosign_ok: Optional[bool] = None
    state: Optional[Any] = None
    trusted_authorities: Optional[Any] = None
    live_pass_epoch: Optional[Any] = None
    equivocations: Optional[Any] = None
    equivocation_keys: Optional[Dict[str, Any]] = None
    require_post_quantum: bool = True


#: ``(verified issuer, live pass or None) -> AuthorityFacts``.
AuthoritySource = Callable[[str, Optional[Any]], AuthorityFacts]

Refusal = Optional[Tuple[Any, ...]]


def freshness_refusal(
    *,
    tier_name: str,
    tier: Any,
    live_pass: Any,
    issuer: str,
    issuer_key: Any,
    passport: Any = None,
    vitals_keys: Dict[str, Any],
    quorum: int,
    revoked_list: Optional[str] = None,
    authority_source: Optional[AuthoritySource],
    clock: Callable[[], datetime],
    clock_skew: int,
    job: Optional[Dict[str, Any]] = None,
    session_proof: Any = None,
    call_credential: Any = None,
    require_post_quantum: bool = True,
) -> Refusal:
    """None when the tier's checks pass, else ``(reason, note)``. ``clock``
    gives the time: read for the live pass, and again for what the
    authority source answers. ``job`` is what ``job.passContext`` says for a
    call under a card counted at a vitals service: then the live pass must be
    that card's job pass, and ``session_proof`` a proof of ``call_credential``
    by the session key it names. ``require_post_quantum`` asks for both
    signatures of the pass and of the session proof. The ML-DSA key of a vitals
    service is in ``vitals_keys``, beside its Ed25519 key."""
    refusal = _session_refusal(
        tier=tier,
        live_pass=live_pass,
        issuer=issuer,
        issuer_key=issuer_key,
        vitals_keys=vitals_keys,
        quorum=quorum,
        revoked_list=revoked_list,
        now=clock(),
        clock_skew=clock_skew,
        job=job,
        session_proof=session_proof,
        call_credential=call_credential,
        require_post_quantum=require_post_quantum,
    )
    if refusal is not None:
        return refusal
    if authority_source is None:
        return None
    return _authority_refusal(
        tier_name=tier_name,
        tier=tier,
        live_pass=live_pass,
        issuer=issuer,
        issuer_key=issuer_key,
        passport=passport,
        source=authority_source,
        revoked_list=revoked_list,
        clock=clock,
        clock_skew=clock_skew,
    )


#: The consequence tier number a freshness tier's seal check reports
#: (Section 11.9: high is 3, critical is 4).
_SEAL_TIER = {"routine": 0, "sensitive": 3, "critical": 4}

#: "No pulse boundary known": every seal is after it, so only the receipt and
#: the tier's ``intentSealMaxAge`` decide.
_NO_PULSE = "1970-01-01T00:00:00Z"


def intent_refusal(
    *,
    tier_name: str,
    tier: Any,
    credential: Dict[str, Any],
    escrow_key: Any,
    last_pulse: Optional[str],
    now: datetime,
    clock_skew: int,
    pins: Mapping[str, Any],
    revoked_list: Optional[str],
    require_post_quantum: bool = True,
) -> Refusal:
    """The intent seal check, for a tier whose policy sets
    ``intentSealMaxAge``: None when the seal is fresh enough, else
    ``("intent not fresh", reason)`` with the core's intent recheck reason
    (``intent_seal_missing``, ``intent_seal_stale``, ``intent_seal_expired``,
    ``escrow_receipt_invalid`` and the others of Section 11.9). The seal time
    is the escrow receipt's ``depositedAt``, verified under ``escrow_key``;
    without that key no receipt verifies, so the call is refused. So is every
    call when the escrow is on this server's ``revoked_list``, by the did:key
    of that key, by the DID its receipt names, or by a DID the policy ``pins``
    the key for (``escrow_revoked``). The receipt follows the policy's
    post-quantum rule (``require_post_quantum``); the escrow's ML-DSA key is
    the one a pin of its Ed25519 key names."""
    max_age = getattr(tier, "intent_seal_max_age", None)
    if max_age is None:
        return None
    from vouch.heartbeat.intent import FreshnessRequirement, verify_intent_freshness

    requirement = FreshnessRequirement(require_fresh_seal=True, max_age_seconds=int(max_age))
    try:
        reason = verify_intent_freshness(
            credential,
            _SEAL_TIER.get(tier_name, 4),
            last_pulse or _NO_PULSE,
            requirement,
            # No key verifies nothing: the core refuses every receipt.
            escrow_public_key=escrow_key if escrow_key is not None else b"",
            escrow_mldsa_public_key=_pinned_mldsa(escrow_key, pins),
            require_post_quantum=require_post_quantum,
            now=now,
            clock_skew_seconds=clock_skew,
        )
        if reason is None and escrow_revoked(credential, escrow_key, pins, revoked_list):
            reason = "escrow_revoked"
    except Exception as exc:  # noqa: BLE001 - a seal that cannot be checked is not fresh
        return REASON_INTENT, f"intent_recheck_error:{type(exc).__name__}"
    return None if reason is None else (REASON_INTENT, _note(reason))


def escrow_revoked(
    credential: Dict[str, Any], key: Any, pins: Mapping[str, Any], revoked_list: Optional[str]
) -> bool:
    """Whether the list names the escrow whose ``key`` the credential's
    receipt was checked with, by any name this server knows it by."""
    from vouch.heartbeat.intent import _jblock
    from vouch.policy._revoked import refused_by

    if revoked_list is None:
        return False
    text = (_key_text(key) or "").replace("did:key:", "")
    named = [did for did, pin in pins.items() if pin.ed25519 == text]
    who: List[Dict[str, Any]] = [{"issuer": did} for did in (f"did:key:{text}", *named)]
    receipt = _jblock(credential).get("escrowReceipt")
    if isinstance(receipt, dict):
        who.append(receipt)
    return refused_by(revoked_list, *who) is not None


def _pinned_mldsa(key: Any, pins: Mapping[str, Any]) -> Optional[str]:
    """The ML-DSA Multikey a pin of this Ed25519 key names, if one does."""
    text = (_key_text(key) or "").replace("did:key:", "")
    if not text:
        return None
    for pin in pins.values():
        if pin.ed25519 == text and pin.mldsa:
            return pin.mldsa
    return None


def _key_text(key: Any) -> Optional[str]:
    """A key as the core reads it: a did:key DID as it is, else Multikey
    text; None for no key."""
    if key is None:
        return None
    if isinstance(key, str) and key.startswith("did:key:"):
        return key
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.crypto.multikey import encode_ed25519_public
    from vouch.verifier import _coerce_any_public_key

    coerced = _coerce_any_public_key(key)
    return None if coerced is None else encode_ed25519_public(raw_public_key(coerced))


def _refusal(answer: Dict[str, Any]) -> Refusal:
    """The core's refusal: ``(reason, note)``, or ``(reason, note, detail)``
    when the core gives the caller a detail (a live pass that is missing,
    expired, not yet valid, for someone else, or did not verify)."""
    found = answer.get("refusal")
    if found is None:
        return None
    if found.get("detail"):
        return found["reason"], found["note"], found["detail"]
    return found["reason"], found["note"]


#: The core's detail for a live pass that did not verify (live_pass_detail).
DETAIL_PASS_FAILED = "the live pass did not verify"


def _session_refusal(
    *,
    tier: Any,
    live_pass: Any,
    issuer: str,
    issuer_key: Any,
    vitals_keys: Dict[str, Any],
    quorum: int,
    revoked_list: Optional[str],
    now: datetime,
    clock_skew: int,
    job: Optional[Dict[str, Any]] = None,
    session_proof: Any = None,
    call_credential: Any = None,
    require_post_quantum: bool = True,
) -> Refusal:
    """The session check, in the core: no live pass where the tier requires one
    is "no live session"; a live pass counts only when enough trusted
    vitals services that this server did not revoke itself signed it (one, or
    ``quorum`` of them), it is inside its
    window, it is not self-issued, and it names the verified issuer as its
    subject; its decayed trust must reach the tier's threshold ("trust below
    threshold"). Under a card counted at a vitals service the pass must be
    that card's job pass, with a session proof of the call (the job reasons,
    such as "no job pass")."""
    from vouch._corecall import call
    from vouch.heartbeat.live_pass import _vitals_pin
    from vouch.verifier import _micro

    request = {
        "requireSession": bool(tier.require_session),
        "trustThreshold": tier.trust_threshold,
        "livePass": list(live_pass) if isinstance(live_pass, tuple) else live_pass,
        "issuer": issuer,
        "issuerKey": _key_text(issuer_key),
        "vitals": {did: _vitals_pin(key) for did, key in vitals_keys.items()},
        "requirePostQuantum": require_post_quantum,
        "quorum": quorum,
        "revokedList": revoked_list,
        "now": _micro(now),
        "clockSkewSeconds": clock_skew,
    }
    if job is not None:
        request["job"] = job
        request["sessionProof"] = session_proof
        request["call"] = call_credential
    try:
        return _refusal(call("guard_session_refusal", request))
    except Exception as exc:  # noqa: BLE001 - an unreadable live_pass is no session
        return REASON_NO_SESSION, f"live_pass_malformed:{type(exc).__name__}", DETAIL_PASS_FAILED


def _authority_refusal(
    *,
    tier_name: str,
    tier: Any,
    live_pass: Any,
    issuer: str,
    issuer_key: Any,
    passport: Any,
    source: AuthoritySource,
    revoked_list: Optional[str],
    clock: Callable[[], datetime],
    clock_skew: int,
) -> Refusal:
    """The authority check: the host's authority source answers, the core
    decides. In the core: an equivocation proof that holds for the caller or
    any DID in its delegation chain refuses on every tier; an attached
    AuthorityState must verify under a trusted authority that this server did
    not revoke itself, name the caller and match the live pass's
    ``authorityStateDigest``; then the tier's rule (epoch not behind the last
    seen one, a live co-sign where required)."""
    from vouch._corecall import call, message
    from vouch.verifier import _micro

    one = live_pass[0] if isinstance(live_pass, (list, tuple)) and live_pass else live_pass
    try:
        facts = source(issuer, one)
    except Exception as exc:  # noqa: BLE001 - an authority that cannot answer is not fresh
        return REASON_AUTHORITY, type(exc).__name__
    if not isinstance(facts, AuthorityFacts):
        return REASON_AUTHORITY, "the authority source gave no answer"
    rule = tier.authority_rule()
    chain = [
        {"issuer": getattr(link, "issuer", None), "subject": getattr(link, "subject", None)}
        for link in getattr(passport, "delegation_chain", None) or []
    ]
    try:
        request = {
            "tier": tier_name,
            "enforceEpoch": bool(rule.enforce_epoch),
            "requireLiveCosign": bool(rule.require_live_cosign),
            "livePass": one,
            "issuer": issuer,
            "issuerKey": _key_text(issuer_key),
            "chain": chain,
            "facts": {
                "lastSeenEpoch": facts.last_seen_epoch,
                "currentStatus": facts.current_status,
                "liveCosignOk": facts.live_cosign_ok,
                "state": _state_value(facts.state),
                "trustedAuthorities": _authorities(facts.trusted_authorities),
                "requirePostQuantum": facts.require_post_quantum,
                "livePassEpoch": facts.live_pass_epoch,
                "equivocations": facts.equivocations,
                "equivocationKeys": {
                    did: text
                    for did, text in (
                        (did, _key_text(key))
                        for did, key in (facts.equivocation_keys or {}).items()
                    )
                    if text is not None
                },
            },
            "revokedList": revoked_list,
            "now": _micro(clock()),
            "clockSkewSeconds": clock_skew,
        }
        return _refusal(call("guard_authority_refusal", request))
    except Exception as exc:  # noqa: BLE001 - an authority that cannot be read is not fresh
        return REASON_AUTHORITY, _note(message(exc))


def _state_value(state: Any) -> Any:
    """The attached AuthorityState as the core reads it: an object, or its
    JSON text (read there, a key named twice refused). Bytes that are not
    UTF-8 are still an attached state: they go on as empty text, which never
    parses, so the core refuses them as it refuses any unreadable state."""
    if isinstance(state, (bytes, bytearray)):
        try:
            return bytes(state).decode("utf-8")
        except UnicodeDecodeError:
            return ""
    return state


def _authorities(trusted: Any) -> Any:
    """The trusted authorities as ``{DID: keys}``, read with
    `trusted_authority_pins` (the host's configuration parsing)."""
    if trusted is None:
        return None
    from vouch.status.authority import trusted_authority_pins

    return {did: keys.to_pin() for did, keys in trusted_authority_pins(trusted).items()}


def _note(text: Any) -> str:
    value = str(text)
    return value if len(value) <= 120 else value[:117] + "..."
