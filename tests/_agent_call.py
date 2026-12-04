"""The agent-call checks of the retired ``trust_check.verify_agent_call``, run
through the guard engine.

The old function took its settings per call; the engine takes them from a
policy. ``agent_call`` builds the policy (and the authority facts) those
settings describe, checks the credential against the call it names, and
reports the outcome in the old reason codes the engine still writes to its
decision log (``Decision.note``), so the adversarial tests keep their exact
expectations.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from vouch.guard import AuthorityFacts, Call, Guard
from vouch.replay import MemoryNonceTracker
from vouch.policy import Policy

_FAILED = {
    "credential did not verify": "credential_invalid",
    "untrusted issuer": "no_public_key",
    "credential already used": "credential_already_used",
}


@dataclass
class Verdict:
    ok: bool
    reasons: List[str] = field(default_factory=list)
    passport: Any = None
    decision: Any = None
    had_voucher: bool = True

    @property
    def identity_ok(self) -> bool:
        return self.ok or (self.decision is not None and self.decision.reason not in _FAILED)

    @property
    def voucher_ok(self) -> Optional[bool]:
        if self.decision is None or self.decision.allowed:
            return True if self.had_voucher else None
        return self.decision.reason != "no live session"

    @property
    def trust_ok(self) -> Optional[bool]:
        return self.decision is not None and self.decision.reason != "trust below threshold"

    @property
    def revoked(self) -> bool:
        return self.decision is not None and self.decision.reason == "credential revoked"

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "reasons": list(self.reasons)}

    @property
    def authority_ok(self) -> bool:
        return self.decision is not None and self.decision.reason != "authority not fresh"

    @property
    def authority_reason(self) -> Optional[str]:
        if self.decision is not None and self.decision.reason == "authority not fresh":
            return self.decision.note
        return None


def _multikey(key: Any) -> Optional[str]:
    """A public key given any old way, as an Ed25519 Multikey."""
    if key is None:
        return None
    if isinstance(key, str) and key.startswith("did:key:"):
        return key[len("did:key:") :]
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.crypto.multikey import encode_ed25519_public
    from vouch.verifier import _coerce_any_public_key

    coerced = _coerce_any_public_key(key)
    return None if coerced is None else encode_ed25519_public(raw_public_key(coerced))


def _issuers_of(voucher: Any) -> List[str]:
    one = voucher[0] if isinstance(voucher, (list, tuple)) and voucher else voucher
    issuer = one.get("issuer") if isinstance(one, dict) else None
    items = issuer if isinstance(issuer, list) else [issuer]
    out = []
    for item in items:
        if isinstance(item, dict):
            item = item.get("id")
        if isinstance(item, str):
            out.append(item)
    return out


def agent_call(
    credential: Any,
    *,
    public_key: Any = None,
    session_voucher: Any = None,
    voucher_public_key: Any = None,
    trust_threshold: Optional[float] = None,
    at_time: Any = None,
    clock_skew_seconds: int = 30,
    consequence: str = "routine",
    last_seen_authority_epoch: Any = None,
    voucher_authority_epoch: Any = None,
    current_authority_status: Optional[str] = None,
    live_cosign_ok: Optional[bool] = None,
    check_status: bool = True,
    trusted_roots: Any = None,
    allow_did_resolution: bool = True,
    expected_validators: Any = None,
    voucher_threshold: Optional[int] = None,
    authority_state: Any = None,
    trusted_authorities: Any = None,
    equivocations: Any = None,
    equivocation_keys: Optional[Dict[str, Any]] = None,
    replay_store: Any = None,
    status_fetch: Any = None,
    revoked: bool = False,
    revocation: Any = None,
    _async: bool = False,
) -> Any:
    def early(verdict: Verdict) -> Any:
        if not _async:
            return verdict

        async def later() -> Verdict:
            return verdict

        return later()

    parsed = json.loads(credential) if isinstance(credential, str) else credential
    if not isinstance(parsed, dict):
        return early(Verdict(False, ["credential_invalid"]))
    issuer = parsed.get("issuer")
    issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
    intent = (parsed.get("credentialSubject") or {}).get("intent") or {}

    trust: Dict[str, Any] = {"keys": {}}
    caller_key = _multikey(public_key)
    if isinstance(issuer, str) and issuer.startswith("did:") and caller_key is not None:
        trust["keys"][issuer] = caller_key
    elif isinstance(issuer, str) and issuer.startswith("did:key:"):
        trust["issuers"] = [issuer]
    if trusted_roots:
        trust["roots"] = (
            list(trusted_roots) if not isinstance(trusted_roots, str) else [trusted_roots]
        )

    validators: List[str] = []
    quorum = 1
    if voucher_threshold is not None and expected_validators is None:
        raise ValueError("voucher_threshold needs expected_validators")
    if expected_validators is not None:
        if isinstance(expected_validators, dict):
            for did, key in expected_validators.items():
                validators.append(did)
                trust["keys"][did] = _multikey(key)
        else:
            validators.extend(expected_validators)
        quorum = voucher_threshold if voucher_threshold is not None else len(validators)
        if (
            not isinstance(quorum, int)
            or isinstance(quorum, bool)
            or not 1 <= quorum <= len(validators)
        ):
            raise ValueError(f"threshold must be a whole number from 1 to {len(validators)}")
    elif voucher_public_key is not None:
        if isinstance(voucher_public_key, str) and voucher_public_key.startswith("did:key:"):
            validators.append(voucher_public_key)
        else:
            named = _issuers_of(session_voucher) or ["did:web:validator.invalid"]
            validators.append(named[0])
            trust["keys"][named[0]] = _multikey(voucher_public_key)

    asked = any(
        x is not None
        for x in (voucher_public_key, expected_validators, voucher_threshold, trust_threshold)
    )
    if asked and not validators:
        from vouch.keys import generate_identity

        validators.append(generate_identity().did)  # nobody's voucher counts
    tier: Dict[str, Any] = {"requireSession": asked}
    if trust_threshold is not None:
        tier["trustThreshold"] = trust_threshold
    if not trust["keys"]:
        del trust["keys"]
    if not any(trust.get(k) for k in ("issuers", "keys", "roots")):
        reason = (
            "revocation_unavailable"
            if revocation is not None and issuer is None
            else "no_public_key"
        )
        return early(Verdict(False, [reason]))
    document = {
        "version": 1,
        "target": intent.get("target") if isinstance(intent.get("target"), str) else "-",
        "trust": trust,
        "credential": {"maxLifetime": "12h", "clockSkew": f"{clock_skew_seconds}s"},
        "checks": {"revocation": check_status, "chain": "optional"},
        "network": {"didResolution": allow_did_resolution},
        "freshness": {
            "tiers": {
                consequence
                if consequence in ("routine", "sensitive", "critical")
                else "critical": tier
            }
        },
        "heartbeat": {"trustedValidators": validators, "quorum": max(1, quorum)}
        if validators
        else {},
        "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
    }
    if not validators:
        del document["heartbeat"]
    policy = Policy.from_dict(document, env={})

    def source(_issuer: str, _voucher: Any) -> AuthorityFacts:
        return AuthorityFacts(
            last_seen_epoch=last_seen_authority_epoch,
            current_status=current_authority_status,
            live_cosign_ok=live_cosign_ok,
            state=authority_state,
            trusted_authorities=trusted_authorities,
            voucher_epoch=voucher_authority_epoch,
            equivocations=equivocations,
            equivocation_keys=equivocation_keys,
        )

    store = replay_store if replay_store not in (None, False, True) else MemoryNonceTracker()
    if not callable(getattr(store, "check_and_mark_sync", None)):

        class _Unusable:
            def check_and_mark_sync(self, *a: Any, **k: Any) -> bool:
                raise TypeError("not a replay store")

        store = _Unusable()
    registry = revocation
    if revoked:

        class _Revoked:
            def is_revoked(self, did: str) -> bool:
                return did == issuer

        registry = _Revoked()
    guard = Guard(
        policy,
        replay_store=store,
        authority_source=source,
        status_fetch=status_fetch,
        clock=(lambda: at_time) if at_time is not None else None,
        revocation_registry=registry,
    )
    call = Call(
        intent.get("action") if isinstance(intent.get("action"), str) else "-",
        intent.get("resource") if isinstance(intent.get("resource"), str) else "",
        tier=consequence,
        session_voucher=session_voucher,
    )
    if _async:

        async def later() -> Verdict:
            return _verdict(await guard.acheck(parsed, call), session_voucher)

        return later()
    return _verdict(guard.check(parsed, call), session_voucher)


def _verdict(decision: Any, session_voucher: Any) -> Verdict:
    if decision.allowed:
        return Verdict(True, [], decision.passport, decision, session_voucher is not None)
    reasons = [decision.note or _FAILED.get(decision.reason, decision.reason)]
    if decision.reason in _FAILED and not decision.note:
        reasons = [_FAILED[decision.reason]]
    if decision.detail == "replay store unavailable":
        reasons = ["replay_store_unavailable"]
    return Verdict(False, reasons, decision.passport, decision, session_voucher is not None)


def agent_call_async(credential: Any, **kwargs: Any) -> Any:
    """:func:`agent_call` on the guard's worker pool (a coroutine)."""
    return agent_call(credential, _async=True, **kwargs)
