"""Bridge verified AAT -02 JWS chains into Vouch Protocol job cards and shared counters.

IETF ``draft-niyikiza-oauth-attenuating-agent-tokens-02`` explicitly leaves two
controls to companion mechanisms:

1. **Shared runtime budgets across derived leaves** (Section 9.1.2: excessive
   use within authorized argument bounds; also explored in ``tenuo#1284``).
2. **Lineage-scoped cascading revocation** (Section 9.8: stopping a root and
   every derived leaf without waiting for token ``exp``).

This module composes :mod:`integrations.aat.aat_jws` with Vouch Protocol's
job card engine (:mod:`vouch.job`) and :class:`vouch.Guard`:

- Every incoming invocation is first verified against the full AAT -02 Section 8
  algorithm (signature chain, monotonicity, closed-world arguments, PoP).
- When AAT -02 permits, the bridge binds the invocation to a Vouch Protocol job
  card pinned to that exact AAT root token's signing-input hash, enforcing one
  shared call / distinct-value / total-amount counter across all parallel AAT
  leaf workers and immediate cascading stop via :func:`vouch.job.sign_stop`.
- Failed AAT checks spend zero Vouch Protocol job slots, and refused Vouch
  Protocol job-card checks (such as ``job_full``, ``job_ask``, or
  ``job_stopped``) burn zero PoP replay entries, keeping both layers atomic
  under one lock.
- Allowed invocations can also emit a signed Vouch Protocol credential carrying
  a digest-only ``authorizedBy`` link (:mod:`integrations.aat.credential_link`).
"""

from __future__ import annotations

import dataclasses
import json
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Mapping, MutableSet, Optional, Sequence, Tuple

from vouch import AgentIdentity, Call, Guard
from vouch._operator_grant import NO_GRANT
from vouch.delegation.grants import grant_chain
from vouch.job import FileJobStore, JobStore, MemoryJobStore, sign_stop
from vouch.job._rules import (
    MLDSA44_SUITE,
    call_resource,
    issue,
    new_ids,
    now_text,
    owner_mldsa,
    rule,
)
from vouch.policy import Rules

from .aat_jws import (
    AatJwsResult,
    PopReplayStore,
    TrustAnchor,
    VerificationParams,
    VerificationPolicy,
    _require_int,
    jwk_thumbprint,
    verify_presentation,
    verify_root_token,
)
from .credential_link import _parse_rfc3339, _require_aware_utc, sign_with_aat_link

__all__ = [
    "BridgeDecision",
    "AatVouchBridge",
]


@dataclasses.dataclass(frozen=True)
class BridgeDecision:
    """Combined outcome of AAT -02 verification and Vouch Protocol job-card gating."""

    allowed: bool
    tool: str
    refused_by: Optional[str] = None  # "aat" | "vouch" | None
    code: str = "ok"
    reason: Optional[str] = None
    aat_result: Optional[AatJwsResult] = None
    vouch_credential: Optional[Dict[str, Any]] = None
    request_n: Optional[int] = None

    def __bool__(self) -> bool:
        return self.allowed


def _owner_keys_dict(owner: Any) -> Dict[str, str]:
    import base64

    signer = getattr(owner, "signer", None) or getattr(owner, "_signer", owner)
    key = getattr(signer, "_raw_priv", None)
    if key is None:
        raise ValueError("owner identity holds no Ed25519 key it can sign with")
    keys = {"seed": key.private_bytes_raw().hex()}
    if owner_mldsa(signer) is not None:
        keys["mldsaSecretKey"] = base64.b64encode(signer._mldsa_secret).decode("ascii")
    return keys


class AatVouchBridge:
    """Enforce AAT -02 attenuation plus Vouch Protocol shared job limits and instant stop.

    Pins one Vouch Protocol job card to one specific AAT -02 root token
    (by ``root.iss``, ``root.jti``, and ``root.signing_input_hash``). Any number
    of parallel workers holding distinct derived AAT -02 leaf tokens under that
    root share the same Vouch Protocol :class:`JobStore` counters and stop
    switch.
    """

    def __init__(
        self,
        *,
        trust_anchors: Sequence[TrustAnchor],
        expected_root_iss: str,
        expected_root_jti: str,
        expected_root_hash: str,
        job_body: Mapping[str, Any],
        target: str = "aat-bridge",
        store: Optional[JobStore] = None,
        owner: Optional[AgentIdentity] = None,
        params: Optional[VerificationParams] = None,
        policy: Optional[VerificationPolicy] = None,
        replay_store: Optional[MutableSet[str]] = None,
        clock: Optional[Callable[[], datetime]] = None,
        issued_at: Optional[datetime] = None,
        audit: bool = False,
    ) -> None:
        if not trust_anchors:
            raise ValueError("at least one TrustAnchor is required")
        if not expected_root_iss or not expected_root_jti or not expected_root_hash:
            raise ValueError("expected root iss, jti, and signing-input hash are required")

        self.trust_anchors = tuple(trust_anchors)
        self.expected_root_iss = expected_root_iss
        self.expected_root_jti = expected_root_jti
        self.expected_root_hash = expected_root_hash
        self.target = target
        self.params = params or VerificationParams()
        # PoP replay protection is on unless the policy turns it off.
        self.policy = policy or VerificationPolicy()
        self._replay_store: MutableSet[str] = (
            replay_store if replay_store is not None else PopReplayStore()
        )
        self._lock = threading.Lock()
        self._base_clock: Callable[[], datetime] = (
            clock if clock is not None else lambda: datetime.now(timezone.utc)
        )
        # Per-call override used strictly inside self._lock so Guard, job store,
        # delegation, and linked credentials all observe one consistent timestamp.
        self._locked_now: Optional[datetime] = None

        self.owner = owner if owner is not None else AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.store: JobStore = store if store is not None else MemoryJobStore()

        if issued_at is not None:
            start_dt = _require_aware_utc(issued_at, "issued_at").replace(microsecond=0)
        else:
            start_dt = _require_aware_utc(self._base_clock(), "clock()").replace(microsecond=0)
        owner_signer = self.owner.signer
        mldsa = owner_mldsa(owner_signer)
        issued = issue(
            dict(job_body),
            card_id=new_ids()["cardId"],
            store_id=self.store.store_id,
            now=now_text(start_dt),
            owner_did=owner_signer.get_did(),
            agent_did=self.lead.did,
            target=self.target,
            mldsa_public_key=mldsa,
        )
        suites = None if mldsa is None else [MLDSA44_SUITE]
        made = NO_GRANT.grant(
            owner_signer,
            issued["intent"],
            valid_seconds=issued["validSeconds"],
            valid_from=start_dt,
            suites=suites,
        )
        self.card: Dict[str, Any] = made if isinstance(made, dict) else made[-1]
        self.card_id: str = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        self._card_valid_from_dt = _parse_rfc3339(self.card["validFrom"])
        self._card_valid_from_epoch = self._card_valid_from_dt.timestamp()
        self._card_valid_until_epoch = _parse_rfc3339(self.card["validUntil"]).timestamp()

        if isinstance(self.store, FileJobStore) and hasattr(self.store, "keep_card"):
            self.store.keep_card(self.card)

        self._card_actions = tuple(
            sorted(
                {
                    line["action"]
                    for line in self.card["credentialSubject"]["intent"]["policy"]["job"]["lines"]
                    if "action" in line
                }
            )
        )
        # The guard checks the owner's card with both of the owner's public keys.
        owner_keys = {"ed25519": owner_signer.get_public_key_multikey()}
        if mldsa is not None:
            owner_keys["mldsa"] = owner_signer.public_key_mldsa_multikey()
        rules = Rules(
            target=self.target,
            trust={"roots": [self.owner.did], "keys": {self.owner.did: owner_keys}},
        )
        for action in self._card_actions:
            rules = rules.allow(action, resource=f"job:{self.card_id}/*")
        self.guard = Guard(
            rules,
            job_store=self.store,
            clock=self._active_now_dt,
            audit=audit,
        )

        # (helper, grant_chain, grant_from_epoch, grant_until_epoch) keyed by AAT leaf JWK thumbprint.
        self._worker_identities: Dict[str, Tuple[AgentIdentity, Any, float, float]] = {}

    @classmethod
    def from_root_token(
        cls,
        root_compact: str,
        *,
        trust_anchors: Sequence[TrustAnchor],
        job_body: Mapping[str, Any],
        target: str = "aat-bridge",
        store: Optional[JobStore] = None,
        owner: Optional[AgentIdentity] = None,
        params: Optional[VerificationParams] = None,
        policy: Optional[VerificationPolicy] = None,
        replay_store: Optional[MutableSet[str]] = None,
        clock: Optional[Callable[[], datetime]] = None,
        now: Optional[int] = None,
        audit: bool = False,
    ) -> "AatVouchBridge":
        """Verify ``root_compact`` against ``trust_anchors`` and pin a new bridge to it."""
        if now is not None:
            verify_at = _require_int("now", now)
            issued_at_dt: Optional[datetime] = (
                datetime.fromtimestamp(verify_at, tz=timezone.utc) if clock is None else None
            )
        elif clock is not None:
            clock_dt = _require_aware_utc(clock(), "clock()").replace(microsecond=0)
            verify_at = int(clock_dt.timestamp())
            issued_at_dt = clock_dt
        else:
            verify_at = int(time.time())
            issued_at_dt = datetime.fromtimestamp(verify_at, tz=timezone.utc)

        verified_root = verify_root_token(
            root_compact,
            trust_anchors=trust_anchors,
            now=verify_at,
            params=params,
        )
        return cls(
            trust_anchors=trust_anchors,
            expected_root_iss=verified_root.iss,
            expected_root_jti=verified_root.jti,
            expected_root_hash=verified_root.signing_input_hash,
            job_body=job_body,
            target=target,
            store=store,
            owner=owner,
            params=params,
            policy=policy,
            replay_store=replay_store,
            clock=clock,
            issued_at=issued_at_dt,
            audit=audit,
        )

    def _active_now_dt(self) -> datetime:
        if self._locked_now is not None:
            return self._locked_now
        return _require_aware_utc(self._base_clock(), "clock()").replace(microsecond=0)

    def _replay_refusal(
        self, pop_jti: str, pop_iat: int, moment: int, holder: str, tree: str
    ) -> Optional[str]:
        """Why this PoP must be refused as a replay (step 7i), or None."""
        store = self._replay_store
        if isinstance(store, PopReplayStore):
            return store.check(pop_jti, pop_iat, moment, self.params.pop_window, holder, tree)
        if pop_jti in store:
            return f"replayed PoP jti: {pop_jti!r}"
        return None

    def _worker_for_leaf(
        self,
        leaf_jwk: Mapping[str, Any],
        moment_dt: datetime,
    ) -> Tuple[AgentIdentity, Any]:
        """Return a Vouch Protocol delegate identity & live grant chain for one AAT leaf."""
        thumb = jwk_thumbprint(leaf_jwk)
        moment_epoch = moment_dt.timestamp()
        cached = self._worker_identities.get(thumb)
        if cached is not None and cached[2] <= moment_epoch < cached[3] - 5:
            return cached[0], cached[1]

        helper = cached[0] if cached is not None else AgentIdentity(persist=False)
        card_lifetime = max(1, int(self._card_valid_until_epoch - self._card_valid_from_epoch))
        # Delegate through Signer.sign directly covering the full job card window
        # [card.validFrom, card.validUntil] so both long-lived jobs (>300s) and
        # out-of-order timestamps / small backward clock jitter stay valid.
        child_intent: Dict[str, Any] = {
            "action": list(self._card_actions),
            "target": self.target,
            "resource": f"job:{self.card_id}",
            "delegatee": helper.did,
        }
        child_grant = self.lead.signer.sign(
            intent=child_intent,
            parent_credential=[self.card],
            valid_seconds=card_lifetime,
            # A worker is made while the job runs, so nobody can pin its ML-DSA
            # key: under the owner's card it signs with Ed25519 alone, as
            # AgentIdentity.helper() and sign_call() do.
            post_quantum=False,
            valid_from=self._card_valid_from_dt,
        )
        chain = grant_chain([self.card], child_grant)
        grant_from_epoch = _parse_rfc3339(child_grant["validFrom"]).timestamp()
        grant_until_epoch = _parse_rfc3339(child_grant["validUntil"]).timestamp()
        self._worker_identities[thumb] = (helper, chain, grant_from_epoch, grant_until_epoch)
        return helper, chain

    def stop(self, *, now: Optional[int] = None) -> Dict[str, Any]:
        """Sign and apply an owner stop immediately halting all AAT workers under this root."""
        signed_stop = sign_stop(self.owner, self.card)
        with self._lock:
            at_dt = (
                datetime.fromtimestamp(_require_int("now", now), tz=timezone.utc)
                if now is not None
                else _require_aware_utc(self._base_clock(), "clock()").replace(microsecond=0)
            )
            self.store.stop(stop=signed_stop, card=self.card, now=now_text(at_dt))
        return signed_stop

    def approve(
        self,
        request_n: int,
        *,
        seconds: Optional[int] = None,
        now: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Approve one waiting ask-first request (``job_ask``) by request number."""
        req_num = _require_int("request_n", request_n)
        with self._lock:
            at_dt = (
                datetime.fromtimestamp(_require_int("now", now), tz=timezone.utc)
                if now is not None
                else _require_aware_utc(self._base_clock(), "clock()").replace(microsecond=0)
            )
            at_iso = now_text(at_dt)
            request = next(
                (r for r in self.store.read().get("requests", []) if r.get("n") == req_num),
                None,
            )
            if request is None:
                raise ValueError(f"there is no request {req_num}")
            extra: Dict[str, Any] = (
                {} if seconds is None else {"seconds": _require_int("seconds", seconds)}
            )
            approval = rule(
                "approval.build",
                card=dict(self.card),
                request=dict(request),
                now=at_iso,
                **_owner_keys_dict(self.owner),
                **extra,
            )["approval"]
            self.store.approve(req_num, approval, self.card, now=at_iso)
            return approval

    def _find_matching_request_n(
        self,
        *,
        tool: str,
        vouch_call_res: str,
        caller_did: str,
    ) -> Optional[int]:
        """Find the exact open request number matching this call's canonical callDigest."""
        expected_digest = rule(
            "job.callDigest",
            action=tool,
            target=self.target,
            resource=vouch_call_res,
        )["callDigest"]
        reqs = self.store.read().get("requests", [])
        for req in reversed(reqs):
            if (
                not req.get("used", False)
                and req.get("cardId") == self.card_id
                and req.get("action") == tool
                and req.get("caller") == caller_did
                and req.get("callDigest") == expected_digest
            ):
                return int(req["n"])
        return None

    def authorize(
        self,
        chain_compact: Sequence[str],
        pop_compact: str,
        *,
        tool: str,
        args_json: Optional[str] = None,
        args: Optional[Mapping[str, Any]] = None,
        now: Optional[int] = None,
        issue_vouch_credential: bool = False,
    ) -> BridgeDecision:
        """Verify AAT -02 presentation and enforce Vouch Protocol shared job limits atomically."""
        if args_json is not None and args is not None:
            raise ValueError("pass either args_json or args, not both")

        if now is not None:
            moment = _require_int("now", now)
        else:
            moment = int(_require_aware_utc(self._base_clock(), "clock()").timestamp())
        # Normalize to whole seconds so AAT integer exp (Step 4i: exp > moment)
        # and Vouch Protocol credential lifetimes always agree on >= 1 remaining second.
        moment_dt = datetime.fromtimestamp(moment, tz=timezone.utc)

        # Run steps 1..7h of AAT -02 without mutating replay_store yet so a Vouch
        # Protocol job-card refusal does not burn a PoP jti, while still checking
        # for replay before spending any Vouch Protocol job slot.
        pre_policy = dataclasses.replace(self.policy, track_pop_jti=False)
        aat_res = verify_presentation(
            chain_compact,
            pop_compact,
            trust_anchors=self.trust_anchors,
            tool=tool,
            args_json=args_json,
            args=args,
            now=moment,
            params=self.params,
            policy=pre_policy,
        )
        if not aat_res.allowed or aat_res.root is None or aat_res.leaf is None:
            return BridgeDecision(
                allowed=False,
                tool=tool,
                refused_by="aat",
                code=f"aat_step_{aat_res.step or 'denied'}",
                reason=aat_res.reason,
                aat_result=aat_res,
            )

        # Pin strictly to this bridge's AAT root token instance.
        if (
            aat_res.root.iss != self.expected_root_iss
            or aat_res.root.jti != self.expected_root_jti
            or aat_res.root.signing_input_hash != self.expected_root_hash
        ):
            return BridgeDecision(
                allowed=False,
                tool=tool,
                refused_by="vouch",
                code="aat_root_mismatch",
                reason="AAT root token does not match the root pinned to this job card",
                aat_result=aat_res,
            )

        pop_jti = (
            str(aat_res.pop_claims["jti"])
            if isinstance(aat_res.pop_claims, Mapping) and "jti" in aat_res.pop_claims
            else ""
        )
        pop_iat_value = (
            aat_res.pop_claims.get("iat") if isinstance(aat_res.pop_claims, Mapping) else None
        )
        holder = jwk_thumbprint(aat_res.leaf.cnf_jwk)
        tree = PopReplayStore.tree_of(aat_res.root.iss, aat_res.root.jti)
        pop_iat = (
            pop_iat_value
            if isinstance(pop_iat_value, int) and not isinstance(pop_iat_value, bool)
            else moment
        )

        if args_json is not None:
            plain_args = json.loads(args_json)
        elif args is not None:
            plain_args = dict(args)
        else:
            plain_args = {}

        with self._lock:
            self._locked_now = moment_dt
            try:
                # Step 7i replay check BEFORE spending a Vouch Protocol job slot.
                refused = (
                    self._replay_refusal(pop_jti, pop_iat, moment, holder, tree)
                    if self.policy.track_pop_jti
                    else None
                )
                if refused is not None:
                    replayed = AatJwsResult(verdict="DENY", step="7i", reason=refused)
                    return BridgeDecision(
                        allowed=False,
                        tool=tool,
                        refused_by="aat",
                        code="aat_step_7i",
                        reason=replayed.reason,
                        aat_result=replayed,
                    )

                if tool not in self._card_actions:
                    return BridgeDecision(
                        allowed=False,
                        tool=tool,
                        refused_by="vouch",
                        code="job_outside",
                        reason=f"tool {tool!r} is not permitted by this Vouch Protocol job card",
                        aat_result=aat_res,
                    )

                if moment_dt.timestamp() < self._card_valid_from_epoch:
                    return BridgeDecision(
                        allowed=False,
                        tool=tool,
                        refused_by="vouch",
                        code="job_not_yet_valid",
                        reason="call timestamp precedes Vouch Protocol job card validFrom",
                        aat_result=aat_res,
                    )
                if moment_dt.timestamp() >= self._card_valid_until_epoch:
                    return BridgeDecision(
                        allowed=False,
                        tool=tool,
                        refused_by="vouch",
                        code="job_expired",
                        reason="Vouch Protocol job card has expired",
                        aat_result=aat_res,
                    )

                try:
                    vouch_call_res = call_resource(self.card_id, plain_args)
                    helper, helper_chain = self._worker_for_leaf(aat_res.leaf.cnf_jwk, moment_dt)
                    call_remaining = max(1, int(self._card_valid_until_epoch - moment))
                    call_cred = helper.signer.sign(
                        intent={
                            "action": tool,
                            "target": self.target,
                            "resource": vouch_call_res,
                        },
                        parent_credential=helper_chain,
                        valid_seconds=min(60, call_remaining),
                        post_quantum=False,
                        valid_from=moment_dt,
                    )
                except (TypeError, ValueError) as exc:
                    return BridgeDecision(
                        allowed=False,
                        tool=tool,
                        refused_by="vouch",
                        code="invalid_arguments",
                        reason=str(exc),
                        aat_result=aat_res,
                    )

                decision = self.guard.check(
                    call_cred,
                    Call(tool, vouch_call_res, arguments=plain_args),
                )
                if not decision.allowed:
                    req_n: Optional[int] = None
                    if decision.code in ("job_ask", "job_full"):
                        req_n = self._find_matching_request_n(
                            tool=tool,
                            vouch_call_res=vouch_call_res,
                            caller_did=helper.did,
                        )
                    return BridgeDecision(
                        allowed=False,
                        tool=tool,
                        refused_by="vouch",
                        code=str(decision.code or "job_refused"),
                        reason=str(decision.detail or decision.reason),
                        aat_result=aat_res,
                        request_n=req_n,
                    )

                # Both AAT -02 and Vouch Protocol job guard allowed -> commit PoP jti.
                if self.policy.track_pop_jti:
                    store = self._replay_store
                    if isinstance(store, PopReplayStore):
                        late = store.remember(
                            pop_jti, pop_iat, moment, self.params.pop_window, holder, tree
                        )
                        if late is not None:
                            # Another bridge sharing the store took it first.
                            replayed = AatJwsResult(verdict="DENY", step="7i", reason=late)
                            return BridgeDecision(
                                allowed=False,
                                tool=tool,
                                refused_by="aat",
                                code="aat_step_7i",
                                reason=late,
                                aat_result=replayed,
                            )
                    else:
                        store.add(pop_jti)

                linked_cred: Optional[Dict[str, Any]] = None
                if issue_vouch_credential:
                    linked_cred = sign_with_aat_link(
                        helper.signer,
                        aat_res,
                        action=tool,
                        target=self.target,
                        resource=vouch_call_res,
                        args=plain_args,
                        now=moment_dt,
                        parent_credential=helper_chain,
                        post_quantum=False,
                    )

                return BridgeDecision(
                    allowed=True,
                    tool=tool,
                    refused_by=None,
                    code="ok",
                    reason=None,
                    aat_result=aat_res,
                    vouch_credential=linked_cred,
                )
            finally:
                self._locked_now = None
