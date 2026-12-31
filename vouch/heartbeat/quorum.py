"""
Vitals service Quorum coordination for the Heartbeat Protocol.

Extends the single-vitals HeartbeatVitals with M-of-N federation
per Specification §11.6. A heartbeat request is validated by N
vitals services in parallel; the LivePass is issued only if at least M
of them approve. Each approving vitals service's DID is recorded as a
co-issuer on the LivePass, and each MAY attach its own Data
Integrity proof (signing is left to the caller).

Why quorum?

Single vitals services are single points of failure and single points of
trust. A regulated deployment SHOULD use multiple vitals services with
different operational responsibilities and (where possible) different
operators:

- Policy vitals services check the agent's authorization scope against
 organizational policy.
- Behavioral vitals services check the behavioralDigest against learned
 baselines and anomaly thresholds.
- Budget vitals services check that token / API-call counts remain within
 approved limits.

A 2-of-3 quorum lets one vitals service be unavailable or compromised
without halting the agent; a 3-of-5 quorum is even more tolerant. That
holds only when each approving vitals service signs the live pass with its own key
(`vc.sign_live_pass(..., co_sign=True)`) and verifiers check the
proofs against the expected vitals services with
`vouch.heartbeat.live_pass.verify_live_pass_quorum`: one key that signs for
several issuers counts once.

HeartbeatQuorum runs every vitals service in one process. Vitals services run apart,
each by its own operator with its own key, use quorum mode instead
(`HeartbeatVitals(quorum_members=[...])`, or
`heartbeat.vitalsService.quorumMembers` in the policy file of `vouch vitals`): each builds the same live pass body on its own and signs
its copy, and the verifier combines the copies (see vouch.heartbeat).

Trust parameter aggregation:

When multiple vitals services agree but configure different initial_trust /
decay_lambda values, the quorum aggregates conservatively:
- initial_trust: minimum (most cautious).
- decay_lambda: maximum (fastest decay = shortest effective trust window).
- scope: intersection (only allow capabilities ALL approving vitals services allow).

These defaults are configurable via QuorumPolicy.
"""

from __future__ import annotations

import math
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Set

from vouch import _steady_math
from vouch.heartbeat.session import HeartbeatError, HeartbeatRequest, _parse_iso
from vouch.heartbeat.vitals import HeartbeatValidationResult, HeartbeatVitals
from vouch.credential import build_live_pass


# Roles for documentation / audit. The protocol treats all approving
# vitals services as equivalent for the M-of-N count regardless of role.
ROLE_GENERAL = "general"
ROLE_POLICY = "policy"
ROLE_BEHAVIORAL = "behavioral"
ROLE_BUDGET = "budget"


class QuorumError(Exception):
    """Raised on quorum configuration or coordination failures."""


@dataclass
class QuorumVitals:
    """
    One vitals service participant in a quorum.

    Attributes:
      vitals service: The underlying HeartbeatVitals instance.
      role: Documentation label (general, policy, behavioral, budget).
        Does not affect quorum counting.
      weight: For weighted quorum schemes. Default 1.0 means each
        vitals service counts as one vote toward the threshold.
        Set higher to give a vitals service more voting power (e.g., 2.0
        so its approval counts as two of the M threshold). Weights are
        added exactly: ten weights of 0.1 reach a threshold of 1.0.
    """

    vitals: HeartbeatVitals
    role: str = ROLE_GENERAL
    weight: float = 1.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.weight) or self.weight <= 0:
            raise QuorumError(f"weight must be a positive finite number, got {self.weight}")


@dataclass
class QuorumPolicy:
    """
    Aggregation policy for trust parameters when multiple vitals services agree.

    Each setting is a callable so callers can plug in custom strategies.
    Defaults use the conservative aggregators described in the module
    docstring.
    """

    initial_trust_aggregator: Callable[[List[float]], float] = field(default_factory=lambda: min)
    decay_lambda_aggregator: Callable[[List[float]], float] = field(default_factory=lambda: max)
    max_ttl_aggregator: Callable[[List[int]], int] = field(default_factory=lambda: min)
    live_pass_valid_seconds_aggregator: Callable[[List[int]], int] = field(
        default_factory=lambda: min
    )


@dataclass
class QuorumResult:
    """
    Outcome of evaluating a heartbeat request against a quorum.

    Attributes:
      ok: True if the number of approving votes >= threshold.
      threshold: The quorum's M value at evaluation time.
      votes_for: Sum of weights of approving vitals services.
      approving_dids: DIDs of vitals services that approved (preserves
        insertion order from the quorum's vitals services list).
      rejections: vitals service DID -> list of structured failure reasons,
        for vitals services that rejected.
      live_pass: If ok=True, an unsigned aggregate LivePass
        with `issuer` set to the list of approving DIDs. None when
        ok=False.
    """

    ok: bool
    threshold: float
    votes_for: float
    approving_dids: List[str] = field(default_factory=list)
    rejections: Dict[str, List[str]] = field(default_factory=dict)
    live_pass: Optional[Dict[str, Any]] = None


@dataclass
class HeartbeatQuorum:
    """
    M-of-N vitals service coordinator for the Heartbeat Protocol.

    Validates a heartbeat request by dispatching to each constituent
    HeartbeatVitals in parallel (logical parallel; the reference impl
    iterates sequentially because per-vitals work is in-process).
    Issues an aggregate LivePass when the sum of approving
    vitals services' weights meets or exceeds the threshold.

    Attributes:
      vitals services: List of QuorumVitals participants.
      threshold: Minimum sum of approving weights required for the
        quorum to approve. Typically equal to a count of vitals services
        when all weights are 1.0 (e.g., threshold=2 with 3 unit-weight
        vitals services is a 2-of-3 quorum).
      policy: Aggregation policy for trust parameters.

    The quorum does NOT enforce per-role minimums (e.g., "must have at
    least one policy vitals service approve"). Callers wanting role-aware
    quorums can compose multiple HeartbeatQuorum instances or supply
    a custom aggregator that inspects the approving set.
    """

    vitals_services: List[QuorumVitals]
    threshold: float
    policy: QuorumPolicy = field(default_factory=QuorumPolicy)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        if not self.vitals_services:
            raise QuorumError("quorum requires at least one vitals service")
        # The exact total, so ten weights of 0.1 reach 1.0 in any order.
        try:
            total_weight = _steady_math.exact_total(v.weight for v in self.vitals_services)
        except OverflowError as exc:
            raise QuorumError("the weights are too large to add up") from exc
        if not math.isfinite(self.threshold) or self.threshold <= 0:
            raise QuorumError(f"threshold must be a positive finite number, got {self.threshold}")
        if self.threshold > total_weight:
            raise QuorumError(
                f"threshold {self.threshold} exceeds total quorum weight {total_weight}: "
                f"the quorum can never approve"
            )

        seen_dids: Set[str] = set()
        for qv in self.vitals_services:
            did = qv.vitals.vitals_did
            if did in seen_dids:
                raise QuorumError(f"duplicate vitals service DID in quorum: {did}")
            seen_dids.add(did)

    def validate(self, request: Dict[str, Any]) -> QuorumResult:
        """
        Validate a heartbeat request against the quorum.

        Each constituent vitals service processes the request and contributes
        its weight to the votes_for tally on approval. When votes_for >=
        threshold the aggregate LivePass is built.
        """
        approving: List[QuorumVitals] = []
        approving_results: List[HeartbeatValidationResult] = []
        rejections: Dict[str, List[str]] = {}

        with self._lock:
            for qv in self.vitals_services:
                result = qv.vitals.validate(request)
                if result.ok:
                    approving.append(qv)
                    approving_results.append(result)
                else:
                    rejections[qv.vitals.vitals_did] = result.reasons

        votes_for = _steady_math.exact_total(qv.weight for qv in approving)

        if votes_for < self.threshold:
            return QuorumResult(
                ok=False,
                threshold=self.threshold,
                votes_for=votes_for,
                approving_dids=[qv.vitals.vitals_did for qv in approving],
                rejections=rejections,
                live_pass=None,
            )

        try:
            req = HeartbeatRequest.from_dict(request)
        except HeartbeatError as exc:
            # This should not happen: every vitals service already accepted the
            # request, so its shape is good. But guard anyway.
            raise QuorumError(f"request shape changed between vitals service runs: {exc}") from exc

        aggregate_live_pass = self._build_aggregate_live_pass(approving, req, approving_results)

        return QuorumResult(
            ok=True,
            threshold=self.threshold,
            votes_for=votes_for,
            approving_dids=[qv.vitals.vitals_did for qv in approving],
            rejections=rejections,
            live_pass=aggregate_live_pass,
        )

    def _build_aggregate_live_pass(
        self,
        approving: List[QuorumVitals],
        req: HeartbeatRequest,
        results: Optional[List[HeartbeatValidationResult]] = None,
    ) -> Dict[str, Any]:
        initial_trusts = [qv.vitals.initial_trust for qv in approving]
        decay_lambdas = [qv.vitals.decay_lambda for qv in approving]
        max_ttls = [qv.vitals.max_ttl_seconds for qv in approving]
        validity_windows = [qv.vitals.live_pass_valid_seconds for qv in approving]
        scopes = [set(qv.vitals.scope) for qv in approving]

        aggregated_scope = scopes[0]
        for s in scopes[1:]:
            aggregated_scope = aggregated_scope.intersection(s)

        return build_live_pass(
            subject_did=req.subject_did,
            vitals_dids=[qv.vitals.vitals_did for qv in approving],
            decay_lambda=float(self.policy.decay_lambda_aggregator(decay_lambdas)),
            initial_trust=float(self.policy.initial_trust_aggregator(initial_trusts)),
            max_ttl_seconds=int(self.policy.max_ttl_aggregator(max_ttls)),
            scope=sorted(aggregated_scope),
            valid_seconds=int(self.policy.live_pass_valid_seconds_aggregator(validity_windows)),
            issued_at=self._issued_at(approving, results or []),
            authority=self._authority(results or []),
            session_id=req.session_id,
        )

    @staticmethod
    def _authority(results: List[HeartbeatValidationResult]) -> Optional[Dict[str, Any]]:
        """The authority record every approving vitals service put in its own
        live_pass (each verified the same carried state), with the earliest
        validUntil among them; None when they do not all agree."""
        from vouch.heartbeat.live_pass import live_pass_authority

        records = [live_pass_authority(r.live_pass) for r in results]
        if not records or records[0] is None or any(r != records[0] for r in records):
            return None
        until = min(_parse_iso(r.live_pass["validUntil"]) for r in results)
        return dict(records[0], valid_until=until)

    @staticmethod
    def _issued_at(
        approving: List[QuorumVitals], results: List[HeartbeatValidationResult]
    ) -> datetime:
        """The earliest issuance among the approving vitals services' own live passes.

        A vitals service answering a resent heartbeat dates its live pass from the
        first acceptance; the aggregate must not stretch that window.
        """
        times = []
        for result in results:
            live_pass = result.live_pass or {}
            try:
                times.append(_parse_iso(live_pass["validFrom"]))
            except (KeyError, TypeError, ValueError):
                continue
        return min(times) if times else approving[0].vitals.clock()

    def reset_session(self, subject_did: str, session_id: str) -> bool:
        """The operator's reset of one session at every vitals service of the
        quorum. Returns True when any of them held it latched."""
        latched = False
        with self._lock:
            for qv in self.vitals_services:
                latched = qv.vitals.reset_session(subject_did, session_id) or latched
        return latched

    @property
    def total_weight(self) -> float:
        return _steady_math.exact_total(v.weight for v in self.vitals_services)

    @property
    def vitals_count(self) -> int:
        return len(self.vitals_services)


__all__ = [
    "ROLE_GENERAL",
    "ROLE_POLICY",
    "ROLE_BEHAVIORAL",
    "ROLE_BUDGET",
    "QuorumError",
    "QuorumPolicy",
    "QuorumResult",
    "QuorumVitals",
    "HeartbeatQuorum",
]
