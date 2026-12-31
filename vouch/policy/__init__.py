"""The policy a guard reads: who may call, what a credential may look like,
which checks run, and what each caller may do.

A :class:`Policy` is the in-code form of ``vouch-policy.json``. Build one from
the JSON document with :meth:`Policy.from_dict`, or from the file with
:func:`load_policy`::

    from vouch.policy import Policy

    policy = Policy.from_dict({
        "version": 1,
        "target": "billing-api",
        "trust": {"issuers": ["did:web:agents.acme.com"]},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    })

Every section is optional at load time; a guard then checks it has what it
needs (a trust anchor and at least one rule). Unknown keys are errors, so a
typo never widens what is allowed. A Policy is immutable.

Durations are strings: digits and one unit, ``s``, ``m``, ``h`` or ``d``
(``"90s"``, ``"1h"``, ``"30d"``). Bare numbers are refused.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch._paths import path_as_written
from vouch.exceptions import PolicyError

from vouch.policy._file import (
    DEFAULT_POLICY_FILES,
    cli_policy_path,
    find_policy_file,
    no_policy_message,
    pointer_token,
    read_policy_document,
    schema_path,
    vouch_dir,
)
from vouch.policy.rules import (
    ANY,
    TIERS,
    RuleError,
    RuleSet,
    block_did_problem,
    except_list_problem,
    load_policy_rules,
    normalize_except,
    normalize_pattern,
    pattern_problem,
)

__all__ = [
    "Policy",
    "PolicyError",
    "TrustPolicy",
    "PinnedKey",
    "CredentialPolicy",
    "ChecksPolicy",
    "TierPolicy",
    "AuthorityRule",
    "FreshnessPolicy",
    "NetworkPolicy",
    "HeartbeatPolicy",
    "HeartbeatClientPolicy",
    "VitalsPolicy",
    "SigningPolicy",
    "RoboticsPolicy",
    "AuditPolicy",
    "load_policy",
    "Rules",
    "check_signer",
    "check_vitals",
    "resolve_policy",
    "cli_policy_path",
    "vouch_dir",
    "policy_schema",
    "DEFAULT_MAX_LIFETIME",
    "DEFAULT_POLICY_FILES",
    "grant_too_long",
    "revoke",
    "unrevoke",
    "revoked",
]

#: The longest validity window a single-use call accepts by default, in seconds.
DEFAULT_MAX_LIFETIME = 3600
#: The upper limit of ``credential.maxLifetime``: the verifier's replay window,
#: so every credential a guard accepts is also remembered.
MAX_LIFETIME_LIMIT = 12 * 3600
#: The default and the limit of ``credential.maxPresentationLifetime``.
DEFAULT_MAX_PRESENTATION_LIFETIME = 30 * 86400
MAX_PRESENTATION_LIFETIME_LIMIT = 366 * 86400
#: The bounds of ``credential.maxGrantLifetime``, the longest a grant may last:
#: one minute to 400 days. No default: without it, a grant may last any time.
MIN_GRANT_LIFETIME = 60
MAX_GRANT_LIFETIME_LIMIT = 400 * 86400
#: The default ``credential.maxBytes`` (256 KiB).
DEFAULT_MAX_BYTES = 262144
#: The default ``robotics.maxInputBytes``: the largest log or history the
#: robotics log checks and fork check read in one call (64 MiB).
DEFAULT_ROBOTICS_MAX_INPUT_BYTES = 64 * 1024 * 1024
#: The default ``robotics.maxItems``: the most items one list may hold there.
DEFAULT_ROBOTICS_MAX_ITEMS = 1_000_000
#: The hard ceilings an operator may raise them to. A longer log is checked
#: in segments, whose memory does not grow with the log.
ROBOTICS_CEILING_BYTES = 1024 * 1024 * 1024
ROBOTICS_CEILING_ITEMS = 50_000_000

_DURATION = re.compile(r"^(0|[1-9][0-9]{0,8})([smhd])$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

#: Per-tier defaults: (statusMaxAge, trustThreshold, enforceEpoch, requireLiveCosign,
#: intentSealMaxAge). No tier asks for an intent seal unless the policy file
#: sets intentSealMaxAge for it.
_TIER_DEFAULTS = {
    "routine": (30 * 86400, 0.5, False, False, None),
    "sensitive": (86400, 0.75, True, False, None),
    "critical": (3600, 0.9, True, True, None),
}


@dataclass(frozen=True)
class PinnedKey:
    """A pinned key: an Ed25519 Multikey and, optionally, an ML-DSA-44 one
    and an SLH-DSA-SHA2-128s one. With ``mldsa`` or ``slhdsa128`` the
    issuer's credentials must carry that suite's post-quantum proof too."""

    ed25519: str
    mldsa: Optional[str] = None
    slhdsa128: Optional[str] = None


@dataclass(frozen=True)
class TrustPolicy:
    """Who may call.

    Attributes:
      issuers: DIDs whose credentials are accepted.
      keys: pinned keys by DID. A DID here is trusted, and its Ed25519
        signature is checked with the pinned key. Its DID document is still
        read when lookups are on, so a post-quantum key listed there is asked
        for too. A Go guard reads it only when it is given a DID document
        fetcher.
      roots: the trusted starting points of delegation chains. A root may also
        sign a call itself.
      accept_delegates: accept an issuer that is not listed when its
        credential carries a delegation chain from a root (which verification
        proves). None (the default) means on whenever ``roots`` is set: an
        agent with a valid grant chain from a root is accepted within its
        grant, and the rules still apply.
      allow_any_issuer: accept any issuer whose key resolves. For deliberately
        open endpoints only.
    """

    issuers: Tuple[str, ...] = ()
    keys: Mapping[str, PinnedKey] = field(default_factory=lambda: MappingProxyType({}))
    roots: Tuple[str, ...] = ()
    accept_delegates: Optional[bool] = None
    allow_any_issuer: bool = False

    @property
    def delegates_accepted(self) -> bool:
        if self.accept_delegates is None:
            return bool(self.roots)
        return bool(self.accept_delegates) and bool(self.roots)

    def chain_roots(self) -> List[str]:
        """The trusted starting points of a delegation chain: ``roots``, or
        when that is empty, the issuers plus the DIDs of the pinned keys."""
        if self.roots:
            return sorted(set(self.roots))
        return sorted(set(self.issuers) | set(self.keys))


@dataclass(frozen=True)
class CredentialPolicy:
    """What a credential may look like. Durations are in seconds."""

    max_lifetime: float = DEFAULT_MAX_LIFETIME
    max_presentation_lifetime: float = DEFAULT_MAX_PRESENTATION_LIFETIME
    clock_skew: int = 30
    require_post_quantum: bool = True
    #: Whether the policy file itself says ``requirePostQuantum``. The checks of
    #: records that may carry one signature ask for two only when it does.
    post_quantum_stated: bool = field(default=False, compare=False, repr=False)
    #: ``requirePostQuantumJobCards``: a call under a job card is refused
    #: unless the card's owner has an ML-DSA key pinned in ``trust.keys``
    #: and the card names that key. The card, its yeses and its stop then
    #: carry both proofs under the pinned key. ``require_post_quantum``, on by
    #: default, asks the same of every card.
    require_post_quantum_job_cards: bool = False
    # The cryptosuites a credential's proofs must include (requireSuites), in
    # the order written. Empty: no such rule.
    require_suites: Tuple[str, ...] = ()
    max_bytes: int = DEFAULT_MAX_BYTES
    #: The longest a grant may last (``maxGrantLifetime``), in seconds, or
    #: None for no limit. With it, every grant in a chain must end, and end
    #: at most this long after it starts.
    max_grant_lifetime: Optional[float] = None


@dataclass(frozen=True)
class ChecksPolicy:
    """Which checks run. ``chain`` is ``"auto"``, ``"required"`` or ``"optional"``."""

    revocation: bool = True
    chain: str = "auto"
    require_resource: bool = True
    #: The file ``vouch revoke`` keeps, when the policy names it. A name
    #: without a folder is in the policy's own.
    revoked_list: Optional[str] = None


@dataclass(frozen=True)
class AuthorityRule:
    enforce_epoch: bool = False
    require_live_cosign: bool = False


@dataclass(frozen=True)
class TierPolicy:
    """The freshness settings of one consequence tier."""

    status_max_age: float
    #: Whether a call on this tier must carry a live pass. None (not said)
    #: asks for one when the policy names a vitals service; only False turns
    #: that off. :meth:`FreshnessPolicy.tier` gives the answer for a policy.
    require_session: Optional[bool]
    trust_threshold: float
    #: The authority checks written in the policy, or None for the tier's
    #: defaults (which apply only where the guard has an authority source).
    authority: Optional[AuthorityRule] = None
    intent_seal_max_age: Optional[float] = None
    name: str = "routine"

    @classmethod
    def default(cls, tier: str) -> "TierPolicy":
        age, threshold, _epoch, _cosign, seal = _TIER_DEFAULTS[tier]
        return cls(age, None, threshold, None, seal, tier)

    def authority_rule(self) -> AuthorityRule:
        if self.authority is not None:
            return self.authority
        _age, _threshold, epoch, cosign, _seal = _TIER_DEFAULTS.get(
            self.name, _TIER_DEFAULTS["critical"]
        )
        return AuthorityRule(epoch, cosign)


def _default_tiers() -> Mapping[str, TierPolicy]:
    return MappingProxyType({tier: TierPolicy.default(tier) for tier in TIERS})


@dataclass(frozen=True)
class FreshnessPolicy:
    default_tier: str = "routine"
    authority_epoch_max_step: int = 1
    tiers: Mapping[str, TierPolicy] = field(default_factory=_default_tiers)

    def tier(self, name: Optional[str], vitals: bool = False) -> TierPolicy:
        """The settings of tier ``name`` (an unknown name is the strictest).

        A tier the policy does not hold gets its defaults. A tier that does
        not say ``require_session`` (one built in code) requires a live pass
        with ``vitals`` (the policy names a vitals service), as a loaded
        policy's tiers do. Only an explicit False turns that off."""
        key = name if name in TIERS else "critical"
        found = self.tiers.get(key)
        if found is None:
            found = TierPolicy.default(key)
        if found.require_session is not None:
            return found
        return replace(found, require_session=vitals)

    def resolved(self, vitals: bool) -> "FreshnessPolicy":
        """This policy with every tier's ``require_session`` said, for a
        policy that does (``vitals``) or does not name a vitals service."""
        return replace(
            self, tiers=MappingProxyType({name: self.tier(name, vitals) for name in TIERS})
        )

    def needs_authority(self) -> List[str]:
        """Tiers whose written authority settings turn a check on."""
        return [
            name
            for name, t in self.tiers.items()
            if t.authority is not None
            and (t.authority.enforce_epoch or t.authority.require_live_cosign)
        ]

    def needs_session(self) -> List[str]:
        return [name for name, t in self.tiers.items() if t.require_session is True]


@dataclass(frozen=True)
class NetworkPolicy:
    replay_store: str = "memory"
    did_resolution: bool = True
    fetch_hosts: Tuple[str, ...] = ()
    fetch_budget: float = 20.0
    allowed_hosts: Tuple[str, ...] = ()
    allowed_origins: Tuple[str, ...] = ()
    workers: int = 8
    max_pending: int = 64
    max_pending_per_host: Optional[int] = None

    def per_host_limit(self) -> int:
        if self.max_pending_per_host is not None:
            return self.max_pending_per_host
        return max(1, self.workers // 2)


@dataclass(frozen=True)
class HeartbeatClientPolicy:
    """The agent side of the heartbeat: where to send and how often."""

    vitals: Optional[str] = None
    interval: float = 60.0


@dataclass(frozen=True)
class VitalsPolicy:
    """What ``vouch vitals`` accepts and issues. Durations in seconds."""

    agents: Tuple[str, ...] = ()
    accept_any_did_key: bool = False
    interval: float = 60.0
    max_missed: int = 2
    live_pass_validity: float = 120.0
    require_audience: bool = True
    quorum_members: Tuple[str, ...] = ()
    initial_trust: float = 1.0
    decay_lambda: float = 0.01
    max_ttl: float = 3600.0
    scope: Tuple[str, ...] = ("agent_actions",)
    max_request_age: float = 120.0
    require_action_leaf_hashes: bool = True


@dataclass(frozen=True)
class HeartbeatPolicy:
    trusted_vitals: Tuple[str, ...] = ()
    quorum: int = 1
    client: HeartbeatClientPolicy = field(default_factory=HeartbeatClientPolicy)
    #: None when the policy has no ``heartbeat.vitalsService`` section.
    vitals_service: Optional[VitalsPolicy] = None


@dataclass(frozen=True)
class SigningPolicy:
    """What the signers (the sidecar, the MCP signer server) will sign."""

    default_validity: float = 300.0
    max_validity: float = 3600.0
    hybrid: bool = True
    consent: str = "never"
    allow_any_action: bool = False
    #: Sign an intent that names a delegatee (a grant). Off by default.
    allow_grants: bool = False


@dataclass(frozen=True)
class RoboticsPolicy:
    """Limits for the robotics log checks and fork check: the largest input
    in bytes and the most items in one list. Raise them for long logs, up to
    1 GiB and 50,000,000 items; past that, check the log in segments."""

    max_input_bytes: int = DEFAULT_ROBOTICS_MAX_INPUT_BYTES
    max_items: int = DEFAULT_ROBOTICS_MAX_ITEMS


@dataclass(frozen=True)
class AuditPolicy:
    """Where a guard records each decision (``audit``, new in 5.0.0).

    Recording is on by default, in ``vouch-audit.jsonl`` next to the policy
    file. ``"audit": false`` turns it off, ``{"file": ...}`` names the file,
    and ``{"required": true}`` refuses a call whose entry could not be
    written. A required trail waits until each entry is saved to disk; any
    other hands it to the system, which saves it soon after."""

    on: bool = True
    #: The file as the policy names it; None means ``vouch-audit.jsonl``.
    file: Optional[str] = None
    required: bool = False
    #: Whether the policy wrote ``audit`` at all.
    written: bool = False


@dataclass(frozen=True)
class Policy:
    """The loaded policy. See the module documentation for the shape.

    Example:
      ```python
      from vouch import Policy

      policy = Policy.from_dict({
          "version": 1,
          "target": "billing-api",
          "trust": {"issuers": ["did:web:agents.acme.com"]},
          "rules": [{"did": "*", "allow": [{"action": "charge", "resource": "invoices/**"}]}],
          "credential": {"maxLifetime": "10m"},
      })
      print(policy.to_dict()["credential"]["maxLifetime"])  # 10m
      ```
    """

    version: int = 1
    target: Optional[str] = None
    trust: TrustPolicy = field(default_factory=TrustPolicy)
    credential: CredentialPolicy = field(default_factory=CredentialPolicy)
    checks: ChecksPolicy = field(default_factory=ChecksPolicy)
    rules: RuleSet = field(default_factory=RuleSet)
    freshness: FreshnessPolicy = field(default_factory=FreshnessPolicy)
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    heartbeat: HeartbeatPolicy = field(default_factory=HeartbeatPolicy)
    signing: SigningPolicy = field(default_factory=SigningPolicy)
    robotics: RoboticsPolicy = field(default_factory=RoboticsPolicy)
    audit: AuditPolicy = field(default_factory=AuditPolicy)
    source: str = "<memory>"
    #: The whole path of the file it was loaded from, also when the program
    #: has since gone to another folder. None for a policy built in code.
    file: Optional[str] = field(default=None, compare=False, repr=False)

    def chain_required(self) -> bool:
        """True when every credential, a root's own included, must carry a
        delegation chain (``checks.chain`` is ``"required"``). With
        ``"auto"`` or ``"optional"`` and roots set, a credential without a
        chain is accepted only from a root itself."""
        return self.checks.chain == "required"

    @classmethod
    def from_dict(
        cls,
        document: Mapping[str, Any],
        *,
        source: str = "<memory>",
        env: Optional[Mapping[str, str]] = None,
        _problems: Optional[List[Tuple[str, str]]] = None,
    ) -> "Policy":
        """Build a Policy from the JSON document (``vouch-policy.json``).

        Every error found is collected and raised together.

        Args:
          document: the parsed JSON object.
          source: where it came from, for error messages.
          env: the environment for ``VOUCH_REPLAY_STORE`` (default
            ``os.environ``; pass ``{}`` to ignore it).

        Raises:
          PolicyError: the document is not a usable policy.
        """
        reader = _Reader(source)
        for pointer, message in _problems or ():
            reader.err(pointer, message)
        return reader.policy(document, os.environ if env is None else env)

    def to_dict(self) -> Dict[str, Any]:
        """The effective policy, defaults filled in.

        Durations are written back as strings (``"1h"``), so the result is
        itself a valid policy document. The replay store URL is never
        echoed: a Redis URL shows as ``"<url>"``.
        """

        def keys() -> Dict[str, Any]:
            out: Dict[str, Any] = {}
            for did, key in self.trust.keys.items():
                if key.mldsa is None and key.slhdsa128 is None:
                    out[did] = key.ed25519
                    continue
                entry = {"ed25519": key.ed25519}
                if key.mldsa is not None:
                    entry["mldsa"] = key.mldsa
                if key.slhdsa128 is not None:
                    entry["slhdsa128"] = key.slhdsa128
                out[did] = entry
            return out

        def tier(t: TierPolicy) -> Dict[str, Any]:
            rule = t.authority_rule()
            return {
                "statusMaxAge": _human(t.status_max_age),
                "requireSession": t.require_session,
                "trustThreshold": t.trust_threshold,
                "authority": {
                    "enforceEpoch": rule.enforce_epoch,
                    "requireLiveCosign": rule.require_live_cosign,
                },
                "intentSealMaxAge": (
                    None if t.intent_seal_max_age is None else _human(t.intent_seal_max_age)
                ),
            }

        rules: List[Dict[str, Any]] = []
        for did, entries in self.rules.by_did.items():
            rules.append(
                {
                    "did": did,
                    "allow": [
                        {
                            "id": r.id,
                            "action": r.action,
                            "target": r.target,
                            "resource": r.resource,
                            **({"tier": r.tier} if r.tier else {}),
                            **({"except": list(r.excepts)} if r.excepts else {}),
                        }
                        for r in entries
                    ],
                }
            )
        hb = self.heartbeat
        heartbeat: Dict[str, Any] = {
            "vitals": list(hb.trusted_vitals),
            "quorum": hb.quorum,
            "client": {
                **({"vitals": hb.client.vitals} if hb.client.vitals else {}),
                "interval": _human(hb.client.interval),
            },
        }
        if hb.vitals_service is not None:
            v = hb.vitals_service
            heartbeat["vitalsService"] = {
                "agents": list(v.agents),
                "acceptAnyDidKey": v.accept_any_did_key,
                "interval": _human(v.interval),
                "maxMissed": v.max_missed,
                "livePassValidity": _human(v.live_pass_validity),
                "requireAudience": v.require_audience,
                "quorumMembers": list(v.quorum_members),
                "initialTrust": v.initial_trust,
                "decayLambda": v.decay_lambda,
                "maxTtl": _human(v.max_ttl),
                "scope": list(v.scope),
                "maxRequestAge": _human(v.max_request_age),
                "requireActionLeafHashes": v.require_action_leaf_hashes,
            }
        out: Dict[str, Any] = {"version": self.version}
        if self.target is not None:
            out["target"] = self.target
        out.update(
            {
                "trust": {
                    "issuers": list(self.trust.issuers),
                    "keys": keys(),
                    "roots": list(self.trust.roots),
                    "acceptDelegates": self.trust.delegates_accepted,
                    "allowAnyIssuer": self.trust.allow_any_issuer,
                },
                "credential": {
                    "maxLifetime": _human(self.credential.max_lifetime),
                    "maxPresentationLifetime": _human(self.credential.max_presentation_lifetime),
                    "clockSkew": _human(self.credential.clock_skew),
                    "requirePostQuantum": self.credential.require_post_quantum,
                    **(
                        {"requirePostQuantumJobCards": True}
                        if self.credential.require_post_quantum_job_cards
                        else {}
                    ),
                    **(
                        {"requireSuites": list(self.credential.require_suites)}
                        if self.credential.require_suites
                        else {}
                    ),
                    "maxBytes": self.credential.max_bytes,
                    **(
                        {"maxGrantLifetime": _human(self.credential.max_grant_lifetime)}
                        if self.credential.max_grant_lifetime is not None
                        else {}
                    ),
                },
                "checks": {
                    "revocation": self.checks.revocation,
                    "chain": self.checks.chain,
                    "requireResource": self.checks.require_resource,
                    **(
                        {"revokedList": self.checks.revoked_list}
                        if self.checks.revoked_list is not None
                        else {}
                    ),
                },
                # Only a policy with rules writes a rules section: a policy
                # without one reads back the same (see RuleSet.present). Rules
                # that did not load allow nothing, and so does the empty
                # section written for them.
                **({"rules": rules} if self.rules.present else {}),
                "freshness": {
                    "defaultTier": self.freshness.default_tier,
                    "authorityEpochMaxStep": self.freshness.authority_epoch_max_step,
                    "tiers": {
                        name: tier(self.freshness.tier(name, bool(self.heartbeat.trusted_vitals)))
                        for name in TIERS
                    },
                },
                "network": {
                    "replayStore": ("memory" if self.network.replay_store == "memory" else "<url>"),
                    "didResolution": self.network.did_resolution,
                    "fetchHosts": list(self.network.fetch_hosts),
                    "fetchBudget": _human(self.network.fetch_budget),
                    "allowedHosts": list(self.network.allowed_hosts),
                    "allowedOrigins": list(self.network.allowed_origins),
                    "workers": self.network.workers,
                    "maxPending": self.network.max_pending,
                    "maxPendingPerHost": self.network.per_host_limit(),
                },
                "heartbeat": heartbeat,
                "signing": {
                    "defaultValidity": _human(self.signing.default_validity),
                    "maxValidity": _human(self.signing.max_validity),
                    "hybrid": self.signing.hybrid,
                    "consent": self.signing.consent,
                    "allowAnyAction": self.signing.allow_any_action,
                    "allowGrants": self.signing.allow_grants,
                },
                "robotics": {
                    "maxInputBytes": self.robotics.max_input_bytes,
                    "maxItems": self.robotics.max_items,
                },
            }
        )
        # Written out only when the policy says it, as the core does.
        audit = self.audit
        if audit.written:
            if not audit.on:
                out["audit"] = False
            elif audit.file is None and not audit.required:
                out["audit"] = True
            else:
                section: Dict[str, Any] = {}
                if audit.file is not None:
                    section["file"] = audit.file
                if audit.required:
                    section["required"] = True
                out["audit"] = section
        return out

    def signer_rules(self, did: str, *, root: Optional[str] = None) -> RuleSet:
        """The rules a signer with this DID is held to.

        A rule that names the DID always counts. A ``"*"`` rule is for the
        callers ``trust`` accepts, so it counts for a signer that is one of
        them: its DID is an issuer, a pinned key or a root (or
        ``trust.allowAnyIssuer`` is set), or it signs under a grant that
        starts at a root (``root``: that root, once the grant's signatures
        are checked).
        """
        by_grant = self.trust.delegates_accepted and root in self.trust.roots
        if by_grant or self._is_a_caller(did) or ANY not in self.rules.by_did:
            return self.rules
        return self.rules_naming(did)

    def rules_naming(self, did: str) -> RuleSet:
        """The rules that name ``did``, without the ``"*"`` ones."""
        own = self.rules.by_did.get(did) if did != ANY else None
        # Every block's excepts still hold where a check names its block.
        return replace(self.rules, by_did={did: own} if own else {}, fences=self.rules.fence_map())

    def _is_a_caller(self, did: str) -> bool:
        """True when ``trust`` accepts calls ``did`` signs on its own."""
        trust = self.trust
        return trust.allow_any_issuer or any(
            did in known for known in (trust.issuers, trust.keys, trust.roots)
        )

    def signer_may_sign(self, did: str) -> bool:
        """True when a signer with this DID may sign something: the rules name
        it, a ``"*"`` rule counts for it or would under a grant (see
        :meth:`signer_rules`), or ``signing.allowAnyAction`` is set."""
        if self.signing.allow_any_action or self.rules.by_did.get(did):
            return True
        return bool(self.rules.by_did.get(ANY)) and (
            self._is_a_caller(did) or self.trust.delegates_accepted
        )


# -- reading -------------------------------------------------------------------

#: The schema's patterns, coded here too (spec section 9).
_DID_RE = re.compile(r"^did:[a-z0-9]+:\S+$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+(:[0-9]{1,5})?$")
# http(s) origins, and the origins browser extensions send (Chrome: 32 letters a-p;
# Firefox: the per-install UUID).
_ORIGIN_RE = re.compile(
    r"^(https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?"
    r"|chrome-extension://[a-p]{32}"
    r"|moz-extension://[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\Z"
)
_MULTIKEY_RE = re.compile(r"^z[1-9A-HJ-NP-Za-km-z]+$")
_SLHDSA128_MULTIKEY_RE = re.compile(r"^u[A-Za-z0-9_-]{46}$")
_MLDSA_MULTIKEY_RE = re.compile(r"^u[A-Za-z0-9_-]+$")
_REPLAY_RE = re.compile(r"^(memory|(redis|rediss|unix)://.+)$", re.DOTALL)


def _as_a_browser_sends(origin: str) -> str:
    """``origin`` in small letters, and its port as a browser writes it: left
    out when it goes without saying."""
    origin = origin.lower()
    scheme, _, rest = origin.partition("://")
    host, colon, port = rest.partition(":")
    if not colon:
        return origin
    usual = int(port) == {"http": 80, "https": 443}.get(scheme)
    return f"{scheme}://{host}" if usual else f"{scheme}://{host}:{int(port)}"


_URL_RE = re.compile(r"^https?://")
_NAME_MAX = 256
_LIST_MAX = 10000
# The cryptosuites credential.requireSuites can name.
REQUIRE_SUITES = ("eddsa-jcs-2022", "mldsa44-jcs-2024", "mldsa65-jcs-2024", "slhdsa128-jcs-2024")
_NOT_A_SUITE = (
    'must be "eddsa-jcs-2022", "mldsa44-jcs-2024", "mldsa65-jcs-2024" or "slhdsa128-jcs-2024"'
)
_HOSTS_MAX = 1000

#: Duration limits, in seconds, that JSON Schema cannot say on strings.
_DAY = 86400
_LIMITS = {
    "maxLifetime": (1, MAX_LIFETIME_LIMIT),
    "maxPresentationLifetime": (1, MAX_PRESENTATION_LIFETIME_LIMIT),
    "maxGrantLifetime": (MIN_GRANT_LIFETIME, MAX_GRANT_LIFETIME_LIMIT),
    "clockSkew": (0, 120),
    "statusMaxAge": (0, 366 * _DAY),
    "intentSealMaxAge": (1, _DAY),
    "fetchBudget": (1, 300),
    "clientInterval": (1, _DAY),
    "vitalsInterval": (1, _DAY),
    "livePassValidity": (1, 30 * _DAY),
    "maxTtl": (1, 30 * _DAY),
    "maxRequestAge": (1, _DAY),
    "defaultValidity": (1, MAX_LIFETIME_LIMIT),
    "maxValidity": (1, MAX_LIFETIME_LIMIT),
}


def _duration(value: Any) -> Optional[float]:
    if not isinstance(value, str):
        return None
    m = _DURATION.fullmatch(value)
    if m is None:
        return None
    return float(int(m.group(1)) * _UNIT_SECONDS[m.group(2)])


def _is_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= _NAME_MAX
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)
    )


class _Reader:
    """Reads one document, collecting every error."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.errors: List[str] = []

    def err(self, pointer: str, message: str) -> None:
        line = f"{self.source}: {pointer}: {message}" if pointer else f"{self.source}: {message}"
        if line not in self.errors:
            self.errors.append(line)

    # -- value helpers --

    def obj(self, value: Any, pointer: str, allowed: Tuple[str, ...]) -> Dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            self.err(pointer, "must be an object")
            return {}
        for key in value:
            if key not in allowed:
                self.err(pointer, f'unknown key "{_cut(key)}"')
        return value

    def boolean(self, section: Dict[str, Any], key: str, pointer: str, default: Any) -> Any:
        if key not in section:
            return default
        value = section[key]
        if not isinstance(value, bool):
            self.err(f"{pointer}/{key}", "must be a boolean")
            return default
        return value

    def integer(
        self, section: Dict[str, Any], key: str, pointer: str, default: Any, lo: int, hi: int
    ) -> Any:
        if key not in section:
            return default
        value = section[key]
        if isinstance(value, bool) or not isinstance(value, int):
            self.err(f"{pointer}/{key}", "must be an integer")
            return default
        if not lo <= value <= hi:
            self.err(f"{pointer}/{key}", f"must be between {lo} and {hi}")
            return default
        return value

    def number(
        self,
        section: Dict[str, Any],
        key: str,
        pointer: str,
        default: float,
        lo: float,
        hi: float,
        *,
        above_lo: bool = False,
    ) -> float:
        if key not in section:
            return default
        value = section[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
            self.err(f"{pointer}/{key}", "must be a number")  # value != value: NaN
            return default
        if (value <= lo if above_lo else value < lo) or value > hi:
            low = f"more than {_num(lo)}" if above_lo else _num(lo)
            self.err(f"{pointer}/{key}", f"must be between {low} and {_num(hi)}")
            return default
        return float(value)

    def seconds(
        self, section: Dict[str, Any], key: str, pointer: str, default: Any, limit: str
    ) -> Any:
        if key not in section:
            return default
        lo, hi = _LIMITS[limit]
        value = _duration(section[key])
        if value is None:
            self.err(f"{pointer}/{key}", 'must be a duration like "90s", "5m", "1h" or "30d"')
            return default
        if not lo <= value <= hi:
            self.err(f"{pointer}/{key}", f"must be between {_human(lo)} and {_human(hi)}")
            return default
        return value

    def string(
        self, section: Dict[str, Any], key: str, pointer: str, max_len: int
    ) -> Optional[str]:
        if key not in section:
            return None
        value = section[key]
        if not isinstance(value, str):
            self.err(f"{pointer}/{key}", "must be a string")
            return None
        if len(value) > max_len:
            self.err(f"{pointer}/{key}", f"must be at most {max_len} characters")
            return None
        return value

    def name(self, value: Any, pointer: str) -> Optional[str]:
        if not isinstance(value, str) or not value:
            self.err(pointer, "must be a non-empty string")
            return None
        if not _is_name(value):
            self.err(pointer, f"must be at most {_NAME_MAX} characters, with no control characters")
            return None
        return value

    def list_of(self, section: Dict[str, Any], key: str, pointer: str, max_items: int) -> List[Any]:
        if key not in section:
            return []
        value = section[key]
        if not isinstance(value, list):
            self.err(f"{pointer}/{key}", "must be a list")
            return []
        if len(value) > max_items:
            self.err(f"{pointer}/{key}", f"must have at most {max_items} items")
            return []
        return value

    def unique(self, items: List[Any], pointer: str) -> None:
        seen: List[Any] = []
        for i, item in enumerate(items):
            if isinstance(item, (str, int, float, bool)) and item in seen:
                self.err(f"{pointer}/{i}", f'"{_cut(item)}" is listed twice')
            seen.append(item)

    def did(self, value: Any, pointer: str, *, root: bool = False) -> Optional[str]:
        from vouch.trusted_roots import TrustedRootError, normalize_root

        message = "is not a DID or a domain name" if root else "is not a DID"
        if not isinstance(value, str) or not value or len(value) > 2048:
            self.err(pointer, message)
            return None
        if any(ch.isspace() or not ch.isprintable() for ch in value):
            self.err(pointer, message)
            return None
        if value.startswith("did:"):
            if not _DID_RE.fullmatch(value):
                self.err(pointer, message)
                return None
        else:
            if not root:
                self.err(pointer, message)
                return None
            value = value.lower()
            host = value.split(":", 1)[0]
            if "." not in host and host != "localhost":
                self.err(pointer, message)
                return None
        try:
            return normalize_root(value)
        except TrustedRootError:
            self.err(pointer, message)
            return None

    def did_list(
        self,
        section: Dict[str, Any],
        key: str,
        pointer: str,
        *,
        root: bool = False,
        max_items: int = _LIST_MAX,
    ) -> Tuple[str, ...]:
        items = self.list_of(section, key, pointer, max_items)
        self.unique(items, f"{pointer}/{key}")
        out: List[str] = []
        for i, item in enumerate(items):
            did = self.did(item, f"{pointer}/{key}/{i}", root=root)
            if did is not None and did not in out:
                out.append(did)
        return tuple(out)

    def suites(self, section: Dict[str, Any], key: str, pointer: str) -> Tuple[str, ...]:
        items = self.list_of(section, key, pointer, len(REQUIRE_SUITES))
        self.unique(items, f"{pointer}/{key}")
        out: List[str] = []
        for i, item in enumerate(items):
            if not isinstance(item, str) or item not in REQUIRE_SUITES:
                self.err(f"{pointer}/{key}/{i}", _NOT_A_SUITE)
                continue
            if item not in out:
                out.append(item)
        return tuple(out)

    def hosts(self, section: Dict[str, Any], key: str, pointer: str) -> Tuple[str, ...]:
        items = self.list_of(section, key, pointer, _HOSTS_MAX)
        self.unique(items, f"{pointer}/{key}")
        out: List[str] = []
        for i, item in enumerate(items):
            if not isinstance(item, str) or len(item) > 253 or not _HOST_RE.fullmatch(item):
                self.err(f"{pointer}/{key}/{i}", "is not a host name")
                continue
            out.append(item.lower())
        return tuple(out)

    def origins(self, section: Dict[str, Any], key: str, pointer: str) -> Tuple[str, ...]:
        items = self.list_of(section, key, pointer, _HOSTS_MAX)
        self.unique(items, f"{pointer}/{key}")
        out: List[str] = []
        for i, item in enumerate(items):
            if not isinstance(item, str) or not _ORIGIN_RE.fullmatch(item):
                self.err(f"{pointer}/{key}/{i}", 'is not an origin like "https://app.example.com"')
                continue
            out.append(_as_a_browser_sends(item))
        return tuple(dict.fromkeys(out))

    def multikey(self, value: Any, pointer: str, kind: str) -> Optional[str]:
        from vouch.crypto.ed25519_check import WeakKeyError
        from vouch.crypto.multikey import decode

        from vouch.crypto.multikey import MLDSA_ALGORITHMS, REASON_PQ_KEY_NOT_BASE64URL

        want = {"ed25519": "Ed25519", "mldsa": "ML-DSA", "slhdsa128": "SLH-DSA-SHA2-128s"}[kind]
        # An Ed25519 Multikey is base58btc ("z"); a post-quantum one is
        # base64url ("u"), as the W3C draft writes it.
        shape = {
            "ed25519": _MULTIKEY_RE,
            "mldsa": _MLDSA_MULTIKEY_RE,
            "slhdsa128": _SLHDSA128_MULTIKEY_RE,
        }[kind]
        if not isinstance(value, str) or len(value) > 4096 or not shape.fullmatch(value):
            if kind != "ed25519" and isinstance(value, str) and value.startswith("z"):
                self.err(pointer, REASON_PQ_KEY_NOT_BASE64URL)
            else:
                self.err(pointer, f"is not an {want} Multikey")
            return None
        try:
            algorithm, _raw = decode(value)
        except WeakKeyError:
            self.err(pointer, "is a weak Ed25519 key")
            return None
        except Exception:  # noqa: BLE001 - reported as a policy error
            algorithm = None
        if algorithm != want and not (kind == "mldsa" and algorithm in MLDSA_ALGORITHMS):
            self.err(pointer, f"is not an {want} Multikey")
            return None
        return value

    # -- the document --

    def policy(self, document: Any, env: Mapping[str, str]) -> Policy:
        if not isinstance(document, dict):
            self.err("/", "policy must be a JSON object")
            raise PolicyError("\n".join(self.errors))
        top = (
            "$schema",
            "version",
            "description",
            "target",
            "trust",
            "credential",
            "checks",
            "rules",
            "freshness",
            "network",
            "heartbeat",
            "signing",
            "robotics",
            "audit",
        )
        self.obj(document, "", top)
        version = document.get("version")
        if "version" not in document:
            self.err("/version", "version is required")
        elif version == "1":
            self.err("/version", 'must be the number 1, not the text "1": take the quotes away')
        elif version != 1 or isinstance(version, bool) or not isinstance(version, int):
            self.err(
                "/version", f"unsupported version {_cut(version)}; this loader reads version 1"
            )
        self.string(document, "$schema", "", 2048)
        self.string(document, "description", "", 4096)
        target: Optional[str] = None
        if "target" in document:
            target = self.name(document["target"], "/target")

        trust = self.trust(document.get("trust"))
        credential = self.credential(document.get("credential"))
        checks = self.checks(document.get("checks"))
        rules = self.rules(document, target, target_written="target" in document)
        freshness = self.freshness(document.get("freshness"))
        network = self.network(document.get("network"), env)
        heartbeat = self.heartbeat(document.get("heartbeat"))
        signing = self.signing(document.get("signing"))
        robotics = self.robotics(document.get("robotics"))
        audit = self.audit(document.get("audit"), "audit" in document)

        if checks.chain == "required" and not trust.roots:
            self.err(
                "/checks/chain",
                "a chain is required but trust.roots is empty, so nothing says where a chain may start",
            )
        if trust.accept_delegates and not trust.roots:
            self.err("/trust/acceptDelegates", "accepting delegates needs trust.roots")
        if heartbeat.quorum > max(1, len(heartbeat.trusted_vitals)):
            self.err(
                "/heartbeat/quorum", "quorum is larger than the number of trusted vitals services"
            )
        if self.errors:
            raise PolicyError("\n".join(self.errors))
        return Policy(
            version=1,
            target=target,
            trust=trust,
            credential=credential,
            checks=checks,
            rules=rules,
            freshness=freshness,
            network=network,
            heartbeat=heartbeat,
            signing=signing,
            robotics=robotics,
            audit=audit,
            source=self.source,
        )

    def audit(self, value: Any, written: bool) -> AuditPolicy:
        """``audit``: false, true, or ``{"file"?, "required"?}``."""
        p = "/audit"
        written = written and value is not None
        if value is None or isinstance(value, bool):
            return AuditPolicy(on=value is not False, written=written)
        if not isinstance(value, dict):
            self.err(p, 'must be false, true, or an object with "file" and "required"')
            return AuditPolicy(written=written)
        section = self.obj(value, p, ("file", "required"))
        file: Optional[str] = None
        if "file" in section:
            given = section["file"]
            if not isinstance(given, str) or not given:
                self.err(f"{p}/file", "must be a non-empty string")
            elif len(given) > 4096 or any(c < " " or c == "\x7f" for c in given):
                self.err(f"{p}/file", "must be at most 4096 characters, with no control characters")
            else:
                file = given
        return AuditPolicy(
            file=file, required=self.boolean(section, "required", p, False), written=written
        )

    def trust(self, value: Any) -> TrustPolicy:
        p = "/trust"
        section = self.obj(
            value, p, ("issuers", "keys", "roots", "acceptDelegates", "allowAnyIssuer")
        )
        keys: Dict[str, PinnedKey] = {}
        raw_keys = section.get("keys", {})
        if not isinstance(raw_keys, dict):
            self.err(f"{p}/keys", "must be an object")
            raw_keys = {}
        if len(raw_keys) > _LIST_MAX:
            self.err(f"{p}/keys", f"must have at most {_LIST_MAX} keys")
            raw_keys = {}
        for raw_did, raw_key in raw_keys.items():
            kp = f"{p}/keys/{pointer_token(_cut(raw_did))}"
            did = self.did(raw_did, kp, root=True)
            if isinstance(raw_key, dict):
                self.obj(raw_key, kp, ("ed25519", "mldsa", "slhdsa128"))
                if "ed25519" not in raw_key:
                    self.err(kp, "ed25519 is required")
                    ed = None
                else:
                    ed = self.multikey(raw_key.get("ed25519"), f"{kp}/ed25519", "ed25519")
                ml = (
                    self.multikey(raw_key["mldsa"], f"{kp}/mldsa", "mldsa")
                    if "mldsa" in raw_key
                    else None
                )
                slh = (
                    self.multikey(raw_key["slhdsa128"], f"{kp}/slhdsa128", "slhdsa128")
                    if "slhdsa128" in raw_key
                    else None
                )
            else:
                ed, ml, slh = self.multikey(raw_key, kp, "ed25519"), None, None
            if did is not None and did in keys:
                self.err(kp, f'"{_cut(did)}" is listed twice')
            elif did is not None and ed is not None:
                keys[did] = PinnedKey(ed, ml, slh)
        accept = section.get("acceptDelegates")
        if accept is not None and not isinstance(accept, bool):
            self.err(f"{p}/acceptDelegates", "must be a boolean")
            accept = None
        return TrustPolicy(
            issuers=self.did_list(section, "issuers", p),
            keys=MappingProxyType(keys),
            roots=self.did_list(section, "roots", p, root=True),
            accept_delegates=accept,
            allow_any_issuer=self.boolean(section, "allowAnyIssuer", p, False),
        )

    def credential(self, value: Any) -> CredentialPolicy:
        p = "/credential"
        s = self.obj(
            value,
            p,
            (
                "maxLifetime",
                "maxPresentationLifetime",
                "clockSkew",
                "requirePostQuantum",
                "requirePostQuantumJobCards",
                "requireSuites",
                "maxBytes",
                "maxGrantLifetime",
            ),
        )
        return CredentialPolicy(
            max_lifetime=self.seconds(s, "maxLifetime", p, DEFAULT_MAX_LIFETIME, "maxLifetime"),
            max_presentation_lifetime=self.seconds(
                s,
                "maxPresentationLifetime",
                p,
                DEFAULT_MAX_PRESENTATION_LIFETIME,
                "maxPresentationLifetime",
            ),
            clock_skew=int(self.seconds(s, "clockSkew", p, 30, "clockSkew")),
            require_post_quantum=self.boolean(
                s, "requirePostQuantum", p, CredentialPolicy().require_post_quantum
            ),
            post_quantum_stated="requirePostQuantum" in s,
            require_post_quantum_job_cards=self.boolean(s, "requirePostQuantumJobCards", p, False),
            require_suites=self.suites(s, "requireSuites", p),
            max_bytes=self.integer(s, "maxBytes", p, DEFAULT_MAX_BYTES, 1024, 4194304),
            max_grant_lifetime=self.seconds(s, "maxGrantLifetime", p, None, "maxGrantLifetime"),
        )

    def checks(self, value: Any) -> ChecksPolicy:
        p = "/checks"
        s = self.obj(value, p, ("revocation", "chain", "requireResource", "revokedList"))
        chain = s.get("chain", "auto")
        if chain not in ("auto", "required", "optional"):
            self.err(f"{p}/chain", 'must be "auto", "required" or "optional"')
            chain = "auto"
        return ChecksPolicy(
            revocation=self.boolean(s, "revocation", p, True),
            chain=chain,
            require_resource=self.boolean(s, "requireResource", p, True),
            revoked_list=(
                self.name(s["revokedList"], f"{p}/revokedList") if "revokedList" in s else None
            ),
        )

    def rules(
        self, document: Dict[str, Any], target: Optional[str], *, target_written: bool = False
    ) -> RuleSet:
        """Check every rules block and entry, naming each problem by pointer,
        then build the RuleSet."""
        if "rules" not in document:
            return RuleSet()
        blocks = document["rules"]
        before = len(self.errors)
        if not isinstance(blocks, list):
            self.err("/rules", "must be a list")
            return RuleSet()
        if len(blocks) > _LIST_MAX:
            self.err("/rules", f"must have at most {_LIST_MAX} items")
            return RuleSet()
        for i, block in enumerate(blocks):
            bp = f"/rules/{i}"
            if not isinstance(block, dict):
                self.err(bp, "must be an object")
                continue
            self.obj(block, bp, ("did", "allow"))
            did = block.get("did")
            not_a_did = did != ANY and (
                not isinstance(did, str)
                or len(did) > 2048
                or not _DID_RE.fullmatch(did)
                or not did.isprintable()
            )
            if not_a_did:
                self.err(f"{bp}/did", 'must be a DID or "*"')
            if "allow" not in block or not isinstance(block["allow"], list):
                self.err(f"{bp}/allow", "must be a list")
                continue
            fenced = any(isinstance(e, dict) and "except" in e for e in block["allow"])
            problem = block_did_problem(did) if fenced and not not_a_did else None
            if problem is not None:
                self.err(f"{bp}/did", problem)
            if len(block["allow"]) > _LIST_MAX:
                self.err(f"{bp}/allow", f"must have at most {_LIST_MAX} items")
                continue
            for j, entry in enumerate(block["allow"]):
                ep = f"{bp}/allow/{j}"
                if not isinstance(entry, dict):
                    self.err(ep, "must be an object")
                    continue
                self.obj(entry, ep, ("id", "action", "target", "resource", "tier", "except"))
                for key in ("action", "target"):
                    if key in entry or key == "action":
                        self.name(entry.get(key), f"{ep}/{key}")
                if "target" not in entry and target is None and not target_written:
                    self.err(ep, "has no target and the policy has no top-level target")
                resource = entry.get("resource")
                normalised: Optional[str] = None
                if not isinstance(resource, str) or not resource:
                    self.err(f"{ep}/resource", "must be a non-empty string")
                elif len(resource) > 4096:
                    self.err(f"{ep}/resource", "must be at most 4096 characters")
                else:
                    try:
                        normalised = normalize_pattern(resource)
                    except RuleError as exc:
                        self.err(f"{ep}/resource", pattern_problem(exc))
                if "except" in entry:
                    self.excepts(entry["except"], f"{ep}/except", normalised)
                if "id" in entry and (not isinstance(entry["id"], str) or len(entry["id"]) > 256):
                    self.err(f"{ep}/id", "must be a string of at most 256 characters")
                if "tier" in entry and entry["tier"] not in TIERS:
                    self.err(f"{ep}/tier", f"must be one of {', '.join(TIERS)}")
        if len(self.errors) > before or (target_written and target is None):
            return RuleSet()
        try:
            return load_policy_rules(blocks, default_target=target)
        except RuleError as exc:  # pragma: no cover - every case is checked above
            self.err("/rules", str(exc))
            return RuleSet()

    def excepts(self, value: Any, p: str, resource: Optional[str]) -> None:
        """Check an allow entry's ``except`` list. ``resource`` is the entry's
        own pattern, normalised, or None when it does not load."""
        problem = except_list_problem(value)
        if problem is not None:
            self.err(p, problem)
            return
        for k, pattern in enumerate(value):
            try:
                normalize_except(pattern, resource)
            except RuleError as exc:
                self.err(f"{p}/{k}", str(exc))

    def freshness(self, value: Any) -> FreshnessPolicy:
        p = "/freshness"
        s = self.obj(value, p, ("defaultTier", "authorityEpochMaxStep", "tiers"))
        default_tier = s.get("defaultTier", "routine")
        if default_tier not in TIERS:
            self.err(f"{p}/defaultTier", f"must be one of {', '.join(TIERS)}")
            default_tier = "routine"
        tiers_in = self.obj(s.get("tiers"), f"{p}/tiers", TIERS)
        tiers: Dict[str, TierPolicy] = {}
        for name in TIERS:
            tp = f"{p}/tiers/{name}"
            t = self.obj(
                tiers_in.get(name),
                tp,
                (
                    "statusMaxAge",
                    "requireSession",
                    "trustThreshold",
                    "authority",
                    "intentSealMaxAge",
                ),
            )
            base = TierPolicy.default(name)
            threshold = self.number(t, "trustThreshold", tp, base.trust_threshold, 0, 1)
            authority: Optional[AuthorityRule] = None
            if "authority" in t:
                a = self.obj(
                    t.get("authority"), f"{tp}/authority", ("enforceEpoch", "requireLiveCosign")
                )
                defaults = base.authority_rule()
                authority = AuthorityRule(
                    enforce_epoch=self.boolean(
                        a, "enforceEpoch", f"{tp}/authority", defaults.enforce_epoch
                    ),
                    require_live_cosign=self.boolean(
                        a, "requireLiveCosign", f"{tp}/authority", defaults.require_live_cosign
                    ),
                )
            seal = base.intent_seal_max_age
            if "intentSealMaxAge" in t:
                seal = (
                    None
                    if t["intentSealMaxAge"] is None
                    else self.seconds(t, "intentSealMaxAge", tp, seal, "intentSealMaxAge")
                )
            tiers[name] = TierPolicy(
                status_max_age=self.seconds(
                    t, "statusMaxAge", tp, base.status_max_age, "statusMaxAge"
                ),
                # Not written: None, so the tier asks for a live pass whenever
                # the policy names a vitals service, even one added in code
                # after the file was read.
                require_session=self.boolean(t, "requireSession", tp, None),
                trust_threshold=threshold,
                authority=authority,
                intent_seal_max_age=seal,
                name=name,
            )
        return FreshnessPolicy(
            default_tier=default_tier,
            authority_epoch_max_step=self.integer(s, "authorityEpochMaxStep", p, 1, 1, 1_000_000),
            tiers=MappingProxyType(tiers),
        )

    def network(self, value: Any, env: Mapping[str, str]) -> NetworkPolicy:
        p = "/network"
        s = self.obj(
            value,
            p,
            (
                "replayStore",
                "didResolution",
                "fetchHosts",
                "fetchBudget",
                "allowedHosts",
                "allowedOrigins",
                "workers",
                "maxPending",
                "maxPendingPerHost",
            ),
        )
        store = s.get("replayStore", "memory")
        override = env.get("VOUCH_REPLAY_STORE")
        if override is not None and override.strip():
            store = override.strip()
        if not isinstance(store, str) or not _REPLAY_RE.fullmatch(store):
            # Never echo the value: a Redis URL can carry a password.
            self.err(f"{p}/replayStore", 'must be "memory" or a redis://, rediss:// or unix:// URL')
            store = "memory"
        per_host = s.get("maxPendingPerHost")
        if per_host is not None:
            per_host = self.integer(s, "maxPendingPerHost", p, None, 1, 65536)
        return NetworkPolicy(
            replay_store=store,
            did_resolution=self.boolean(s, "didResolution", p, True),
            fetch_hosts=self.hosts(s, "fetchHosts", p),
            fetch_budget=self.seconds(s, "fetchBudget", p, 20.0, "fetchBudget"),
            allowed_hosts=self.hosts(s, "allowedHosts", p),
            allowed_origins=self.origins(s, "allowedOrigins", p),
            workers=self.integer(s, "workers", p, 8, 1, 256),
            max_pending=self.integer(s, "maxPending", p, 64, 1, 65536),
            max_pending_per_host=per_host,
        )

    def heartbeat(self, value: Any) -> HeartbeatPolicy:
        p = "/heartbeat"
        s = self.obj(value, p, ("vitals", "quorum", "client", "vitalsService"))
        cp = f"{p}/client"
        c = self.obj(s.get("client"), cp, ("vitals", "interval"))
        url = self.string(c, "vitals", cp, 2048)
        if url is not None and not _URL_RE.match(url):
            self.err(f"{cp}/vitals", "must be an http:// or https:// URL")
            url = None
        client = HeartbeatClientPolicy(
            vitals=url,
            interval=self.seconds(c, "interval", cp, 60.0, "clientInterval"),
        )
        vitals_service: Optional[VitalsPolicy] = None
        if s.get("vitalsService") is not None or "vitalsService" in s:
            vitals_service = self.vitals_service(s.get("vitalsService"))
        return HeartbeatPolicy(
            trusted_vitals=self.did_list(s, "vitals", p, max_items=16),
            quorum=self.integer(s, "quorum", p, 1, 1, 16),
            client=client,
            vitals_service=vitals_service,
        )

    def vitals_service(self, value: Any) -> VitalsPolicy:
        p = "/heartbeat/vitalsService"
        s = self.obj(
            value,
            p,
            (
                "agents",
                "acceptAnyDidKey",
                "interval",
                "maxMissed",
                "livePassValidity",
                "requireAudience",
                "quorumMembers",
                "initialTrust",
                "decayLambda",
                "maxTtl",
                "scope",
                "maxRequestAge",
                "requireActionLeafHashes",
            ),
        )
        d = VitalsPolicy()
        members = self.did_list(s, "quorumMembers", p, max_items=16)
        if (
            "quorumMembers" in s
            and isinstance(s["quorumMembers"], list)
            and len(s["quorumMembers"]) == 1
        ):
            self.err(f"{p}/quorumMembers", "must name no vitals services, or 2 to 16")
        scope = d.scope
        if "scope" in s:
            items = self.list_of(s, "scope", p, 64)
            if isinstance(s["scope"], list) and not s["scope"]:
                self.err(f"{p}/scope", "must name at least one scope")
            names = [self.name(item, f"{p}/scope/{i}") for i, item in enumerate(items)]
            if items and all(n is not None for n in names):
                scope = tuple(n for n in names if n is not None)
        interval = self.seconds(s, "interval", p, d.interval, "vitalsInterval")
        live_pass = self.seconds(s, "livePassValidity", p, d.live_pass_validity, "livePassValidity")
        if live_pass < interval:
            self.err(f"{p}/livePassValidity", "a live pass must last at least one interval")
        return VitalsPolicy(
            agents=self.did_list(s, "agents", p, max_items=100000),
            accept_any_did_key=self.boolean(s, "acceptAnyDidKey", p, d.accept_any_did_key),
            interval=interval,
            max_missed=self.integer(s, "maxMissed", p, d.max_missed, 0, 1000),
            live_pass_validity=live_pass,
            require_audience=self.boolean(s, "requireAudience", p, d.require_audience),
            quorum_members=members,
            initial_trust=self.number(s, "initialTrust", p, d.initial_trust, 0, 1),
            decay_lambda=self.number(s, "decayLambda", p, d.decay_lambda, 0, 10, above_lo=True),
            max_ttl=self.seconds(s, "maxTtl", p, d.max_ttl, "maxTtl"),
            scope=scope,
            max_request_age=self.seconds(s, "maxRequestAge", p, d.max_request_age, "maxRequestAge"),
            require_action_leaf_hashes=self.boolean(
                s, "requireActionLeafHashes", p, d.require_action_leaf_hashes
            ),
        )

    def signing(self, value: Any) -> SigningPolicy:
        p = "/signing"
        s = self.obj(
            value,
            p,
            (
                "defaultValidity",
                "maxValidity",
                "hybrid",
                "consent",
                "allowAnyAction",
                "allowGrants",
            ),
        )
        d = SigningPolicy()
        default = self.seconds(s, "defaultValidity", p, d.default_validity, "defaultValidity")
        maximum = self.seconds(s, "maxValidity", p, d.max_validity, "maxValidity")
        if default > maximum:
            self.err(f"{p}/defaultValidity", "default validity is longer than the maximum")
        consent = s.get("consent", d.consent)
        if consent not in ("never", "first-use", "always"):
            self.err(f"{p}/consent", 'must be "never", "first-use" or "always"')
            consent = d.consent
        return SigningPolicy(
            default_validity=default,
            max_validity=maximum,
            hybrid=self.boolean(s, "hybrid", p, d.hybrid),
            consent=consent,
            allow_any_action=self.boolean(s, "allowAnyAction", p, d.allow_any_action),
            allow_grants=self.boolean(s, "allowGrants", p, d.allow_grants),
        )

    def robotics(self, value: Any) -> RoboticsPolicy:
        p = "/robotics"
        s = self.obj(value, p, ("maxInputBytes", "maxItems"))
        return RoboticsPolicy(
            max_input_bytes=self.ceiling(
                s,
                "maxInputBytes",
                p,
                DEFAULT_ROBOTICS_MAX_INPUT_BYTES,
                1024 * 1024,
                ROBOTICS_CEILING_BYTES,
                "bytes",
            ),
            max_items=self.ceiling(
                s,
                "maxItems",
                p,
                DEFAULT_ROBOTICS_MAX_ITEMS,
                10_000,
                ROBOTICS_CEILING_ITEMS,
                "items",
            ),
        )

    def ceiling(
        self,
        section: Dict[str, Any],
        key: str,
        pointer: str,
        default: int,
        lo: int,
        ceiling: int,
        unit: str,
    ) -> int:
        """An integer from ``lo`` up to a hard ceiling, refused above it with
        a fixed reason."""
        if key not in section:
            return default
        value = section[key]
        if isinstance(value, bool) or not isinstance(value, int):
            self.err(f"{pointer}/{key}", "must be an integer")
            return default
        if value < lo:
            self.err(f"{pointer}/{key}", f"must be at least {lo}")
            return default
        if value > ceiling:
            self.err(
                f"{pointer}/{key}",
                f"is above the hard ceiling of {ceiling} {unit}; check a longer log in segments",
            )
            return default
        return value


def _cut(value: Any) -> str:
    text = str(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _num(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else str(value)


def _human(seconds: float) -> str:
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return f"{int(seconds // size)}{unit}"
    return f"{int(seconds)}s"


# -- finding the file ------------------------------------------------------------


def load_policy(
    path: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    cli: bool = False,
) -> Policy:
    """Load the policy file.

    Looks in this order and takes the first that names a file: ``path``,
    ``VOUCH_POLICY``, ``./vouch-policy.json`` (then ``.yaml``, ``.yml``). The
    command-line tools pass ``cli=True`` to also read
    ``$VOUCH_DIR/policy.json``. Guards and servers never read the home
    folder, so a personal trust list cannot leak into a service.

    The file must be a regular file of at most 1 MiB that only its owner can
    change. JSON is strict (no byte-order mark, duplicate keys, NaN or
    Infinity, nesting deeper than 64); a ``.yaml`` or ``.yml`` file is read
    with the strict YAML loader. Every problem is collected and reported in
    one :class:`PolicyError`, one line each.

    Args:
      path: an explicit file.
      env: the environment (default ``os.environ``).
      cli: also look in ``$VOUCH_DIR/policy.json``.

    Raises:
      PolicyError: no policy file is found, or it does not load.

    Example:
      ```python
      import json
      from vouch import load_policy

      with open("vouch-policy.json", "w") as handle:
          json.dump({"version": 1, "target": "billing-api"}, handle)
      policy = load_policy("vouch-policy.json")
      print(policy.target)  # billing-api
      ```
    """
    source_env = os.environ if env is None else env
    file = find_policy_file(path, source_env, cli=cli)
    if file is None:
        raise PolicyError(no_policy_message(cli=cli))
    document, problems = read_policy_document(file)
    policy = Policy.from_dict(document, source=file, env=source_env, _problems=problems)
    return replace(policy, file=path_as_written(file))


def resolve_policy(
    policy: Any = None, *, env: Optional[Mapping[str, str]] = None, cli: bool = False
) -> Policy:
    """A :class:`Policy` from what a component was given: a Policy as it is,
    a path (or None) through :func:`load_policy`, a dict through
    :meth:`Policy.from_dict`, and :class:`Rules` through the same loader."""
    if isinstance(policy, Policy):
        return policy
    if isinstance(policy, Rules):
        return policy.policy(env=env)
    if isinstance(policy, Mapping):
        return Policy.from_dict(policy, env=env)
    if policy is None or isinstance(policy, (str, os.PathLike)):
        return load_policy(None if policy is None else os.fspath(policy), env=env, cli=cli)
    raise PolicyError(f"a policy is a Policy, Rules, a path or a dict, not {type(policy).__name__}")


def grant_too_long(windows: Any, limit: Optional[float]) -> Optional[int]:
    """Which grant breaks ``credential.maxGrantLifetime``.

    ``windows`` holds one ``(validFrom, validUntil)`` pair per grant, root
    first. A grant breaks the limit when it lasts longer than ``limit``
    seconds, or when its start or end is missing or unreadable, because then
    nobody can say how long it lasts. A grant that lasts exactly ``limit`` is
    fine. The test vectors in ``test-vectors/grant-lifetime`` hold every
    language to the same answers.

    Args:
      windows: the grants' validity windows, root first.
      limit: the policy's ``max_grant_lifetime`` in seconds, or None.

    Returns:
      The index of the first grant that breaks the limit, or None when every
      grant keeps it (always None when there is no limit).

    Example:
      ```python
      from vouch.policy import grant_too_long

      windows = [("2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z")]
      print(grant_too_long(windows, 30 * 86400))  # 0
      ```
    """
    if limit is None:
        return None
    from vouch.timefmt import parse_protocol_time_ns

    most = int(limit) * 1_000_000_000
    for index, (valid_from, valid_until) in enumerate(windows):
        try:
            span = parse_protocol_time_ns(valid_until) - parse_protocol_time_ns(valid_from)
        except ValueError:  # a window that cannot be read has no known length
            return index
        if span > most:
            return index
    return None


def check_signer(policy: Policy, did: str) -> None:
    """The start-up check of a signer (the sidecar, the MCP signer server).

    Raises:
      PolicyError: the rules say nothing about the signer's own DID and
        ``signing.allowAnyAction`` is off, so it would refuse everything.
    """
    if not policy.signer_may_sign(did):
        shown = _cut(did)
        star = (
            ' (a "*" rule is for the callers in "trust", and this DID is not one)'
            if policy.rules.by_did.get(ANY)
            else ""
        )
        raise PolicyError(
            f"the signer has no rules for its own DID {shown}{star}. Add what it may sign to "
            f'"rules", for example {{"did": "{shown}", "allow": [{{"action": "read_report", '
            '"target": "files", "resource": "reports/**"}]}'
        )


def check_vitals(policy: Policy) -> VitalsPolicy:
    """The start-up check of ``vouch vitals``.

    Raises:
      PolicyError: the policy has no ``heartbeat.vitalsService`` section.
    """
    if policy.heartbeat.vitals_service is None:
        raise PolicyError("the vitals service needs heartbeat.vitalsService")
    return policy.heartbeat.vitals_service


def policy_schema() -> Dict[str, Any]:
    """The JSON Schema of a version 1 policy, as shipped in the package."""
    with open(schema_path(), encoding="utf-8") as handle:
        return json.load(handle)


def replay_store_for(policy: Policy) -> Optional[Any]:
    """The replay store ``policy.network.replayStore`` names: None for
    ``memory`` (the process-wide default store), else a Redis store, pinged
    once.

    Raises:
      PolicyError: the store cannot be reached. The URL is never echoed,
        since it can carry a password.
    """
    url = policy.network.replay_store
    if url == "memory":
        return None
    try:
        import redis  # type: ignore[import-not-found]
    except ImportError:
        raise PolicyError(
            "network.replayStore names a Redis store, which needs the redis package: "
            "pip install redis. Refusing to start without the shared replay store."
        ) from None
    from vouch.replay import RedisReplayStore

    try:
        client = redis.Redis.from_url(url)
    except Exception as exc:  # noqa: BLE001 - never echo the URL
        raise PolicyError(
            f"network.replayStore is not a usable Redis URL ({type(exc).__name__})"
        ) from None
    try:
        answered = client.ping()
    except Exception as exc:  # noqa: BLE001 - never echo the URL
        raise PolicyError(
            f"the replay store did not answer ({type(exc).__name__}). "
            "Refusing to start without the shared replay store."
        ) from None
    if answered is False:
        raise PolicyError(
            "the replay store did not answer. Refusing to start without the shared replay store."
        )
    return RedisReplayStore(client)


def _json(document: Any) -> str:  # pragma: no cover - debugging aid
    return json.dumps(document, indent=2, sort_keys=True)


# Rules writes a policy document and reads it with Policy.from_dict above.
from vouch.policy._builder import Rules  # noqa: E402


def revoke(what: Any, *, policy: Any = None) -> Any:
    """Stop an agent, or one grant, at the server of ``policy``, from its next
    call on (new in 5.0.0). See :func:`vouch.policy.revoking.revoke`."""
    from vouch.policy.revoking import revoke as stop

    return stop(what, policy=policy)


def unrevoke(what: Any, *, policy: Any = None) -> Any:
    """Let an agent or a grant in again at the server of ``policy`` (new in
    5.0.0). See :func:`vouch.policy.revoking.unrevoke`."""
    from vouch.policy.revoking import unrevoke as let_in

    return let_in(what, policy=policy)


def revoked(*, policy: Any = None) -> Any:
    """What the server of ``policy`` has revoked (new in 5.0.0). See
    :func:`vouch.policy.revoking.revoked`."""
    from vouch.policy.revoking import revoked as listed

    return listed(policy=policy)
