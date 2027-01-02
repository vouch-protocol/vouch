"""The worker's side and the tool's side of a governed call.

The worker signs each call under its tool's task grant chain with a
Reasoned Action Proof justification (:func:`sign_governed_call`). At the
tool, :class:`TaskGrantGuard` decides the call.

What each side enforces:

- **The tool** (the security boundary). The :class:`vouch.guard.Guard`
  check: the chain from the owner verifies, each grant is no broader than
  the one above (a stated ``intent.amount`` within ``maxSpend`` included),
  the tool is one of the grant's actions, the credential commits to these
  exact arguments, it is within its window and the grant's (both with the
  policy's clock skew, 30 seconds unless ``credential.clockSkew`` says
  otherwise), nothing in the chain is revoked, it was not used before, and
  for a tier that asks for them a live live pass, minted under the
  worker's current authority epoch, and a fresh intent seal
  (:func:`tool_policy` sets these per tier). Then, before the credential
  is marked used: the last grant is a task grant from the governor of at
  most ``max_task_seconds``, with a ``rate`` whose window covers its
  lifetime; the arguments meet its rules
  for the tool; the amount argument, when the grant or the tool names one,
  equals ``intent.amount``; on a guard with an authority source (or given
  ``epochs``), the grant records exactly the worker's current authority
  epoch, so a raised epoch ends it on every tier, whatever live pass the
  worker holds; and a call is left under the grant's ``rate.limit``.
- **The tool does not check the justification.** On a tier without an
  intent seal a call needs none, and its evidence anchors are never
  resolved: the tool does not have the request they point into. A seal
  proves the justification was committed before the call, not that its
  anchors are honest.
- **The worker's signer** runs the grant's own rules before signing and
  raises on a call that breaks them. That is a courtesy for an honest
  worker, not a boundary: whoever holds the worker's key can sign anything,
  and the tool checks every call again.

Calls are counted per task grant, and a task grant names one tool. Each
call that passes every other check uses one, as the guard's last step, and a
refused call uses none. One refused before the guard marks its credential
used can be presented again. A call refused at the count (used up, or a
counter that could not answer) is noted, so presenting it again is refused
as already used. The count is kept by a use counter (:mod:`.uses`), in the
guard's replay store unless another is given, so a tool served by several
replicas needs a shared one, as its replay check already does.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from vouch import timefmt
from vouch.delegation.attenuation import parse_duration_seconds
from vouch.delegation.grants import grant_digest
from vouch._operator_grant import in_grant_currency
from vouch.guard import Call, Decision, Guard, Policy
from vouch.guard._engine import (
    DETAIL_FAILED,
    DETAIL_STORE_UNAVAILABLE,
    NOTE_ENDED,
    REASON_ALREADY_USED,
    REASON_AUTHORITY,
    REASON_DID_NOT_VERIFY,
    REASON_MISMATCH,
)
from vouch.guard._engine import DETAIL_GRANT_EPOCH, add_fixed_words, that_counts
from vouch.guard._epochs import grant_epoch_refusal
from vouch.guard._resource import args_digest
from vouch.replay import replay_expiry
from vouch.verifier import _has_ended, replay_identity

from vouch.profiles.governor._common import (
    attach_justification,
    ed25519_key,
    policy_trust,
    reasoned_action,
)
from vouch.profiles.governor.grants import (
    AMOUNTS_KEY,
    ARGUMENTS_KEY,
    CALL_RESOURCE,
    MAX_TASK_SECONDS,
    MAX_USES,
    CREDENTIAL_ARG,
    call_resource,
    check_arguments,
    is_amount,
)
from vouch.profiles.governor.uses import ReplayStoreUseCounter, answer, first_mark

DETAIL_NOT_TASK_GRANT = "not signed under a task grant from the governor"
DETAIL_ARGUMENTS = "arguments outside the task grant"
DETAIL_AMOUNT = "intent.amount does not match the amount argument"
DETAIL_CALLS = "the task grant's calls are used up"
DETAIL_RESERVED = f"the argument name {CREDENTIAL_ARG!r} is reserved"
# Fixed words, so a refused log line shows them as written.
add_fixed_words(
    DETAIL_NOT_TASK_GRANT, DETAIL_ARGUMENTS, DETAIL_AMOUNT, DETAIL_CALLS, DETAIL_RESERVED
)

_COUNTED = "tool-governor:counted:"
_USES = "tool-governor:uses:"


#: Each tier's freshness settings in :func:`tool_policy`, for a tier some
#: tool uses. Every tier writes its authority rule in full: a guard with an
#: authority source otherwise applies the tier's defaults, and the critical
#: default asks for a live co-sign at every call.
_TIERS: Dict[str, Dict[str, Any]] = {
    "routine": {},
    "sensitive": {"requireSession": True, "epoch": True},
    "critical": {"requireSession": True, "epoch": True},
}


def tool_policy(
    *,
    owner_did: str,
    target: str,
    tools: Mapping[str, str],
    vitals_dids: Sequence[str] = (),
    seal_max_age: str = "60s",
    keys: Optional[Mapping[str, Any]] = None,
    **sections: Any,
) -> Policy:
    """The guard policy for a tool that takes governed calls: trust the
    owner as root, require the full delegation chain, and give each tool in
    ``tools`` (``{tool: tier}``) its tier:

    - ``routine``: the guard's checks and the task grant, nothing live;
    - ``sensitive``: also a live live pass from ``vitals_dids``,
      minted under the worker's current authority epoch;
    - ``critical``: also a fresh intent seal from the escrow, at most
      ``seal_max_age`` old.

    Every tier's authority rule is written in full: the epoch is checked on
    a sensitive or critical tier that some tool uses, and no tier asks for
    a live authority co-sign. A tier no tool uses checks nothing. The epoch
    check needs an authority source on the guard
    (:class:`~vouch.profiles.governor.AuthorityEpochs`); the guard refuses to
    start without one. A credential needs both proofs, Ed25519 and
    ML-DSA, under the default rule. ``keys`` pins the keys of the owner,
    the governor and the worker (``{did: {"ed25519": ..., "mldsa": ...}}``,
    as ``trust.keys``): a did:key names only its Ed25519 key, so the guard
    finds a did:key's ML-DSA key here. Other policy sections
    (``credential``, ``network``, ...) pass through.

    Raises:
      ValueError: no tool, a tier that is not one of the three, or a
        sensitive or critical tool without vitals services.
    """
    if not tools or not all(isinstance(t, str) and t for t in tools):
        raise ValueError("tools maps at least one tool name to its tier")
    if any(tier not in _TIERS for tier in tools.values()):
        raise ValueError(f"each tier is one of {', '.join(_TIERS)}")
    live = any(tier != "routine" for tier in tools.values())
    if live and not vitals_dids:
        raise ValueError("a sensitive or critical tool needs vitals_dids")
    used = set(tools.values())
    tiers: Dict[str, Dict[str, Any]] = {}
    for name, settings in _TIERS.items():
        tier = {k: v for k, v in settings.items() if k != "epoch"} if name in used else {}
        if name == "routine" and name in used and vitals_dids:
            # A routine tool asks for nothing live, so the policy says so.
            tier["requireSession"] = False
        epoch = bool(settings.get("epoch")) and name in used
        tier["authority"] = {"enforceEpoch": epoch, "requireLiveCosign": False}
        tiers[name] = tier
    if "critical" in used:
        tiers["critical"]["intentSealMaxAge"] = seal_max_age
    document: Dict[str, Any] = {
        "version": 1,
        "target": target,
        "trust": policy_trust(owner_did, keys),
        "checks": {"chain": "required"},
        "freshness": {"tiers": tiers},
        "rules": [
            {
                "did": "*",
                "allow": [
                    {"action": tool, "resource": CALL_RESOURCE + "/**", "tier": tier}
                    for tool, tier in sorted(tools.items())
                ],
            }
        ],
    }
    if vitals_dids:
        document["heartbeat"] = {"vitals": list(vitals_dids)}
    document.update(sections)
    return Policy.from_dict(document)


@dataclass(frozen=True)
class GovernedCall:
    """A signed call and its Reasoned Action Proof."""

    credential: Dict[str, Any]
    reasoned_action: Dict[str, Any]


def _task_policy(grant: Any) -> Dict[str, Any]:
    last = grant[-1] if isinstance(grant, (list, tuple)) and grant else grant
    try:
        policy = last["credentialSubject"]["intent"]["policy"]
    except (KeyError, TypeError, IndexError):
        return {}
    return policy if isinstance(policy, dict) else {}


def _entry(policy: Mapping[str, Any], key: str, tool: str) -> Any:
    table = policy.get(key)
    return table.get(tool) if isinstance(table, dict) else None


def sign_governed_call(
    worker_signer: Any,
    grant: Any,
    tool: str,
    arguments: Mapping[str, Any],
    *,
    target: str,
    anchors: List[Dict[str, Any]],
    escrow: Any = None,
    valid_seconds: int = 60,
    clock: Optional[Callable[[], datetime]] = None,
) -> GovernedCall:
    """The worker signs one call under ``grant``, the task grant chain
    issued for ``tool`` (``TaskPlan.grants[tool]``).

    The credential binds the tool and the exact arguments, and states
    ``intent.amount`` when the grant names the tool's amount argument, or
    ``0`` for a tool that spends nothing under a grant with ``maxSpend``
    (under a spend cap every action states its amount).
    ``anchors`` (evidence anchors,
    :func:`vouch.profiles.reasoning.evidence_anchor`) say why; they go into
    a Reasoned Action Proof, whose justification block the credential
    carries. With ``escrow`` the justification is sealed before the call is
    signed, which a critical tier requires. The escrow stamps the seal with
    its own clock, so in a deployment it runs outside the worker's runtime:
    an escrow the worker controls lets a compromised worker date its own
    seals. (:class:`vouch.profiles.reasoning.LocalEscrow` in the worker's
    process is for tests.) ``clock`` (returning an aware datetime) replaces
    the worker's clock.

    Before signing, the call is checked against the grant's own rules for
    ``tool``. That is a courtesy for an honest worker, not a security
    boundary: the tool checks every call again.

    Raises:
      ValueError: the call breaks the grant's rules or reaches outside the
        grant (the signer refuses it), the arguments have no JSON form or use
        the reserved name ``credential``, the amount argument is missing or
        not a number of zero or more, the anchors are empty, or the signer is
        not a local Ed25519 signer.
    """
    ed25519_key(worker_signer)
    if not isinstance(arguments, Mapping):
        raise ValueError("arguments must be a mapping")
    resource = call_resource(arguments)
    policy = _task_policy(grant)
    problem = check_arguments(_entry(policy, ARGUMENTS_KEY, tool), arguments)
    if problem is not None:
        raise ValueError(f"{tool}: the arguments are outside the task grant ({problem})")
    intent: Dict[str, Any] = {"action": tool, "target": target, "resource": resource}
    name = _entry(policy, AMOUNTS_KEY, tool)
    if name is not None:
        if not is_amount(arguments.get(name)):
            raise ValueError(f"{tool}.{name}: the amount must be a number of zero or more")
        intent["amount"] = arguments[name]
    elif "maxSpend" in policy:
        intent["amount"] = 0  # under a spend cap a call states what it spends: nothing
    # The amount is in the grant's currency, and the reasoning says so too.
    intent = in_grant_currency(grant, intent)
    reasoned, act_at = reasoned_action(worker_signer, intent, anchors, escrow=escrow, clock=clock)
    credential = worker_signer.sign(
        intent, parent_credential=grant, valid_seconds=valid_seconds, valid_from=act_at
    )
    return GovernedCall(attach_justification(credential, worker_signer, reasoned), reasoned)


class TaskGrantGuard:
    """The check at the tool for calls made under task grants (see the
    module docs for exactly what it enforces).

    Args:
      guard: the tool's guard. Its policy names the owner in
        ``trust.roots``, and gives each tool its consequence tier; a tier
        whose freshness settings require a live pass
        (``requireSession``) or an intent seal (``intentSealMaxAge``) then
        requires them here. Its ``credential.clockSkew`` is how long past
        its end a grant is still honoured.
      governor_did: the governor whose task grants this tool accepts.
      max_task_seconds: the longest task grant accepted.
      amounts: the tool's own word on which argument of a tool is the
        amount it spends, ``{tool: argument}``. It holds whatever the task
        grant says, so a governor cannot drop a cap by not naming one.
      use_counter: where calls are counted (:class:`.uses.UseCounter`);
        the guard's replay store, through
        :class:`.uses.ReplayStoreUseCounter`, when None.
      epochs: the worker epochs the governor publishes
        (:class:`~vouch.profiles.governor.AuthorityEpochs`). A call is then
        refused unless its task grant records exactly the worker's current
        epoch (``issue_task_grant(worker_epoch=...)``), on every tier, so a
        raised epoch ends the worker's earlier grants for good, and its older
        live passes too. A grant that records no epoch, a worker whose epoch
        this tool has not seen, and a grant ahead of the tool's epoch are
        refused too (the governor publishes before it issues:
        :class:`~vouch.profiles.governor.IssuingEpochs`). When ``guard`` has
        an authority source (a tier checks the epoch, or cancels are in
        use), this check is always on, and ``epochs`` defaults to that
        source. A guard without one (routine tools, verified offline with
        nothing live) checks grant epochs only when given ``epochs``.
    """

    def __init__(
        self,
        guard: Guard,
        *,
        governor_did: str,
        max_task_seconds: int = MAX_TASK_SECONDS,
        amounts: Optional[Mapping[str, str]] = None,
        use_counter: Any = None,
        epochs: Any = None,
    ) -> None:
        if not isinstance(guard, Guard):
            raise ValueError("guard must be a vouch.guard.Guard")
        if not isinstance(governor_did, str) or not governor_did:
            raise ValueError("governor_did is required")
        amounts = dict(amounts or {})
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in amounts.items()):
            raise ValueError("amounts maps tool names to argument names")
        counter = use_counter
        if counter is None:
            counter = ReplayStoreUseCounter(guard.replay_store)
        if not callable(getattr(counter, "check_and_increment_sync", None)):
            raise ValueError("a use counter has check_and_increment_sync")
        source = getattr(guard, "_authority_source", None)
        if epochs is None and source is not None:
            epochs = source  # cancels are in use here, so grant epochs are checked too
        if epochs is not None and not callable(getattr(epochs, "epoch", None)):
            raise ValueError(
                "epochs answers epoch(worker_did), as AuthorityEpochs does; a guard with an "
                "authority source checks task grant epochs, so pass epochs= if it cannot"
            )
        self._guard = guard
        self._governor = governor_did
        self._max_seconds = max_task_seconds
        self._amounts = amounts
        self._counter = counter
        # The core guard already checks the grant epochs of every call
        # against its own source, before this check runs; check here only
        # against a source it does not have.
        self._epochs = None if epochs is getattr(guard, "_epochs", None) else epochs

    def check(
        self,
        credential: Any,
        tool: str,
        arguments: Any,
        *,
        live_pass: Any = None,
    ) -> Decision:
        """Decide one call; never raises. ``arguments`` are the tool's
        arguments alone: the credential travels apart, and an argument named
        ``credential`` is refused. A call refused here uses none of the
        grant's calls, and one refused before the guard marks its credential
        used can be sent again."""
        if not isinstance(arguments, Mapping) or not isinstance(tool, str):
            name = tool if isinstance(tool, str) else "-"
            return self._guard.check(credential, Call(name, "", resource_error="arguments"))
        if CREDENTIAL_ARG in arguments:
            return self._guard.check(credential, Call(tool, "", resource_error=DETAIL_RESERVED))
        payload = dict(arguments)
        try:
            resource, error = call_resource(payload), None
        except ValueError:
            resource, error = "", "ValueError"
        call = Call(
            tool,
            resource,
            live_pass=live_pass,
            log_args=args_digest(payload) if error is None else "args=-",
            resource_error=error,
            # A task grant counts for who signed it, so the guard checks the
            # governor with a key it knows, wherever in the chain it stands.
            callers_by_name=(self._governor,),
        )
        # The grant's rule is asked in the guard's last check, and one of its
        # calls is taken in the guard's take, after the credential is marked
        # used and checked again: a call refused at any step takes no call.
        counting: Dict[str, Any] = {}

        def then(decision: Decision, listed: Optional[str]) -> Optional[Decision]:
            refusal = self._refusal(decision, tool, payload, listed)
            if refusal is None and self._ended(decision):
                # Ended while it was checked: refused before the guard marks
                # it used, as the count would refuse it.
                refusal = self._ended_refusal(decision)
            if refusal is None:
                counting["decision"] = decision
            return refusal

        def take() -> Optional[Decision]:
            decision = counting.get("decision")
            if decision is None:
                return Decision(False, REASON_DID_NOT_VERIFY, DETAIL_FAILED)
            refusal = self._count(decision, decision.passport.delegation_chain[-1])
            counting["taken"] = refusal is None
            return refusal

        decision = self._guard._checked(credential, call, then=then, take=take)
        if decision.allowed and counting.get("taken") is not True:
            # Never a yes that did not take one of the grant's calls.
            return Decision(False, REASON_DID_NOT_VERIFY, DETAIL_FAILED, issuer=decision.issuer)
        return decision

    def _refusal(
        self,
        decision: Decision,
        tool: str,
        arguments: Mapping[str, Any],
        listed: Optional[str],
    ) -> Optional[Decision]:
        chain = decision.passport.delegation_chain or []
        task = chain[-1] if chain else None
        if task is None or task.issuer != self._governor or not self._short(task):
            return Decision(False, REASON_MISMATCH, DETAIL_NOT_TASK_GRANT, issuer=decision.issuer)
        policy = task.intent.get("policy")
        policy = policy if isinstance(policy, dict) else {}
        if self._epochs is not None:
            links = [(link.subject, link.intent) for link in chain]
            problem = grant_epoch_refusal(links, that_counts(self._epochs, listed).epoch)
            if problem is not None:
                return Decision(
                    False,
                    REASON_AUTHORITY,
                    DETAIL_GRANT_EPOCH,
                    issuer=decision.issuer,
                    note=problem,
                )
        problem = check_arguments(_entry(policy, ARGUMENTS_KEY, tool), arguments)
        if problem is not None:
            return Decision(
                False, REASON_MISMATCH, DETAIL_ARGUMENTS, issuer=decision.issuer, note=problem
            )
        problem = self._amount_problem(policy, decision.passport.intent or {}, tool, arguments)
        if problem is not None:
            return Decision(
                False, REASON_MISMATCH, DETAIL_AMOUNT, issuer=decision.issuer, note=problem
            )
        return None

    def _amount_problem(
        self,
        policy: Mapping[str, Any],
        intent: Mapping[str, Any],
        tool: str,
        arguments: Mapping[str, Any],
    ) -> Optional[str]:
        names = {_entry(policy, AMOUNTS_KEY, tool), self._amounts.get(tool)} - {None}
        if not names:
            return None
        if len(names) > 1:
            return "amount_argument_differs"
        name = names.pop()
        stated, given = intent.get("amount"), arguments.get(name)
        if not is_amount(stated):
            return "amount_missing" if "amount" not in intent else "amount_malformed"
        if not is_amount(given) or stated != given:
            return "amount_differs"
        return None

    def _ended(self, decision: Decision) -> bool:
        raw = decision.passport.raw_credential
        return _has_ended(raw, self._guard._now(), self._guard.policy.credential.clock_skew)

    @staticmethod
    def _ended_refusal(decision: Decision) -> Decision:
        return Decision(
            False, REASON_DID_NOT_VERIFY, DETAIL_FAILED, issuer=decision.issuer, note=NOTE_ENDED
        )

    def _count(self, decision: Decision, task: Any) -> Optional[Decision]:
        """Use one of the task grant's calls, as the guard's last step. The
        credential is noted first, so the same credential never uses two."""
        limit = self._limit(task)
        if limit is None:
            return Decision(
                False, REASON_MISMATCH, DETAIL_NOT_TASK_GRANT, issuer=decision.issuer, note="rate"
            )
        raw = decision.passport.raw_credential
        try:
            digest = grant_digest(
                raw["credentialSubject"]["delegationChain"][-1]["parentCredential"]
            )
            skew = self._guard.policy.credential.clock_skew
            moment = self._guard._now()
            ended = Decision(
                False, REASON_DID_NOT_VERIFY, DETAIL_FAILED, issuer=decision.issuer, note=NOTE_ENDED
            )
            # First, since the replay identity of an ended proof cannot be
            # read: a credential that ended while it was being checked uses
            # no call.
            if _has_ended(raw, moment, skew):
                return ended
            key, until = replay_identity(raw, skew, moment)
            # The count lasts as long as a replay entry for the grant, plus a minute.
            keep = replay_expiry(task.valid_until, skew) + 60
            now = moment.timestamp()
            if not first_mark(self._guard.replay_store, _COUNTED + key, until, now):
                return Decision(False, REASON_ALREADY_USED, issuer=decision.issuer)
            used = answer(self._counter.check_and_increment_sync(_USES + digest, limit, keep, now))
            # The counter takes time too: one that ended while it answered is
            # refused here, the same answer the guard gives next.
            if _has_ended(raw, self._guard._now(), skew):
                return ended
        except Exception as exc:  # noqa: BLE001 - a store that cannot answer refuses
            return Decision(
                False,
                REASON_DID_NOT_VERIFY,
                DETAIL_STORE_UNAVAILABLE,
                issuer=decision.issuer,
                note=type(exc).__name__,
            )
        if used:
            return None
        return Decision(
            False, REASON_MISMATCH, DETAIL_CALLS, issuer=decision.issuer, note=f"limit={limit}"
        )

    def _limit(self, task: Any) -> Optional[int]:
        """The task grant's ``rate.limit``, when its rate is well formed and
        its window covers the grant's lifetime; else None."""
        rate = task.intent.get("rate")
        if not isinstance(rate, dict):
            return None
        limit = rate.get("limit")
        if isinstance(limit, bool) or not isinstance(limit, int):
            return None
        if not 0 < limit <= MAX_USES:
            return None
        try:
            window = parse_duration_seconds(rate.get("window"))
            start = timefmt.parse_protocol_time(task.valid_from)
            end = timefmt.parse_protocol_time(task.valid_until)
        except (TypeError, ValueError, timefmt.ProtocolTimeError):
            return None
        return limit if window >= (end - start).total_seconds() else None

    def _short(self, link: Any) -> bool:
        try:
            start: datetime = timefmt.parse_protocol_time(link.valid_from)
            end: datetime = timefmt.parse_protocol_time(link.valid_until)
        except (TypeError, timefmt.ProtocolTimeError):
            return False
        return (end - start).total_seconds() <= self._max_seconds
