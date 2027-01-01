"""The guard engine: one decision function for every adapter.

``Guard(policy).check(credential, call)`` answers whether one call may run.
Every adapter (MCP, plain functions, FastAPI, Hasura, A2A, OpenAI) finds the
credential, builds the :class:`Call` and calls this; none of them decides
anything itself.

The steps, in order. The first failure wins.

1. Read the credential (size cap, nesting limit, must be a JSON object).
2. Check the claimed issuer against ``policy.trust``, before anything is
   fetched.
3. Check the claimed intent is exactly this call (action, target, resource),
   and is not a delegation grant.
4. Check the validity window against the lifetime cap, and the delegation
   chain rules (a chain is required when roots are set; a chain-less
   credential only from a root).
5. Ask the rules on the claimed values. When they refuse, verify without
   using the credential up: a genuine credential gets the rules' reason, one
   that does not verify gets its verification failure (the rules' reason
   goes to the log only).
6. Verify: proofs, issuer binding, window, delegation chain from the trusted
   roots, and revocation of the credential and every grant (status lists no
   older than the tier allows).
7. Check the verified values again (steps 3 and 4), and ask the rules again
   with the verified issuer.
8. The tier's freshness checks: live pass, trust threshold, authority.
9. Read the clock again, since looking things up takes time: a credential,
   grant, status list, live pass, authority state, intent seal or
   workspace binding that ended meanwhile is refused.
   Mark the credential used, last: one atomic check-and-mark. Then read the
   clock once more, since the store takes time too.
10. Allow.

Every refusal is a fixed string (see the ``REASON_`` and ``DETAIL_``
constants). Nothing fetched is ever echoed, and the arguments are never
logged, only a digest. A refusal also carries ``help``: one or two plain
sentences from the help table on what to do next, and ``code``: one fixed word
for a refused chain of grants or a credential used again.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import ipaddress
import json
import logging
import math
import os
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import (
    Any,
    Callable,
    Collection,
    Container,
    Dict,
    Iterable,
    List,
    Iterator,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from vouch import _forksafe, timefmt
from vouch._help import _KeepsCode, code_for, help_for, verifier_help_case
from vouch._template import TemplateError
from vouch.exceptions import PolicyError
from vouch.net.hosts import check_list_url, check_plain_https, did_host, host_listed
from vouch.policy import (
    MAX_GRANT_LIFETIME_LIMIT,
    MAX_LIFETIME_LIMIT,
    MIN_GRANT_LIFETIME,
    Policy,
    grant_too_long,
    replay_store_for,
)
from vouch.policy._names import callers_by_name, names_document
from vouch.policy._revoked import RevokedList, refused_by
from vouch.policy.rules import (
    REASON_INVALID_RESOURCE,
    REASON_MALFORMED_RULES,
    REASON_NO_MATCHING_RULE,
    REASON_RESOURCE_OUTSIDE_SCOPE,
    REASON_UNKNOWN_DID,
    TIERS,
)

from vouch.guard._epochs import NOTE_AHEAD, SourceEpochs, grant_epoch_refusal
from vouch.guard._freshness import AuthoritySource, freshness_refusal, intent_refusal
from vouch.guard._resource import WHOLE_NUMBER_KIND
from vouch.status.authority import epochs_left_out
from vouch.guard._resource import STAR_FROM_FUNCTION

logger = logging.getLogger("vouch.guard")

__all__ = [
    "Call",
    "Decision",
    "Guard",
    "REASONS",
]

# -- the refusal vocabulary (shared with the TypeScript engine) ----------------

REASON_NO_CREDENTIAL = "no credential"
REASON_NOT_READABLE = "credential not readable"
REASON_BODY_TOO_LARGE = "request body too large"
REASON_UNTRUSTED_ISSUER = "untrusted issuer"
#: Follows the issuer's DID when the policy trusts roots and the caller has no grant.
NO_GRANT = ", with no grant from a trusted root"
REASON_DID_NOT_VERIFY = "credential did not verify"
REASON_MISMATCH = "credential does not match request"
REASON_ALREADY_USED = "credential already used"
REASON_REVOKED = "credential revoked"
#: The policy requires an audit entry for each call, and this one could not
#: be written (new in 5.0.0).
REASON_AUDIT_NOT_WRITTEN = "audit not written"
REASON_SUSPENDED = "credential suspended"
REASON_STATUS_UNAVAILABLE = "revocation status unavailable"
REASON_GRANT_REVOKED = "grant revoked"
REASON_GRANT_SUSPENDED = "grant suspended"
REASON_GRANT_STATUS_UNAVAILABLE = "grant status unavailable"
REASON_NOT_PROTECTED = "tool is not protected"
REASON_BUSY = "too many credential checks in progress"
REASON_BUSY_ISSUER = "too many credential checks in progress for this issuer"
REASON_NO_SESSION = "no live session"
REASON_LOW_TRUST = "trust below threshold"
REASON_AUTHORITY = "authority not fresh"
REASON_INTENT = "intent not fresh"

# Details under "credential not readable".
DETAIL_NOT_JSON = "not valid JSON"
DETAIL_TOO_DEEP = "nested too deeply"
DETAIL_NOT_OBJECT = "credential must be a JSON object"
DETAIL_TOO_LARGE = "credential too large"
#: The verifier's reason when a signer this server names itself was checked
#: with no key of the server's own (the core's decision::MISSING_MLDSA_KEY).
_REASON_NAMED_SIGNER = "missing_mldsa_key"
# Details under "credential did not verify".
DETAIL_NO_ISSUER = "no issuer"
DETAIL_FAILED = "signature, issuer binding, or validity window failed"
#: For the log only.
NOTE_ENDED = "the credential ended while it was being checked"
#: The log note when a status list stops counting while the call is checked.
NOTE_LIST_ENDED = "a status list stopped counting while the call was being checked"
#: What the verifier says when a credential, a proof or a grant has ended.
_END_REASONS = frozenset({"the credential expired", "a proof expired", "delegation_expired"})
# The verifier's causes for a refusal over the validity window: whether the
# signature holds. A credential that ended during the check keeps its own note.
_WINDOW_CAUSES = frozenset({"the signature holds", "the signature does not hold"})
DETAIL_CHAIN_REQUIRED = "delegation chain required"
DETAIL_CHAIN_UNTRUSTED = "delegation chain is not trusted"
DETAIL_SCOPE = "scope exceeds the delegating grant"
DETAIL_GRANT_EXPIRED = "a delegating grant has expired"
DETAIL_GRANT_NOT_YET_VALID = "a delegating grant is not valid yet"
DETAIL_GRANT_WINDOW = "validity window reaches outside the delegating grant's"
DETAIL_LIFETIME = "validity window is longer than this server accepts"
#: Details under "no live session", from the core (live_pass_detail).
DETAIL_PASS_MISSING = "no live pass came with the call"
DETAIL_PASS_EXPIRED = "the live pass has expired"
DETAIL_PASS_NOT_YET = "the live pass is not valid yet"
DETAIL_PASS_OTHER = "the live pass is not for this identity"
DETAIL_PASS_FAILED = "the live pass did not verify"
DETAIL_GRANT_LIFETIME = "a grant in the chain lasts longer than this server accepts"
DETAIL_STORE_UNAVAILABLE = "replay store unavailable"
# Details under "credential does not match request".
DETAIL_GRANT = "a delegation grant is not a call credential"
DETAIL_NOT_CANONICAL = "arguments cannot be canonicalized"
DETAIL_TEMPLATE = "an argument does not fit the resource template"
#: A ``resource=`` function gave text with ``*``: no template is involved.
DETAIL_STAR_FROM_FUNCTION = STAR_FROM_FUNCTION
#: A replica handed on what it may not (the core's DETAIL_REPLICA).
DETAIL_REPLICA = "a copy of an agent cannot hand this on: ask the agent it was copied from"
#: A signed call (check_call) that is not {action, arguments, credential}.
DETAIL_SIGNED_CALL = (
    "a signed call holds a tool name, its arguments and a credential, and nothing else"
)
DETAIL_RESOURCE = "intent.resource does not match these arguments"
# Detail under "tool is not protected".
DETAIL_NO_TARGET = "the policy has no target, the name callers sign for"
DETAIL_OWN_CREDENTIAL = (
    "the tool has a `credential` argument of its own, and the guard reads the caller's "
    "credential there: remove the tool's argument or give it another name"
)
DETAIL_AMOUNT = "intent.amount does not match the amount this call spends"
DETAIL_CALL_AMOUNT = "the call's amount is not a finite number the guard can compare"
# Details for a refusal by this server's own revoked list.
DETAIL_REVOKED_AGENT = "this server revoked the agent, or one above it"
DETAIL_REVOKED_GRANT = "this server revoked it"
DETAIL_REVOKED_LIST = "this server's revoked list cannot be used"
# Detail under "authority not fresh".
DETAIL_GRANT_EPOCH = "a delegating grant is not under its delegate's current authority epoch"
#: The server reads which workspace a call comes from, and its guard was built
#: without ``spiffe=``.
DETAIL_NO_WORKSPACE_CHECK = "this server does not check which workspace a call comes from"

#: The reasons the rules give. A note may name one of these.
_RULE_REASONS = (
    REASON_UNKNOWN_DID,
    REASON_NO_MATCHING_RULE,
    REASON_RESOURCE_OUTSIDE_SCOPE,
    REASON_INVALID_RESOURCE,
    REASON_MALFORMED_RULES,
)
#: Every reason a guard can give (the rules' reasons included).
REASONS = (
    REASON_NO_CREDENTIAL,
    REASON_NOT_READABLE,
    REASON_BODY_TOO_LARGE,
    REASON_UNTRUSTED_ISSUER,
    REASON_DID_NOT_VERIFY,
    REASON_MISMATCH,
    REASON_ALREADY_USED,
    REASON_REVOKED,
    REASON_SUSPENDED,
    REASON_STATUS_UNAVAILABLE,
    REASON_GRANT_REVOKED,
    REASON_GRANT_SUSPENDED,
    REASON_GRANT_STATUS_UNAVAILABLE,
    REASON_NOT_PROTECTED,
    REASON_BUSY,
    REASON_BUSY_ISSUER,
    REASON_NO_SESSION,
    REASON_LOW_TRUST,
    REASON_AUTHORITY,
    REASON_INTENT,
    REASON_AUDIT_NOT_WRITTEN,
    *_RULE_REASONS,
)

# What the verifier says when the replay store could not answer.
_STORE_FAILURES = frozenset(
    ("the replay store could not answer", "the replay store has no synchronous check-and-mark")
)
_STATUS_REFUSALS = {
    "revoked": REASON_REVOKED,
    "suspended": REASON_SUSPENDED,
    "status_unavailable": REASON_STATUS_UNAVAILABLE,
    "delegation_revoked": REASON_GRANT_REVOKED,
    "delegation_suspended": REASON_GRANT_SUSPENDED,
    "delegation_status_unavailable": REASON_GRANT_STATUS_UNAVAILABLE,
    # This server's own revoked list (vouch revoke).
    "revoked_here:agent": REASON_REVOKED,
    "revoked_here:grant": REASON_GRANT_REVOKED,
    "revoked_list_unavailable": REASON_STATUS_UNAVAILABLE,
    "this credential was already used": REASON_ALREADY_USED,
}
_REVOKED_HERE = {
    "revoked_here:agent": DETAIL_REVOKED_AGENT,
    "revoked_here:grant": DETAIL_REVOKED_GRANT,
    "revoked_list_unavailable": DETAIL_REVOKED_LIST,
}


@dataclass(frozen=True)
class Call:
    """One call, as the guard sees it.

    Attributes:
      action: the tool name, the route's action, ``operate`` for a card.
      resource: the string the credential's ``intent.resource`` must equal.
      resource_as_sent: a second text for the same call that counts too: its
        arguments as the caller sent them, before defaults were filled in.
      target: the target the credential must name; None means the policy's.
      transport: ``mcp``, ``http``, ``function``, ``hasura``, ``a2a`` or ``openai``.
      consume: mark the credential used when allowed (False only for
        published documents such as A2A cards).
      tier: the consequence tier; None means the allowing rule's, else the
        policy's default.
      live_pass: a LivePass that came with the call.
      log_resource: what the decision log line shows for what the call acts
        on. A refused line shows its digest. With ``log_args`` set, None
        means the line shows the arguments' digest alone.
      log_args: the digest of the call's arguments (``args=sha256:...``, or
        ``args=-``), set by an adapter that has one. Both lines show it after
        the resource, as it is.
      resource_error: set by an adapter that could not compute the resource
        (the error's type name, for the log only).
      peer_spiffe_id: the caller's SPIFFE ID, read from its verified mTLS
        certificate (``vouch.identity.spiffe.peer_spiffe_id``). A guard
        built without ``spiffe=`` does not check it, so it refuses the call.
      spiffe_binding: a ``VouchSpiffeBinding`` that came with the call. Used
        only by a guard whose bindings accept presented ones.
      session_proof: the session proof that came beside the call: the call
        credential signed again by the session key its job pass names. A call
        under a card counted at a vitals service needs it.
      arguments: the call's arguments, as the caller sent them. A call under
        a job card signs their hash as its resource
        (``job:<card id>/sha256:<hex>``), and the job step matches the card's
        lines against them. Adapters that have them pass them.
      arguments_as_sent: the same arguments before defaults were filled in.
        A job call resource that hashes either set is the call's.
      takes: the names of the arguments the tool takes, when the adapter knows
        them. A call under a job card that has any other argument is refused:
        the tool would run without it, and the card may count by it. None
        (the default) checks nothing.
      takes_any: the tool takes arguments that are not in ``takes`` too, such
        as a function with ``**kwargs``. Nobody can say what it does with one
        of those. So when the job card goes by an argument, a call that sends
        one is refused. For a tool that names no argument at all (``takes`` is
        empty), a call may send the arguments the card's lines name.
      amount: what this call really spends, read by the tool from its own
        arguments. When set, the credential's ``intent.amount`` must equal it,
        so an agent cannot state a small amount and spend a large one. A
        number (not a bool) that is finite and at most 2**53 - 1 either way;
        anything else refuses the call. None (the default) compares nothing;
        a spend cap in the grant still needs the amount stated. Or a
        function that gives the number, which the guard calls only for a
        credential that passed every other check.
      callers_by_name: the DIDs your own code gives something to, outside the
        policy (a role for one DID, say). The guard checks a call by one of
        them as it does one by a DID its policy names. New in 5.1.0.

    Example:
      ```python
      from vouch import AgentIdentity, Call, Guard, Policy

      agent = AgentIdentity(persist=False)
      guard = Guard(Policy.from_dict({
          "version": 1,
          "target": "ledger",
          "trust": {"issuers": [agent.did]},
          "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": "accounts/**"}]}],
      }))
      credential = agent.sign(action="transfer", target="ledger", resource="accounts/7")
      decision = guard.check(credential, Call(action="transfer", resource="accounts/7"))
      print(decision.allowed)  # True
      ```
    """

    action: str
    resource: str
    target: Optional[str] = None
    transport: str = "function"
    consume: bool = True
    tier: Optional[str] = None
    live_pass: Optional[Any] = None
    log_resource: Optional[str] = None
    resource_error: Optional[str] = None
    peer_spiffe_id: Optional[str] = None
    spiffe_binding: Optional[Any] = field(default=None, repr=False, compare=False)
    session_proof: Optional[Any] = field(default=None, repr=False, compare=False)
    resource_as_sent: Optional[str] = None
    amount: Union[None, int, float, Callable[[], Union[int, float]]] = None
    log_args: Optional[str] = None
    arguments: Optional[Mapping[str, Any]] = field(default=None, repr=False, compare=False)
    arguments_as_sent: Optional[Mapping[str, Any]] = field(default=None, repr=False, compare=False)
    callers_by_name: Collection[str] = field(default=(), repr=False, compare=False)
    takes: Optional[Collection[str]] = field(default=None, repr=False, compare=False)
    takes_any: bool = field(default=False, repr=False, compare=False)


class _KeepsSigners(_KeepsCode):
    """Keeps who was checked on Ed25519 alone in a slot, outside the dataclass
    fields and ``vars()``, as :class:`_KeepsCode` keeps the code."""

    __slots__ = ("_one_signature",)

    def _keep_one_signature(self, dids: Iterable[str]) -> None:
        object.__setattr__(self, "_one_signature", tuple(dids))

    def __getstate__(self) -> Tuple[Any, ...]:
        state = super().__getstate__()
        dids = getattr(self, "_one_signature", ())
        return ("one_signature", dids, state, None) if dids else state

    def __setstate__(self, state: Any) -> None:
        dids: Any = ()
        if isinstance(state, tuple) and len(state) == 4 and state[0] == "one_signature":
            dids, state = state[1], state[2]
        super().__setstate__(state)
        named = isinstance(dids, tuple) and all(isinstance(did, str) for did in dids)
        self._keep_one_signature(dids if named else ())


@dataclass(frozen=True, init=False)
class Decision(_KeepsSigners):
    """The guard's answer. ``reason`` and ``detail`` are fixed strings.

    A refusal also has ``help``: what the caller can do next, in one or two
    plain sentences.

    A refused chain of grants, or a credential used again, also has ``code``:
    one fixed word that is spelled the same in every language, such as
    ``scope_exceeds_parent`` or ``nonce_replay``. It is None for every other
    refusal. ``code`` is for this server: its tests and its log. It can say
    more than ``reason`` and ``detail`` do, so do not send it to a caller.
    :meth:`refusal` gives the caller the code that fits the text it is sent.
    Read ``allowed`` to decide, never the code.

    For an allowed call under a job card, ``one_signature`` names the agents
    below the card that were checked on their Ed25519 signature alone: the
    record carries no other, or this guard has no ML-DSA key for them (``note``
    then says so, and so does the log). It is empty when every agent was
    checked on both. Pin an agent's ML-DSA key in ``trust.keys`` to require
    both from it.

    A code given here stays with the reason and detail it was given for.
    ``copy`` and ``pickle`` keep it. Any copy made with ``dataclasses.replace``
    or ``Decision(**vars(d))``, changed or not, reads its code again from its
    own reason and detail, and has an empty ``one_signature``.

    On the answer for a web request, ``looked_in_body`` says whether the guard
    looked for a credential in the request's body. When it is False, nobody
    checked a ``vouchProtocol`` member there, so do not use one. New in 5.1.0.

    Example:
      ```python
      from vouch import AgentIdentity, Call, Guard, Policy

      agent = AgentIdentity(persist=False)
      guard = Guard(Policy.from_dict({
          "version": 1,
          "target": "ledger",
          "trust": {"issuers": [agent.did]},
          "rules": [{"did": agent.did, "allow": [{"action": "read", "resource": "**"}]}],
      }))
      credential = agent.sign(action="read", target="ledger", resource="accounts/7")
      decision = guard.check(credential, Call(action="transfer", resource="accounts/7"))
      print(decision.allowed, decision.reason)  # False credential does not match request
      print(decision.help)  # The credential names a different action from the one called. ...
      ```
    """

    allowed: bool
    reason: Optional[str] = None
    detail: Optional[str] = None
    passport: Optional[Any] = field(default=None, repr=False)
    rule_id: Optional[str] = None
    issuer: Optional[str] = None
    note: Optional[str] = None
    looked_in_body: Optional[bool] = field(default=None, repr=False, compare=False)

    def __init__(
        self,
        allowed: bool,
        reason: Optional[str] = None,
        detail: Optional[str] = None,
        passport: Optional[Any] = None,
        rule_id: Optional[str] = None,
        issuer: Optional[str] = None,
        note: Optional[str] = None,
        code: Optional[str] = None,
        looked_in_body: Optional[bool] = None,
    ) -> None:
        values = {
            "allowed": allowed,
            "reason": reason,
            "detail": detail,
            "passport": passport,
            "rule_id": rule_id,
            "issuer": issuer,
            "note": note,
            "looked_in_body": looked_in_body,
        }
        for name, value in values.items():
            object.__setattr__(self, name, value)
        self._keep_code(code, reason, detail)

    @property
    def one_signature(self) -> Tuple[str, ...]:
        """The agents below the job card that were checked on Ed25519 alone."""
        return getattr(self, "_one_signature", ()) if self.allowed else ()

    @property
    def code(self) -> Optional[str]:
        """The fixed word for this refusal, always one from the list, or None."""
        return None if self.allowed else self._code_of(self.reason, self.detail)

    def __bool__(self) -> bool:
        return self.allowed

    @property
    def help(self) -> Optional[str]:
        """What to do next, in one or two plain sentences, for a refusal.

        The text comes from the help table for ``reason`` (and ``detail``,
        when it has a row of its own). When the guard or its adapter knows
        more, such as which check failed or that the tool is in the list the
        caller sees, the table's help for that case is used. It is fixed text, so it never repeats
        anything the caller sent. None when the call was allowed, or when the
        table has no help for this reason.
        """
        if self.allowed:
            return None
        return help_for(
            self.reason,
            self.detail,
            self._case_of(self.reason, self.detail),
            self._case_time_of(self.reason, self.detail),
        )

    def _sent_code(self) -> Optional[str]:
        """The code that goes with the reason and detail as they are worded."""
        return None if self.allowed else code_for(self.reason, self.detail)

    def refusal(self, name: str) -> Dict[str, Any]:
        """The structured refusal a transport sends back:
        ``{"error": "refused", "reason": ..., "tool": name, "detail": ...,
        "code": ..., "help": ...}`` (``detail`` left out when empty, ``code``
        and ``help`` when the table has none for this reason; ``help`` is
        always last). The code is the one for the reason and detail sent here,
        so it tells the caller nothing more than they do."""
        out: Dict[str, Any] = {"error": "refused", "reason": self.reason, "tool": name}
        if self.detail:
            out["detail"] = self.detail
        code = self._sent_code()
        if code is not None:
            out["code"] = code
        text = self.help
        if text is not None:
            out["help"] = text
        return out

    def refusal_text(self, name: str) -> str:
        """:meth:`refusal` as compact JSON."""
        return json.dumps(self.refusal(name), separators=(",", ":"))


def _deny(reason: str, detail: Optional[str] = None, **extra: Any) -> Decision:
    return Decision(False, reason, detail, **extra)


class Guard:
    """Decides whether a call may run, from one :class:`vouch.policy.Policy`.

    One guard owns its worker pool and busy limits. By default every guard
    and ``vouch.verify`` in the process share one in-memory replay store, so
    one credential is accepted once across all of them; give several
    processes one shared Redis store (``network.replayStore``).

    Args:
      policy: the policy.
      replay_store: a replay store object (wins over the policy's
        ``network.replayStore``).
      status_fetch: ``url -> status list credential``; by default status lists
        are fetched through the SSRF-safe fetcher.
      did_fetch: ``did -> DID document (dict)``; by default did:web documents
        are fetched through the SSRF-safe fetcher when the policy allows it.
      authority_source: what the authority freshness checks ask.
      clock: ``() -> datetime`` (timezone-aware), for tests.
      revocation_registry: optional DID revocation registry (anything with
        ``is_revoked(did)``, sync or async, such as
        ``vouch.status.registry.RevocationRegistry``), asked for the verified
        issuer and every DID in its chain before the credential is marked
        used. "Revoked" refuses as ``credential revoked``; no answer within
        ``network.fetchBudget``, or anything but True or False, as
        ``revocation status unavailable``. The check waits for the answer on
        its own thread. A Redis store needs a blocking client with a
        ``socket_timeout``; what that client, or a store of your own written
        as a plain function, spends on one question is limited by its own
        settings.
      spiffe: optional ``vouch.identity.spiffe.SpiffeBindings``. With it, a
        verified credential is accepted only when the call's
        ``peer_spiffe_id`` (the caller's mTLS SPIFFE ID) is the one a valid
        binding names for the credential's issuer; otherwise ``untrusted
        issuer`` with a fixed SPIFFE detail. Off when not given. An
        object of your own needs ``refusal(did, peer_spiffe_id, **more)``.
        Give it ``spiffe_ids(did)`` too, which returns the SPIFFE IDs you
        keep for that agent, or an empty list. An agent with an ID there
        needs a key you have for it yourself, or one that the root's own
        grant names. Without ``spiffe_ids`` that holds for every agent,
        except under a job card.
      escrow_key: the escrow's Ed25519 public key. A tier whose policy sets
        ``intentSealMaxAge`` accepts a call only when its credential carries
        an escrow receipt (``credentialSubject.justification.escrowReceipt``)
        that verifies under this key and whose ``depositedAt`` is recent
        enough (Section 11.9); without the key every call on such a tier is
        refused (``intent not fresh``).
      last_pulse: ``issuer DID -> protocol time or None``, the caller's last
        heartbeat pulse. With it, a seal made before that pulse is stale.
      epochs: the authority epochs this guard knows, anything with
        ``epoch(did) -> int or None`` (such as
        :class:`vouch.status.authority.AuthorityEpochs`). A delegated call is
        then accepted only when its grants hold their delegates' current
        epochs (``intent.delegateeEpoch``; :mod:`vouch.guard._epochs`), on
        every tier. The check is always on, with no way to turn it off, when
        the ``authority_source`` serves epochs: it has an ``epoch`` method
        (used as ``epochs``), or the policy writes a tier that checks the
        epoch (then ``epochs`` is the ``last_seen_epoch`` the source gives
        for a DID asked with no live pass). Otherwise it runs only when
        ``epochs`` is given, so a guard that verifies offline with nothing
        live needs nothing.
      identity: this guard's own ``AgentIdentity`` (a did:key). A job card
        whose ``watchedBy`` names it gets a report of each call this guard
        refuses as outside the card, sent to the card's vitals service on a
        thread of its own (``job_store`` must be a ``VitalsJobStore``). The
        vitals service checks each reported call again, and pauses an agent
        after three real tries. A report never holds up or changes an answer.
      audit: where the guard records each decision (new in 5.0.0). By
        default it writes one entry for each decision, allowed or refused,
        to ``vouch-audit.jsonl`` next to the policy file (or in the current
        folder), before the answer goes back, as the policy's ``audit``
        says. This wins over the policy: ``False`` records nothing, a path
        (or a :class:`vouch.AuditTrail` kept in a file) records there, and
        ``{"file": ..., "required": True}`` also refuses a call whose entry
        could not be written (``audit not written``), and waits until each
        entry is saved to disk. Read it with ``vouch history <DID>``. Entries
        never hold call arguments or secrets.

    Raises:
      PolicyError: the policy cannot protect anything as written, or a file
        named for the audit trail cannot be written.

    Example:
      ```python
      from vouch import AgentIdentity, Call, Guard, Policy

      agent = AgentIdentity(persist=False)
      guard = Guard(Policy.from_dict({
          "version": 1,
          "target": "ledger",
          "trust": {"issuers": [agent.did]},
          "rules": [{"did": agent.did, "allow": [{"action": "transfer", "resource": "accounts/**"}]}],
      }))
      credential = agent.sign(action="transfer", target="ledger", resource="accounts/7")
      call = Call(action="transfer", resource="accounts/7")
      print(guard.check(credential, call).allowed)  # True
      print(guard.check(credential, call).reason)   # credential already used
      ```
    """

    def __init__(
        self,
        policy: Union[Policy, str, "os.PathLike[str]", Mapping[str, Any], None] = None,
        *,
        replay_store: Optional[Any] = None,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        did_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        authority_source: Optional[AuthoritySource] = None,
        clock: Optional[Callable[[], datetime]] = None,
        revocation_registry: Optional[Any] = None,
        spiffe: Optional[Any] = None,
        escrow_key: Any = None,
        last_pulse: Optional[Callable[[str], Optional[str]]] = None,
        epochs: Optional[Any] = None,
        audit: Any = None,
        job_store: Optional[Any] = None,
        identity: Optional[Any] = None,
    ) -> None:
        if job_store is not None and not callable(getattr(job_store, "take", None)):
            raise PolicyError("job_store must be a vouch.job.JobStore, such as MemoryJobStore")
        self._job_store = job_store
        self._reporter: Optional[Any] = None
        if identity is not None:
            if not callable(getattr(job_store, "report", None)):
                raise PolicyError(
                    "a guard with an identity reports tries to a vitals service: give it "
                    "job_store=VitalsJobStore.of(url, card)"
                )
            from vouch.guard._reports import TryReporter

            try:
                self._reporter = TryReporter(identity, job_store, clock=self._now)
            except ValueError as e:
                raise PolicyError(str(e)) from None
        self._escrow_key = escrow_key
        self._last_pulse = last_pulse
        if spiffe is not None and not callable(getattr(spiffe, "refusal", None)):
            raise PolicyError("spiffe must be a vouch.identity.spiffe.SpiffeBindings")
        self._spiffe = spiffe
        if not isinstance(policy, Policy):
            from vouch.policy import resolve_policy

            from vouch.policy import Rules

            if policy is not None and not isinstance(policy, (str, os.PathLike, Mapping, Rules)):
                raise PolicyError(
                    "Guard takes a vouch.policy.Policy, vouch.policy.Rules, a policy file path "
                    "or a dict"
                )
            policy = resolve_policy(policy)
        _check_policy(policy, authority_source)
        _say_no_live_pass(policy)
        if epochs is not None and not callable(getattr(epochs, "epoch", None)):
            raise PolicyError(
                "epochs answers epoch(did), as vouch.status.authority.AuthorityEpochs does"
            )
        if epochs is None and authority_source is not None:
            # A source that serves epochs means grant epochs are checked, with
            # no opt-out: it answers epoch(did), or a tier checks the epoch.
            if callable(getattr(authority_source, "epoch", None)):
                epochs = authority_source
            elif _checks_epochs(policy):
                epochs = SourceEpochs(authority_source)
        self._epochs = epochs
        self._policy = policy
        self._status_fetch = status_fetch
        self._did_fetch = did_fetch
        self._authority_source = authority_source
        self._clock = clock
        if revocation_registry is not None:
            from vouch.status.registry import guard_problem

            problem = guard_problem(revocation_registry)
            if problem is not None:
                raise PolicyError(problem)
        self._registry = revocation_registry
        self._uncounted: Set[str] = set()
        if replay_store is None:
            replay_store = replay_store_for(policy)
        if replay_store is None:
            from vouch.verifier import default_replay_store

            replay_store = default_replay_store()
        if isinstance(replay_store, (bool, str, bytes, dict)) or not callable(
            getattr(replay_store, "check_and_mark_sync", None)
        ):
            raise PolicyError(
                "replay_store must be a store object; a guard always remembers the "
                "credentials it accepts"
            )
        self._store = replay_store
        self._vitals_keys = _vitals_keys(policy)
        # The agents and grants this server revoked for itself. A list that
        # cannot be used stops the start; later it refuses every call.
        self._revoked = RevokedList.of(policy)
        self._revoked_count = self._revoked.at_start() if self._revoked is not None else 0
        # Where each decision is recorded. A file named on purpose that
        # cannot be written stops the start.
        self._audit = _start_audit(policy, audit)
        net = policy.network
        self._slots = _CheckSlots(net.max_pending, net.per_host_limit())
        self._documents = DidDocumentCache()
        self._executor: Optional[ThreadPoolExecutor] = None
        self._executor_lock = threading.Lock()
        trust = policy.trust
        self._pinned = frozenset(trust.keys)
        self._named = frozenset(set(trust.issuers) | set(trust.keys) | set(trust.roots))
        # What the core reads to say which callers this policy names one by one.
        self._names_document = names_document(policy)
        self._by_name = frozenset(callers_by_name(self._names_document))
        # The log notes that name a rule of this policy with an except.
        self._fence_notes = _fence_notes(policy.rules)
        # The notes that name a did:key this policy trusts with no ML-DSA key
        # pinned: the owner's own text, so a refused line shows them as written.
        self._pin_notes = frozenset(
            _no_pin_note(did)
            for did in self._named | self._by_name
            if did.startswith("did:key:z6Mk")
            and (trust.keys.get(did) is None or not trust.keys[did].mldsa)
        )
        self._deny_lines = RepeatedLines(logger)
        _forksafe.track(self)

    def _after_fork(self) -> None:
        """In a forked child: the pool's threads and the checks in progress
        are the parent's."""
        net = self._policy.network
        self._executor = None
        self._executor_lock = threading.Lock()
        self._slots = _CheckSlots(net.max_pending, net.per_host_limit())

    def _needs_target(self) -> None:
        """For an adapter whose calls carry no target of their own: without
        one in the policy it would refuse every call, so it says so at once."""
        if self._policy.target is None:
            source = self._policy.source
            where = "it" if source.startswith("<") else source
            raise PolicyError(
                'the policy does not say what callers sign for: add "target": "billing-api" '
                f"(the name of your service) to {where}"
            )

    @property
    def policy(self) -> Policy:
        """The policy this guard decides with."""
        return self._policy

    @property
    def replay_store(self) -> Any:
        """Where used credentials are remembered (network.replayStore)."""
        return self._store

    @property
    def audit_path(self) -> Optional[str]:
        """The file this guard records each decision in (new in 5.0.0), or
        None when recording is off."""
        return self._audit.path if self._audit is not None else None

    @property
    def checks_workspace(self) -> bool:
        """True when it checks which workspace each call comes from (``spiffe=``)."""
        return self._spiffe is not None

    def describe(self) -> str:
        """One line for a startup log: target, policy, issuers and chain setting."""
        p = self._policy
        return (
            f"target={p.target or '-'}, policy={p.source}, "
            f"issuers={len(set(p.trust.issuers) | set(p.trust.keys))}, roots={len(p.trust.roots)}, "
            f"chain={'required' if p.chain_required() or p.trust.roots else 'optional'}, "
            f"replay={'memory' if p.network.replay_store == 'memory' else 'shared'}"
            + (f", revoked={self._revoked_count}" if self._revoked_count else "")
        )

    # -- the revoked list ----------------------------------------------------

    def revoke(self, what: Any) -> Any:
        """Stop an agent, or one grant, at this server, from its next call on
        (new in 5.0.0). The terminal does the same: ``vouch revoke WHAT``.

        ``what`` is the agent's DID (it stops the agent and everything under
        it), or a grant: the object, or its file as a path such as
        ``Path("grant.json")`` (it stops that grant and every grant made from
        it). Text is always a DID, never a file. The change goes to this
        server's revoked list, the file next to its policy or the one
        ``checks.revokedList`` names. Every guard reads it again for each
        call, in every process.

        Status-list slots, which the computer that gave a grant publishes,
        stay with the terminal command ``vouch revoke`` on that computer.

        Returns:
          a :class:`vouch.policy.revoking.RevokeResult`: what was stopped,
          the list, whether it changed, the call that undoes it, and what the
          terminal says.

        Raises:
          PolicyError: the policy is in memory and names no list, or the list
            cannot be read or changed. It is left as it was.

        Example::

            import json
            from pathlib import Path
            from vouch import AgentIdentity
            from vouch.guard import Guard

            stopped = AgentIdentity(persist=False).did
            Path("vouch-policy.json").write_text(json.dumps(
                {"version": 1, "target": "crm", "trust": {"issuers": ["did:key:z6MkExample"]},
                 "rules": [{"did": "*", "allow": [{"action": "read", "resource": "customers/**"}]}]}))
            guard = Guard("vouch-policy.json")
            print(guard.revoke(stopped).message)
            guard.unrevoke(stopped)
        """
        from vouch.policy import revoking

        file, named = self._revoked_place()
        return revoking.revoke(
            what, policy=file, _named=named, _calls=revoking.calls_in_code("guard.")
        )

    def unrevoke(self, what: Any) -> Any:
        """Let an agent or a grant in again at this server, from its next call
        on (new in 5.0.0): what :meth:`revoke` was given, or the grant's
        digest that :meth:`revoked` shows. The terminal does the same:
        ``vouch revoke --undo WHAT``. Something that is not on the list is no
        error: the result's ``changed`` is False.

        Raises:
          PolicyError: as :meth:`revoke`.
        """
        from vouch.policy import revoking

        file, named = self._revoked_place()
        return revoking.unrevoke(
            what, policy=file, _named=named, _calls=revoking.calls_in_code("guard.")
        )

    def revoked(self) -> Tuple[Mapping[str, str], ...]:
        """What this server has revoked, one entry for each agent (``did``)
        or grant (``grant``), as ``vouch revoke`` lists it (new in 5.0.0).

        Raises:
          PolicyError: as :meth:`revoke`.
        """
        from vouch.policy import revoking

        file, named = self._revoked_place()
        return revoking.revoked(policy=file, _named=named)

    def _revoked_place(self) -> Tuple[Optional[str], Optional[str]]:
        """``(policy file, list)``: the policy's file, or the whole path of the
        list a policy in memory names, the one this guard reads."""
        from vouch.policy.revoking import IN_MEMORY

        policy = self._policy
        file = policy.file or (None if policy.source.startswith("<") else policy.source)
        if file is not None:
            return file, None
        if self._revoked is None:
            raise PolicyError(IN_MEMORY)
        return None, self._revoked.path

    # -- the decision --------------------------------------------------------

    def check(self, credential: Any, call: Call) -> Decision:
        """Decide one call. Never raises; emits exactly one log line (and,
        with vouch.telemetry on, one ``vouch.guard`` span)."""
        return self._checked(credential, call)

    def check_call(self, request: Any, **call: Any) -> Decision:
        """Decide one call signed with :meth:`vouch.AgentIdentity.sign_call`:
        ``{"action", "arguments", "credential"}``, as an object or as its JSON
        text. The same decision as :meth:`check`::

            decision = guard.check_call(request, live_pass=helper.live_pass)
            if decision.allowed:
                result = look_up_customer(**request["arguments"])

        Run the tool with exactly ``request["arguments"]``: they are the ones
        the credential signed (their hash is its resource), and the guard
        checks them against the job card.

        Args:
          request: the signed call.
          **call: what else came with the call, as :class:`Call` takes it,
            such as ``live_pass=``, or for a card counted at a vitals service
            the job pass and its proof:
            ``live_pass=agent.job_pass, session_proof=agent.session_proof(request)``.
            The action, resource and arguments come from the request alone.

        Raises:
          TypeError: ``call`` names the action, resource or arguments, or
            something :class:`Call` does not take. A request itself never
            raises: a bad one is refused.
        """
        taken = sorted({"action", "resource", "arguments"} & set(call))
        if taken:
            raise TypeError(f"check_call takes {', '.join(taken)} from the request alone")
        Call("-", "", **call)  # a name Call does not take fails here, before anything is read
        from vouch.job._rules import rule

        signed: Any = request
        if isinstance(signed, (bytes, bytearray)):
            signed = bytes(signed).decode("utf-8", "replace")
        if isinstance(signed, str):
            if len(signed) > self._policy.credential.max_bytes * 2:
                signed = None
            else:
                try:
                    signed = json.loads(signed)
                except (ValueError, RecursionError):
                    signed = None
        try:
            read = rule("job.readCall", request=signed if isinstance(signed, dict) else None)
        except Exception as exc:  # noqa: BLE001 - a request the core cannot read is refused
            read = {"refusal": {"reason": REASON_NOT_READABLE, "detail": None}}
            logger.debug("job.readCall: %s", type(exc).__name__)
        refusal = read.get("refusal")
        if refusal is not None:
            action = signed.get("action") if isinstance(signed, dict) else None
            return self._refused_early(
                _deny(str(refusal.get("reason")), refusal.get("detail")),
                Call(action if isinstance(action, str) else "-", "", **call),
            )
        asked = read["call"]
        return self.check(
            read["credential"],
            Call(asked["action"], asked["resource"], arguments=asked["arguments"], **call),
        )

    def _checked(
        self,
        credential: Any,
        call: Call,
        *,
        single_use: bool = False,
        then: Optional[Callable[[Decision, Optional[str]], Optional[Decision]]] = None,
        take: Optional[Callable[[], Optional[Decision]]] = None,
    ) -> Decision:
        """:meth:`check`, for an adapter that has more to check.

        ``then`` runs on the would-be ALLOW after every check of the guard
        and before the credential is marked used; a decision it returns is
        the answer instead. ``take`` runs last, on a call every other check
        let through, after the mark and the late checks: it takes what the
        call uses up, such as one of a task grant's calls, so a call refused
        earlier takes nothing; a decision it returns is the answer instead.
        ``single_use`` marks a ``consume=False`` call's credential used once
        ``then`` passed, and holds it to the single-use lifetime cap. Either
        way one decision is logged: the final one.
        """
        from vouch import telemetry

        if not telemetry.enabled():
            return self._check(credential, call, single_use=single_use, then=then, take=take)
        with telemetry.operation("vouch.guard", "guard", **_span_start(call)) as op:
            decision = self._check(credential, call, single_use=single_use, then=then, take=take)
            _span_decision(op, decision, call)
            return decision

    def _check(
        self,
        credential: Any,
        call: Call,
        *,
        single_use: bool = False,
        then: Optional[Callable[[Decision, Optional[str]], Optional[Decision]]] = None,
        take: Optional[Callable[[], Optional[Decision]]] = None,
    ) -> Decision:
        try:
            decision = self._decide(credential, call, single_use=single_use, then=then, take=take)
        except Exception as exc:  # noqa: BLE001 - a guard failure is a refusal
            decision = _deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, note=type(exc).__name__)
        if not decision.allowed and decision.code in _PASS_GONE:
            decision = self._stopped_instead(credential, decision)
        if self._reporter is not None and not decision.allowed:
            self._report_try(credential, call, decision)
        recorded = self._recorded(decision, call)
        if decision.allowed and not recorded.allowed and (call.consume or single_use):
            # Refused because its entry could not be written: the call never
            # ran, so the credential is left unused, to be sent again.
            self._unmark(credential)
        decision = recorded
        self._log(decision, call)
        return decision

    def _report_try(self, credential: Any, call: Call, decision: Decision) -> None:
        """Hand a refused call to the reporter (``identity``). It reports
        only tries outside a card that names this guard, on its own thread."""
        parsed = credential
        if isinstance(credential, (str, bytes)):
            parsed = _peek(credential, self._policy.credential.max_bytes)
        if isinstance(parsed, Mapping) and self._reporter is not None:
            self._reporter.note(parsed, call, decision.code)

    def _refused_early(self, decision: Decision, call: Call) -> Decision:
        """A refusal an adapter gives before it asks this guard (a request or
        tool call it cannot read): recorded in the audit trail and logged as
        one line, as the guard's own refusals are."""
        decision = self._recorded(decision, call)
        self._log(decision, call)
        return decision

    def _audit_ready(self) -> bool:
        """False when the policy requires an audit entry and none could be
        written now."""
        audit = self._audit
        return audit is None or not audit.required or audit.ready()

    def _recorded(self, decision: Decision, call: Call) -> Decision:
        """Write the decision to the audit trail, before it goes back. When
        the policy requires an entry and it could not be written, the answer
        is a refusal."""
        audit = self._audit
        if audit is None or not (audit.on or audit.required):
            return decision
        if audit.write(decision, call, self._now()):
            return decision
        if not audit.required:
            return decision
        return _deny(REASON_AUDIT_NOT_WRITTEN, issuer=decision.issuer, note="audit_not_written")

    async def acheck(
        self,
        credential: Any,
        call: Call,
        *,
        then: Optional[Callable[[Decision, Optional[str]], Optional[Decision]]] = None,
    ) -> Decision:
        """:meth:`check` on this guard's own bounded worker pool, after the
        busy limits. ``then`` is as for :meth:`_checked`: it runs on the
        would-be ALLOW, before the credential is marked used or anything is
        counted, and a decision it returns is the answer instead."""
        parsed = _peek(credential, self._policy.credential.max_bytes)
        hosts: Tuple[str, ...] = ()
        trusted = False
        if parsed is not None:
            issuer = _claimed_issuer(parsed)
            trusted = issuer is not None and issuer in self._named
            if self._policy.network.did_resolution:
                hosts = _fetch_hosts(parsed, self._pinned, self._named)
        busy = self._slots.take(hosts, trusted)
        if busy is not None:
            from vouch import telemetry

            decision = self._recorded(_deny(busy), call)
            self._log(decision, call)
            if telemetry.enabled():
                with telemetry.operation("vouch.guard", "guard", **_span_start(call)) as op:
                    _span_decision(op, decision, call)
            return decision
        try:
            loop = asyncio.get_running_loop()
            # With the caller's context variables: a revocation store may read
            # the tenant of the current request from one.
            context = contextvars.copy_context()
            if then is None:
                return await loop.run_in_executor(
                    self._pool(), context.run, self.check, credential, call
                )
            return await loop.run_in_executor(
                self._pool(),
                context.run,
                functools.partial(self._checked, credential, call, then=then),
            )
        finally:
            self._slots.give_back(hosts)

    def _pool(self) -> ThreadPoolExecutor:
        with self._executor_lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=self._policy.network.workers, thread_name_prefix="vouch-guard"
                )
            return self._executor

    def _now(self) -> datetime:
        from vouch import timefmt

        return timefmt.resolve_now(self._clock() if self._clock is not None else None)

    def _decide(
        self,
        raw: Any,
        call: Call,
        *,
        single_use: bool = False,
        then: Optional[Callable[[Decision, Optional[str]], Optional[Decision]]] = None,
        take: Optional[Callable[[], Optional[Decision]]] = None,
    ) -> Decision:
        p = self._policy
        target = call.target if call.target is not None else p.target
        # A credential that is spent on use is held to the single-use cap.
        spend = call.consume or single_use

        # 1. Read the credential.
        credential, problem = _parse_credential(raw, p.credential.max_bytes)
        if credential is None:
            return _deny(REASON_NOT_READABLE if problem else REASON_NO_CREDENTIAL, problem)
        # The core decides on the text as it was received, never on this
        # reading of it (a member named twice reads differently).
        text = _received_text(raw)

        # 2. The claimed issuer, before anything is fetched.
        claimed = _claimed_issuer(credential)
        if claimed is None:
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_NO_ISSUER)
        printable = _printable(claimed)
        if not self._issuer_accepted(claimed, credential):
            detail = printable
            if printable is not None and p.trust.roots:
                # What is missing is a grant, not a line in this server's policy.
                detail = f"{printable}{NO_GRANT}"
            # The code is the verifier's for a credential that needs a chain,
            # only when this guard takes delegates and this one came with none.
            code = None
            if p.trust.roots and p.trust.delegates_accepted and not _has_chain(credential):
                code = "delegation_chain_required"
            return _deny(REASON_UNTRUSTED_ISSUER, detail, issuer=printable, code=code)

        # 3. The claimed intent is this call.
        if call.resource_error is not None or not isinstance(call.resource, str):
            kind, _, why = str(call.resource_error).partition(": ")
            detail = DETAIL_NOT_CANONICAL
            if kind == TemplateError.__name__ and why == STAR_FROM_FUNCTION:
                detail = DETAIL_STAR_FROM_FUNCTION
            elif kind == TemplateError.__name__:
                detail = f"{DETAIL_TEMPLATE}: {why}" if why else DETAIL_TEMPLATE
            elif kind == WHOLE_NUMBER_KIND and why:
                # What to fix, in fixed text (resource_problem).
                detail = f"{DETAIL_NOT_CANONICAL}: {why}"
            return _deny(REASON_MISMATCH, detail, issuer=printable, note=kind)
        subject = credential.get("credentialSubject")
        claimed_intent = subject.get("intent") if isinstance(subject, dict) else None
        if (
            call.resource_as_sent is not None
            and isinstance(claimed_intent, dict)
            and claimed_intent.get("resource") == call.resource_as_sent
        ):
            # Signed for the arguments as they were sent: from here on, that
            # is the one text everything is checked against.
            call = replace(call, resource=call.resource_as_sent)
        elif isinstance(claimed_intent, dict) and call.arguments is not None:
            # A call under a job card signs the hash of its arguments, under
            # the card's resource. Taken only when the hash is of these very
            # arguments (as sent, or with defaults filled in); the job step
            # checks the card id against the card.
            for arguments in (call.arguments, call.arguments_as_sent):
                if arguments is None:
                    continue
                job_resource = _job_resource(claimed_intent.get("resource"), arguments)
                if job_resource is not None:
                    call = replace(call, resource=job_resource, arguments=arguments)
                    break
        refusal = _intent_mismatch(claimed_intent, call, target)
        # 4. Lifetime and chain, on the claimed values.
        if refusal is None:
            refusal = self._lifetime_refusal(
                credential.get("validFrom"), credential.get("validUntil"), spend, strict=False
            )
        if refusal is None:
            refusal = self._chain_refusal(claimed, _has_chain(credential))
        if refusal is not None:
            return _with(refusal, issuer=printable)
        if p.network.fetch_hosts:
            outside = [
                h
                for h in _web_hosts(credential, self._pinned)
                if not host_listed(h, p.network.fetch_hosts)
            ]
            if outside:
                return _deny(
                    REASON_DID_NOT_VERIFY,
                    DETAIL_FAILED,
                    issuer=printable,
                    note="host not in fetchHosts",
                )

        # This server's revoked list: read once, so that the whole call is
        # decided on one reading of it.
        listed = self._revoked.text() if self._revoked is not None else None

        # 5. The rules, on the claimed values (D4). The excepts of the DIDs in
        # its chain wait for step 7, once the chain is verified.
        # A web guard reads the host from the Host header, which the caller
        # picks, so an except holds on every host there.
        any_host = call.transport == "http"
        rules = p.rules.check(
            claimed, call.action, target or "", call.resource, (), any_host=any_host
        )
        by_name = self._callers_by_name(claimed, credential, call)
        # A stricter tier of an agent above the caller holds already here: it
        # says how old a status list may be.
        tier = self._tier(call, rules, target, _claimed_chain(credential))
        if not rules.allow:
            refusal, passport, _key = self._verified(
                credential, claimed, tier, text, listed, {}, by_name
            )
            if refusal is None:
                return _deny(
                    rules.reason, passport=passport, issuer=printable, note=_fence_note(rules)
                )
            return _with(refusal, issuer=printable, note=f"{_RULES_FIRST}{rules.reason}")

        # 6. Verify, without marking. ``list_ends`` keeps, for each status list
        # used, the last moment it counts, to judge it again below.
        list_ends: Dict[str, int] = {}
        card_pinned = _card_owner_pinned(credential, p.trust.keys)
        refusal, passport, keys = self._verified(
            credential, claimed, tier, text, listed, list_ends, by_name, card_pinned
        )
        verified_key, verified_mldsa, *checked = keys if keys is not None else (None, None, (), ())
        one_signature, not_checked = checked
        if refusal is not None:
            return _with(refusal, issuer=printable)
        if passport is None:
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, issuer=printable)

        # 7. The verified values again.
        refusal = _intent_mismatch(passport.intent, call, target)
        if refusal is None:
            refusal = self._lifetime_refusal(
                passport.valid_from, passport.valid_until, spend, strict=True
            )
        if refusal is None:
            refusal = self._chain_refusal(passport.issuer, bool(passport.delegation_chain))
        if refusal is None:
            refusal = self._grant_lifetime_refusal(passport)
        if refusal is None:
            from vouch.delegation.replica import replica_chain_problem

            replica = replica_chain_problem(passport)
            if replica is not None:
                refusal = _deny(
                    REASON_DID_NOT_VERIFY, DETAIL_REPLICA, note=replica, code=code_for(replica)
                )
        if refusal is not None:
            return _with(refusal, issuer=printable, passport=passport)
        links = passport.delegation_chain or []
        chain = [d for link in links for d in (link.issuer, link.subject)]
        rules = p.rules.check(
            passport.issuer, call.action, target or "", call.resource, chain, any_host=any_host
        )
        if not rules.allow:
            return _deny(rules.reason, passport=passport, issuer=printable, note=_fence_note(rules))
        tier = self._tier(call, rules, target, chain)

        # 8. Freshness for the tier.
        session = {
            "tier_name": tier,
            "tier": p.freshness.tier(tier, bool(p.heartbeat.trusted_vitals)),
            "live_pass": call.live_pass,
            "issuer": passport.issuer,
            "issuer_key": (
                verified_key if verified_key is not None else self._issuer_key(passport.issuer)
            ),
            "passport": passport,
            "vitals_keys": self._vitals_keys,
            "quorum": p.heartbeat.quorum,
            "revoked_list": listed,
            "clock_skew": p.credential.clock_skew,
        }
        # A call under a card counted at a vitals service needs that card's
        # job pass and a proof by the session key the pass names.
        job_pass = _job_pass_context(credential) if _maybe_job(credential, call) else None
        if job_pass is not None:
            session["job"] = job_pass
            session["session_proof"] = call.session_proof
            session["call_credential"] = credential
        # The authority source's answer is kept, so the checks after the
        # look-ups judge the same facts again at a later time.
        facts: List[Any] = []
        counting = that_counts(self._authority_source, listed)

        def record_authority(issuer: str, live_pass: Any) -> Any:
            facts.append(counting(issuer, live_pass))
            return facts[-1]

        problem2 = freshness_refusal(
            **session,
            authority_source=None if counting is None else record_authority,
            clock=self._now,
        )
        seal: Dict[str, Any] = {
            "tier_name": tier,
            "tier": p.freshness.tier(tier, bool(p.heartbeat.trusted_vitals)),
            "credential": credential,
            "escrow_key": self._escrow_key,
            "last_pulse": None,
            "clock_skew": p.credential.clock_skew,
            "pins": p.trust.keys,
            "revoked_list": listed,
            "require_post_quantum": p.credential.require_post_quantum,
        }
        if problem2 is None:
            if self._last_pulse is not None:
                seal["last_pulse"] = self._last_pulse(passport.issuer)
            problem2 = intent_refusal(**seal, now=self._now())
        if problem2 is not None:
            detail = problem2[2] if len(problem2) > 2 else None
            return _deny(problem2[0], detail, passport=passport, issuer=printable, note=problem2[1])
        # Grant epochs, on every tier: each grant that records its delegate's
        # epoch (the last one always) holds the epoch this guard knows.
        if self._epochs is not None and passport.delegation_chain:
            links = [
                (getattr(link, "subject", None), getattr(link, "intent", None))
                for link in passport.delegation_chain
            ]
            epoch_note = grant_epoch_refusal(links, that_counts(self._epochs, listed).epoch)
            if epoch_note is not None:
                return _deny(
                    REASON_AUTHORITY,
                    DETAIL_GRANT_EPOCH,
                    passport=passport,
                    issuer=printable,
                    note=epoch_note,
                )
        if self._registry is not None:
            problem3 = _registry_refusal(self._registry, passport, p.network.fetch_budget)
            if problem3 is not None:
                return _deny(problem3[0], passport=passport, issuer=printable, note=problem3[1])
        binding_until: Optional[int] = None
        if self._spiffe is not None:
            from vouch.crypto.data_integrity_hybrid import CRYPTOSUITE_EDDSA, proof_suites

            # The caller's mTLS workload must be the one the verified issuer
            # bound itself to (vouch.identity.spiffe).
            pinned = p.trust.keys.get(passport.issuer)
            # Any suite other than Ed25519, required here or on the call, is a
            # post-quantum one: an Ed25519-only binding is refused then too. An
            # ML-DSA proof on the call counts only when it was checked: under a
            # job card one with no known key is not.
            checked_suites = [
                suite
                for suite in proof_suites(credential)
                if verified_mldsa is not None or not suite.startswith("mldsa")
            ]
            suites = [*p.credential.require_suites, *checked_suites]
            post_quantum = bool(
                _asks_post_quantum(p, card_pinned)
                or any(suite != CRYPTOSUITE_EDDSA for suite in suites)
                or (pinned is not None and (pinned.mldsa or pinned.slhdsa128))
            )
            binding_args = {
                "presented": call.spiffe_binding,
                "post_quantum": post_quantum,
                "issuer_key": verified_key,
                "issuer_mldsa_key": verified_mldsa,
            }
            if callable(getattr(self._spiffe, "_refusal_until", None)):
                # The end of the binding that counted, to judge it again below.
                problem4, binding_until = self._spiffe._refusal_until(
                    passport.issuer, call.peer_spiffe_id, clock=self._now, **binding_args
                )
            else:
                problem4 = self._spiffe.refusal(
                    passport.issuer, call.peer_spiffe_id, now=self._now(), **binding_args
                )
            if problem4 is not None:
                return _deny(REASON_UNTRUSTED_ISSUER, problem4, passport=passport, issuer=printable)
        elif call.peer_spiffe_id is not None:
            # The server read the caller's workspace, and nothing here checks it.
            return _deny(
                REASON_UNTRUSTED_ISSUER,
                DETAIL_NO_WORKSPACE_CHECK,
                passport=passport,
                issuer=printable,
                note="build the guard with spiffe=SpiffeBindings(...)",
            )

        if callable(call.amount):
            try:
                refusal = _amount_mismatch(passport.intent, call.amount())
            except Exception as exc:  # noqa: BLE001 - it cannot say: refused
                refusal = _deny(REASON_MISMATCH, DETAIL_CALL_AMOUNT, note=type(exc).__name__)
            if refusal is not None:
                return _with(refusal, issuer=printable, passport=passport)

        def late() -> Optional[Decision]:
            """The look-ups take time, and so do the hook and the store: a
            credential, grant, status list, live pass, authority state,
            intent seal or workspace binding that ended meanwhile no longer
            counts. Nothing is fetched again."""
            ended = self._ended(credential)
            if ended is not None:
                return ended
            from vouch.verifier import _status_refusal

            stopped = _status_refusal(credential, list_ends, self._now())
            if stopped is not None:
                return _with(_verify_refusal(stopped), note=NOTE_LIST_ENDED)
            problem5: Optional[Tuple[Any, ...]] = None
            if facts or call.live_pass is not None:
                again = facts[0] if facts else None
                problem5 = freshness_refusal(
                    **session,
                    authority_source=(lambda *_: again) if facts else None,
                    clock=self._now,
                )
            if problem5 is None:
                problem5 = intent_refusal(**seal, now=self._now())
            if problem5 is not None:
                detail = problem5[2] if len(problem5) > 2 else None
                return _deny(problem5[0], detail, note=problem5[1])
            if binding_until is not None and timefmt.datetime_to_ns(self._now()) > binding_until:
                from vouch.identity.spiffe import DETAIL_BINDING_INVALID

                return _deny(REASON_UNTRUSTED_ISSUER, DETAIL_BINDING_INVALID)
            return None

        refusal = late()
        if refusal is not None:
            return _with(refusal, issuer=printable, passport=passport)
        # The job step: the card's lines, after the guard's own rules (the
        # rules stay the ceiling). The core keeps its order: check, mark,
        # late checks, take, answer.
        job: Optional[Dict[str, Any]] = None
        job_done: Dict[str, Any] = {}
        if _maybe_job(credential, call):
            job = self._job_step(credential, call, target or "", spend, job_done, card_pinned)
            if job.get("next") == "done":
                if not job.get("job") and card_pinned:
                    # A call let through on its card's pinned owner must be
                    # one the card's lines decide.
                    return _deny(
                        REASON_DID_NOT_VERIFY,
                        DETAIL_FAILED,
                        passport=passport,
                        issuer=printable,
                        note=NOTE_NOT_THE_CARDS,
                    )
                if not job.get("job"):
                    job = None
                elif not (job.get("decision") or {}).get("allowed"):
                    return _with(
                        _job_decision(job["decision"]), issuer=printable, passport=passport
                    )
            if job is not None:
                not_taken = _not_taken(credential, call)
                if not_taken is not None:
                    return _with(not_taken, issuer=printable, passport=passport)
        allowed = Decision(
            True,
            passport=passport,
            rule_id=rules.rule_id,
            issuer=printable,
        )
        allowed._keep_one_signature(one_signature if job is not None else ())
        if job is not None and not_checked:
            names = ", ".join(_loggable(did) for did in not_checked)
            allowed = _with(allowed, note=f"{NOTE_ONLY_ED25519_CHECKED} {names}")
        elif job is not None and not _carries_mldsa(credential):
            # One signature was enough here: the log line says so.
            allowed = _with(allowed, note=NOTE_JOB_CALL_ED25519_ALONE)
        if then is not None:
            refusal = then(allowed, listed)
            if refusal is not None:
                return refusal

        # 9. Mark it used, last. A store keeps a key until its credential
        # ends, so its answer counts only up to then. A call under a job card
        # is counted after every other check: a slot or an owner's
        # single-use yes is taken only for a call that nothing else refuses.
        if job is None:
            refusal = self._mark(credential, self._now()) if spend else None
            if refusal is None:
                refusal = late()
        else:
            refusal = self._job_steps(
                job, job_done, credential, call, target or "", spend, late, card_pinned
            )
        if refusal is not None:
            return _with(refusal, issuer=printable, passport=passport)
        if take is not None:
            # What the call uses up is taken last, once the trail can take its
            # entry: a call refused at any step before takes nothing.
            if not self._audit_ready():
                if spend:
                    self._unmark(credential)
                return _deny(REASON_AUDIT_NOT_WRITTEN, note="audit_not_written")
            refusal = take()
            if refusal is not None:
                return _with(refusal, issuer=printable, passport=passport)

        # 10. Allow. The warning names the action, so it waits for an allowed call.
        if call.amount is None:
            self._say_uncounted(call, credential)
        return allowed

    # -- the parts -----------------------------------------------------------

    def _job_step(
        self,
        credential: Dict[str, Any],
        call: Call,
        target: str,
        spend: bool,
        done: Mapping[str, Any],
        card_pinned: bool = False,
    ) -> Dict[str, Any]:
        """The core's next job step for a verified credential. ``card_pinned``
        says the call was let through on its card's pinned owner: the card's
        owner is then checked against the pinned owners too."""
        from vouch.job import _rules as job_rules

        store = self._job_store
        # credential.requirePostQuantumJobCards: the owners pinned with an
        # ML-DSA key, each with that key.
        pinned = None
        if self._policy.credential.require_post_quantum_job_cards or card_pinned:
            keys = self._policy.trust.keys
            pinned = {did: k.mldsa for did, k in keys.items() if k.mldsa}
        try:
            return job_rules.guard_step(
                credential,
                action=call.action,
                target=target,
                resource=call.resource if isinstance(call.resource, str) else "",
                arguments=call.arguments,
                store_id=None if store is None else store.store_id,
                consume=spend,
                done=done,
                pinned_owners=pinned,
            )
        except ValueError as e:
            refused = {
                "allowed": False,
                "code": "job_outside",
                "reason": "outside the job card",
                "detail": f"the job card could not be checked: {e}",
            }
            return {"next": "done", "job": True, "decision": refused}

    def _job_steps(
        self,
        step: Dict[str, Any],
        done: Dict[str, Any],
        credential: Dict[str, Any],
        call: Call,
        target: str,
        spend: bool,
        late: Any,
        card_pinned: bool = False,
    ) -> Optional[Decision]:
        """Do what the core says, one step at a time, until it answers. A
        refusal from the mark or the late checks ends the call there. A call
        counted at a vitals service gets a last look there once the core says
        yes, as the guard's last step before the tool runs."""
        counted: Optional[Mapping[str, Any]] = None
        for _ in range(4):
            next_step = step.get("next")
            if next_step == "done":
                decided = step.get("decision") or {}
                if not decided.get("allowed"):
                    return _job_decision(decided)
                return None if counted is None else self._last_look(credential, counted)
            if next_step == "mark":
                refusal = self._mark(credential, self._now())
                if refusal is not None:
                    return refusal
                done["marked"] = True
            elif next_step == "late":
                refusal = late()
                if refusal is not None:
                    return refusal
                done["late"] = True
            elif next_step == "take":
                # An entry the policy requires must be writable before a slot
                # or a yes is taken: a call refused for want of one takes
                # nothing, and its credential may be sent again.
                if not self._audit_ready():
                    if done.get("marked"):
                        self._unmark(credential)
                    return _deny(REASON_AUDIT_NOT_WRITTEN, note="audit_not_written")
                taken = self._job_take(step, call, credential)
                if taken.get("answer") == "already_used" and _counted_before(credential):
                    taken = {"answer": "allowed"}
                done["taken"] = taken
                counted = step.get("check") or {}
            else:
                break
            step = self._job_step(credential, call, target, spend, done, card_pinned)
        return _deny(
            "job counter unavailable",
            "the job steps did not end",
            code="job_store_unavailable",
        )

    def _job_take(
        self, step: Mapping[str, Any], call: Call, credential: Mapping[str, Any]
    ) -> Dict[str, Any]:
        """Ask the job store what the core said to ask, in one locked step. A
        store on another server (a vitals counter) is handed the signed call,
        which it checks again before it counts."""
        from vouch.job import _rules as job_rules
        from vouch.job.store import FileJobStore

        checked = step.get("check") or {}
        try:
            store = self._job_store
            if store is None:
                store = FileJobStore(str(step.get("storeId")))
            now = job_rules.now_text(self._now())
            if getattr(store, "counts_signed_calls", False) is True:
                return store.count(
                    checked,
                    dict(call.arguments or {}),
                    now,
                    credential=credential,
                    live_pass=call.live_pass,
                    session_proof=getattr(call, "session_proof", None),
                )
            if step.get("store") == "free":
                return store.free(checked)
            return store.take(checked, dict(call.arguments or {}), now)
        except Exception as e:  # noqa: BLE001 - a store that cannot say: refused
            return {"answer": "unavailable", "why": type(e).__name__}

    def _last_look(
        self, credential: Mapping[str, Any], checked: Mapping[str, Any]
    ) -> Optional[Decision]:
        """Right before the tool runs, ask a vitals counter whether the job
        was stopped, or the caller paused, after this call was counted. A
        stop, a pause, or a counter that cannot answer at this moment,
        refuses the call. The slot or the yes
        the count took stays used: a stopped job runs nothing more, and a
        limit is never passed."""
        from vouch.job import _rules as job_rules

        store = self._job_store
        look = getattr(store, "last_look", None)
        if getattr(store, "counts_signed_calls", False) is not True or not callable(look):
            return None
        try:
            said = look(credential, job_rules.now_text(self._now()))
        except Exception:  # noqa: BLE001 - a counter that cannot say: refused
            said = "unavailable"
        if said == "allowed":
            return None
        if said in ("stopped", "paused"):
            return _job_decision(
                job_rules.rule("job.answer", check=dict(checked), taken={"answer": said})
            )
        return _deny(
            "job counter unavailable",
            "The job counter could not be reached right before the tool was to run, so the call "
            "was refused. It was counted already.",
            code="job_store_unavailable",
        )

    def _stopped_instead(self, credential: Any, decision: Decision) -> Decision:
        """A call refused for a job pass that is gone, or out of date, when
        the job was stopped or the caller paused: that is the reason, so the
        guard says so, the same way every time. The vitals counter's signed
        look decides; nothing is counted, and an answer other than
        ``stopped`` or ``paused`` keeps the refusal as it was."""
        from vouch.job import _rules as job_rules

        store = self._job_store
        look = getattr(store, "last_look", None)
        if (
            not isinstance(credential, dict)
            or getattr(store, "counts_signed_calls", False) is not True
            or not callable(look)
        ):
            return decision
        try:
            said = look(credential, job_rules.now_text(self._now()))
        except Exception:  # noqa: BLE001 - a counter that cannot say: as it was
            return decision
        if said not in ("stopped", "paused"):
            return decision
        stopped = _job_decision(job_rules.rule("job.answer", check={}, taken={"answer": said}))
        return _with(stopped, issuer=decision.issuer, passport=decision.passport)

    def _say_uncounted(self, call: Call, credential: Dict[str, Any]) -> None:
        """Tell the owner, once for each action, that a grant caps what a call
        spends and nothing tells this guard what that is."""
        if call.action in self._uncounted or len(self._uncounted) >= 1000:
            return
        links = (credential.get("credentialSubject") or {}).get("delegationChain") or []
        if any(_caps_spending(link) for link in links):
            self._uncounted.add(call.action)
            logger.warning(
                "Vouch Protocol: a grant caps what %s may spend, and this guard is not told what "
                "a call spends, so it takes the caller's word. Name the argument that holds it: "
                "amount=%r",
                _printable(call.action) or "a call",
                "amount",
            )

    def _issuer_accepted(self, claimed: str, credential: Dict[str, Any]) -> bool:
        trust = self._policy.trust
        return (
            claimed in trust.issuers
            or claimed in trust.keys
            or (trust.delegates_accepted and _has_chain(credential))
            or claimed in trust.roots
            or trust.allow_any_issuer
        )

    def _tier(
        self, call: Call, rules: Any, target: Optional[str], chain: Sequence[Optional[str]]
    ) -> str:
        """The tier of a call: its own, else the strictest the rules ask of
        the caller and of the agents in its chain, else the policy's."""
        if call.tier:
            return call.tier
        return self._policy.rules.strictest_tier(
            rules.tier,
            call.action,
            target or "",
            call.resource,
            [did for did in chain if isinstance(did, str)],
            self._policy.freshness.default_tier,
        )

    def _callers_by_name(self, claimed: str, credential: Any, call: Call) -> List[str]:
        """The signers of this call that the server names itself: in its
        policy, in the adapter's own list, or in the SPIFFE bindings it keeps
        (``spiffe_ids(did)`` of the ``spiffe=`` object). An object that cannot
        say whom it knows may know each of them, so no key counts that a grant
        further down names. The core says so (``callersByName``), for every
        guard alike."""
        kept = getattr(self._spiffe, "spiffe_ids", None)

        def also(did: str) -> bool:
            if did in call.callers_by_name or self._spiffe is None:
                return did in call.callers_by_name
            return bool(kept(did)) if callable(kept) else True

        signers = {claimed, *(d for d in _claimed_chain(credential) if isinstance(d, str))}
        more = {did for did in signers - self._by_name if also(did)}
        if more:
            more &= set(callers_by_name(self._names_document, sorted(more)))
        return sorted((signers & self._by_name) | more)

    def _chain_refusal(self, issuer: str, has_chain: bool) -> Optional[Decision]:
        if has_chain:
            return None
        roots = self._policy.trust.roots
        if self._policy.chain_required() or (roots and issuer not in roots):
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_CHAIN_REQUIRED)
        return None

    def _lifetime_refusal(
        self, valid_from: Any, valid_until: Any, spend: bool, *, strict: bool
    ) -> Optional[Decision]:
        seconds = _window_seconds(valid_from, valid_until)
        if seconds is None:
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED) if strict else None
        cred = self._policy.credential
        limit = cred.max_lifetime if spend else cred.max_presentation_lifetime
        if seconds > limit:
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_LIFETIME)
        return None

    def _grant_lifetime_refusal(self, passport: Any) -> Optional[Decision]:
        """credential.maxGrantLifetime, on the verified grants: their windows
        come from the signed grants, so a forged one has already failed."""
        windows = [(link.valid_from, link.valid_until) for link in passport.delegation_chain or []]
        if grant_too_long(windows, self._policy.credential.max_grant_lifetime) is None:
            return None
        return _deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_LIFETIME)

    def _issuer_key(self, did: str) -> Any:
        pinned = self._policy.trust.keys.get(did)
        if pinned is not None:
            from vouch.crypto.ed25519_check import public_key_from_bytes
            from vouch.crypto.multikey import decode

            return public_key_from_bytes(decode(pinned.ed25519)[1])
        if did.startswith("did:key:"):
            from vouch.verifier import _resolve_did_key

            return _resolve_did_key(did)
        return None

    def _verified(
        self,
        credential: Dict[str, Any],
        claimed: str,
        tier: str,
        text: Optional[str] = None,
        listed: Optional[str] = None,
        list_ends: Optional[Dict[str, int]] = None,
        by_name: Sequence[str] = (),
        card_pinned: Optional[bool] = None,
    ) -> Tuple[Optional[Decision], Any, Any]:
        """(None, passport, (the Ed25519 key it verified under, the ML-DSA key
        too or None, the DIDs checked on Ed25519 alone, and those of them
        whose ML-DSA proof was not checked)) when ``credential`` verifies and names
        ``claimed`` as its issuer, else (the refusal, None, None).
        ``listed`` is this server's revoked list. Nothing is marked used.
        ``list_ends`` is filled with the last moment each status list used
        still counts: its own end, or the tier's ``statusMaxAge``, whichever
        comes first. ``by_name`` holds the caller when this server names it itself.
        ``card_pinned`` says whether the call's chain starts with a job card
        from a pinned owner (worked out here when None)."""
        from vouch import verifier as v

        p = self._policy
        pinned = p.trust.keys
        if card_pinned is None:
            card_pinned = _card_owner_pinned(credential, pinned)
        # Only a call under a card from a pinned owner may carry the Ed25519
        # proof alone; every other call follows the policy.
        post_quantum = _asks_post_quantum(p, card_pinned)
        ml_keys = {did: key.mldsa for did, key in pinned.items() if key.mldsa}
        slh_keys = {did: key.slhdsa128 for did, key in pinned.items() if key.slhdsa128}
        documents = self._documents
        fetch = self._did_fetch

        def loader(did: str, timeout: float) -> Any:
            if fetch is not None:
                from vouch.did.web import DIDDocument

                answer = fetch(did)
                return None if answer is None else DIDDocument.from_json(answer)
            if did.startswith("did:webvh:"):
                return v._fetch_document(did, timeout, v._webvh_record(None), None)
            return documents.load(did, timeout)

        # Why a status list was not used, for the log only.
        unusable: List[str] = []
        aged: Dict[str, int] = {}
        ends: Dict[str, int] = {}
        try:
            source = v._KeySource(
                trusted_keys={did: key.ed25519 for did, key in pinned.items()},
                mldsa_key_resolver=(lambda did: ml_keys.get(did)) if ml_keys else None,
                slhdsa128_key_resolver=(lambda did: slh_keys.get(did)) if slh_keys else None,
                allow_did_resolution=p.network.did_resolution,
                fetch_budget_seconds=p.network.fetch_budget,
                document_loader=loader,
                webvh_record=v._webvh_record(None),
                fetch_hosts=p.network.fetch_hosts,
            )
            status_fetch = self._status_fetcher(tier, unusable, aged)
            started = self._now()
            # No vouch.verify span here: this guard's span reports the
            # outcome, and a refused call's span tree must not show the
            # action, credential id or issuer the caller wrote.
            outcome = v._verified(
                text if text is not None else credential,
                explicit_key=None,
                explicit_ml_key=ml_keys.get(claimed),
                explicit_slh_key=slh_keys.get(claimed),
                source=source,
                trusted_root=p.trust.chain_roots(),
                moment=self._now(),
                clock=self._now,
                skew=p.credential.clock_skew,
                require_post_quantum=post_quantum,
                require_suites=p.credential.require_suites,
                expected_resource=None,
                check_status=p.checks.revocation,
                status_fetch=status_fetch,
                replay_store=None,
                max_depth=None,
                chain_outside_roots=False,
                callers_by_name=by_name,
                revoked_list=listed,
                status_ends=ends,
                under_pinned_card=card_pinned,
            )
        except Exception as exc:  # noqa: BLE001 - a verifier failure is a refusal
            note = self._unpinned_note(credential, claimed, post_quantum) or type(exc).__name__
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, note=note), None, None
        is_valid, passport = outcome
        if not is_valid or passport is None:
            # The exact code stays with the decision, for this server and its log.
            # The help says which check failed when the verifier's answer shows
            # it (a window refusal only when the signature was checked too).
            refusal = _with(
                _verify_refusal(getattr(outcome, "reason", None)),
                code=getattr(outcome, "code", None),
                help_case=verifier_help_case(
                    getattr(outcome, "reason", None), getattr(outcome, "cause", None)
                ),
                # The signed time, which the core gives only when the
                # signature holds.
                help_time=getattr(outcome, "window_time", None),
            )
            from vouch.delegation.replica import replica_chain_problem

            replica = replica_chain_problem(None, credential)
            if replica is not None:
                # The copy handed on what it may not: say so (see the core's
                # replica_refusal for what each refusal may name).
                refusal = _deny(
                    REASON_DID_NOT_VERIFY, DETAIL_REPLICA, note=replica, code=code_for(replica)
                )
            # Which proof a grant or a status list was refused over, for the
            # log only.
            entry = getattr(outcome, "revoked_entry", None)
            if listed == "" and self._revoked is not None:
                entry = self._revoked.problem or entry
            note = f"revoked_list:{entry}" if entry else getattr(outcome, "cause", None)
            if note is None and refusal.reason in _LIST_NOT_USED:
                note = next(filter(None, unusable), None)
                if note is None and status_fetch is None:
                    note = _NOTHING_FETCHES
                elif note is None and source.list_not_asked_for:
                    note = _LIST_NOT_FETCHED
                elif note is None and unusable:
                    note = _LIST_DOES_NOT_FIT
            # The log says it ended during the check only when that is why
            # it was refused.
            if (
                (note is None or note in _WINDOW_CAUSES)
                and getattr(outcome, "reason", None) in _END_REASONS
                and not v._has_ended(credential, started, p.credential.clock_skew)
            ):
                note = NOTE_ENDED
            if refusal.reason == REASON_DID_NOT_VERIFY and refusal.detail == DETAIL_FAILED:
                missing = getattr(outcome, "reason", None)
                if missing == _REASON_NAMED_SIGNER:
                    if self._spiffe is not None and not callable(
                        getattr(self._spiffe, "spiffe_ids", None)
                    ):
                        note = NOTE_NO_SPIFFE_IDS
                    else:
                        note = self._named_signer_note(credential, claimed, by_name) or note
                asked = p.credential.require_post_quantum
                note = self._unpinned_note(credential, claimed, asked) or note
                # Under a pinned owner's card one signature can be enough, so
                # there the note needs that very reason.
                one_is_why = not card_pinned or missing == _REASON_NEEDS_PQ_PROOF
                if asked and (note == _CAUSE_PROOF_MISSING or (note is None and one_is_why)):
                    note = _one_signature_note(credential) or note
                if missing == v._REASON_NO_MLDSA_KEY or note == _CAUSE_KEY_NOT_KNOWN:
                    unnamed = _signer_no_grant_names(credential, claimed, pinned)
                    if unnamed is not None and note in (None, _CAUSE_KEY_NOT_KNOWN):
                        note = _grant_names_no_key_note(unnamed)
            return _with(refusal, note=note), None, None
        if passport.issuer != claimed:
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED), None, None
        if list_ends is not None:
            for url, end in [*ends.items(), *aged.items()]:
                list_ends[url] = min(list_ends.get(url, end), end)
        # The keys the signatures were checked with, for equivocation proofs
        # and the workspace check, and who was checked on Ed25519 alone.
        keys = (
            outcome.issuer_key,
            getattr(outcome, "_issuer_mldsa_key", None),
            getattr(outcome, "_one_signature", ()),
            getattr(outcome, "_mldsa_not_checked", ()),
        )
        return None, passport, keys

    def _unpinned_note(
        self, credential: Mapping[str, Any], claimed: str, post_quantum: bool
    ) -> Optional[str]:
        """For the server's log, when a credential did not verify: the did:key
        this policy trusts (the caller, or the owner of the card its chain
        starts with) that has no ML-DSA key pinned, while the check needed
        one, and how to pin it. The caller is told no more than before."""
        if not (post_quantum or _carries_mldsa(credential)):
            return None
        root = _chain_root(credential)
        owner = _issuer_did(root) if root is not None else None
        keys = self._policy.trust.keys
        for did in (claimed, owner):
            if not isinstance(did, str) or not did.startswith("did:key:z6Mk"):
                continue
            pin = keys.get(did)
            if (did in self._named or did in self._by_name) and (pin is None or not pin.mldsa):
                return _no_pin_note(did)
        return None

    def _named_signer_note(
        self, credential: Mapping[str, Any], claimed: str, by_name: Sequence[str]
    ) -> Optional[str]:
        """For the server's log: the signer this server names itself, below the
        first agent of the chain, that has no ML-DSA key pinned here."""
        signers = [did for did in _claimed_chain(credential)[4::2]] + [claimed]
        for did in reversed(signers):
            if did not in by_name or not str(did).startswith("did:key:z6Mk"):
                continue
            pin = self._policy.trust.keys.get(did)
            if pin is None or not pin.mldsa:
                return _no_pin_note(did)
        return None

    def _status_fetcher(
        self, tier: str, unusable: List[str], aged: Optional[Dict[str, int]] = None
    ) -> Optional[Callable[[str], Dict[str, Any]]]:
        """The status list fetch for one check: the host's fetch or the
        default one, refusing a list older than the tier's ``statusMaxAge``.
        What is wrong with a list goes into ``unusable``, and ``""`` for one
        that is handed on. ``aged`` gets, for each list handed on, the moment
        (nanoseconds) it becomes older than the tier accepts."""
        p = self._policy
        base = self._status_fetch
        max_age = p.freshness.tier(tier, bool(p.heartbeat.trusted_vitals)).status_max_age
        clock = self._now

        if base is None and not p.network.did_resolution:
            return None  # offline: the verifier refuses a status it cannot read

        def holds(rule: Callable[..., None], *arguments: Any) -> None:
            try:
                rule(*arguments)
            except ValueError as problem:
                unusable.append(str(problem))
                raise

        def fetch(url: str, usable: Any = None, **options: Any) -> Dict[str, Any]:
            if p.network.fetch_hosts:
                holds(check_list_url, url, p.network.fetch_hosts)
            holds(check_plain_https, url)
            try:
                document = get(url, usable, options)
            except Exception:
                unusable.append(_LIST_NOT_FETCHED)
                raise
            holds(_check_age, document, clock(), max_age)
            if aged is not None and isinstance(document, dict):
                old = timefmt.parse_protocol_time_ns(document["validFrom"]) + int(max_age * 10**9)
                aged[url] = min(aged.get(url, old), old)
            unusable.append("")
            return document

        def get(url: str, usable: Any, options: Dict[str, Any]) -> Any:
            if base is not None:
                return base(url)
            from vouch.status.list import _default_fetch

            def young(document: Any) -> bool:
                try:
                    _check_age(document, clock(), max_age)
                except ValueError:
                    return False
                return usable is None or usable(document)

            return _default_fetch(url, usable=young, **options)

        fetch.shares_cache = base is None  # type: ignore[attr-defined]
        fetch.checks_hosts = True  # type: ignore[attr-defined]
        return fetch

    def _ended(self, credential: Dict[str, Any]) -> Optional[Decision]:
        """A refusal when the credential, or a grant above it, has ended by
        now, else None."""
        from vouch.verifier import _has_ended

        if _has_ended(credential, self._now(), self._policy.credential.clock_skew):
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, note=NOTE_ENDED)
        return None

    def _mark(self, credential: Dict[str, Any], moment: datetime) -> Optional[Decision]:
        from vouch.replay import ReplayStoreError
        from vouch.verifier import replay_identity

        try:
            key, expires_at = replay_identity(
                credential, self._policy.credential.clock_skew, moment
            )
            first_use = self._store.check_and_mark_sync(key, expires_at, moment.timestamp())
        except (ReplayStoreError, TypeError, ValueError, OSError, ConnectionError) as exc:
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_STORE_UNAVAILABLE, note=type(exc).__name__)
        except Exception as exc:  # noqa: BLE001 - a store that cannot answer refuses
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_STORE_UNAVAILABLE, note=type(exc).__name__)
        if first_use is True:
            return None
        if first_use is False and any(
            _same_store(self._store, one) for one in _counted_before(credential)
        ):
            return None
        if first_use is False or first_use is None:
            return _deny(REASON_ALREADY_USED)
        # Anything else (a coroutine from an asynchronous client, say) is not
        # an answer: the store could not say whether the credential was used.
        close = getattr(first_use, "close", None)
        if callable(close):
            close()
        return _deny(REASON_DID_NOT_VERIFY, DETAIL_STORE_UNAVAILABLE, note=type(first_use).__name__)

    def _unmark(self, raw: Any) -> None:
        """Take back the mark of a credential whose call was refused after it
        was marked. A replay store without ``_release_sync`` (one of your own)
        keeps it marked."""
        from vouch.verifier import replay_identity

        release = getattr(self._store, "_release_sync", None)
        credential, _problem = _parse_credential(raw, self._policy.credential.max_bytes)
        if not callable(release) or credential is None:
            return
        try:
            key, _until = replay_identity(
                credential, self._policy.credential.clock_skew, self._now()
            )
            release(key)
        except Exception as exc:  # noqa: BLE001 - the refusal stands either way
            logger.debug("the credential stays marked used: %s", type(exc).__name__)

    def _log(self, decision: Decision, call: Call) -> None:
        args = call.log_args
        if decision.allowed:
            shown = call.log_resource
            if shown is None and args is None:
                shown = short_resource(call.resource)
                shown = "-" if shown is None else shown
            parts = [_loggable(_cut(shown, 300), 300)] if shown is not None else []
            if args is not None:
                parts.append(_loggable(args))
            if decision.note is not None and decision.note.startswith(_ED25519_NOTES):
                parts.append(f"[{decision.note}]")
            named_by = getattr(decision.passport, "key_named_by", None)
            if named_by is not None:
                # This server has the caller's post-quantum key from a grant.
                parts.append(f"[key named by {_loggable(named_by)}]")
            # What the credential was verified for. A newline in one of these
            # would forge a log line.
            line = (
                "%s  %s  %s  %s  %s",
                "ALLOW",
                _loggable(decision.issuer) if decision.issuer else "-",
                _loggable(call.action),
                " ".join(parts),
                "",
            )
            logger.info(*line)
            if call.transport == "function":
                # A server (MCP, HTTP) runs under a framework that sets up
                # logging; a plain function in a script may have none.
                _first_allowed(line)
            return
        from vouch.telemetry import log_digest

        # A refused call's claimed issuer, action and resource are the caller's
        # own words, so each is a short digest. An issuer this policy names is
        # the owner's own text. The detail and the note are shown only in
        # fixed words. Each part on its own, so that a long detail never hides
        # the reason.
        issuer = decision.issuer
        named = isinstance(issuer, str) and issuer in self._named
        detail = _loggable(decision.reason or "")
        shown_detail = _refused_detail(decision.reason, decision.detail)
        if shown_detail:
            detail += f" ({shown_detail})"
        if decision.note:
            # A note about an except names the policy's own rule, so it is
            # the owner's text and is shown as written.
            note = decision.note
            owners = note in self._fence_notes or note in self._pin_notes
            if not owners and isinstance(issuer, str) and issuer.startswith("did:key:z6Mk"):
                owners = note == _no_pin_note(issuer)
            owners = owners or note in _ONE_SIGNATURE_NOTES or _is_grant_names_no_key_note(note)
            shown_note = note if owners else _refused_note(note)
            detail += f" [{_loggable(shown_note, 400)}]"
        if decision.code is not None and decision.code != decision._sent_code():
            # The reason and detail do not say this much on their own.
            detail += f" code={decision.code}"
        action = log_digest(call.action)
        who = _loggable(issuer) if named else log_digest(issuer)
        resource = _refused_resource(call)
        self._deny_lines.say(
            (who, action, resource, detail),
            "%s  %s  %s  %s  %s",
            "DENY ",
            who,
            action,
            resource,
            detail,
        )


class RepeatedLines:
    """Refused lines, said in full a few times, then counted.

    One caller that keeps sending the same refused call would fill the log
    with lines that say the same thing. A refusal is the same when it has the
    same caller, action, resource and words. The first five of one refusal in
    a window print in full; the rest are counted, and one line says how many:
    ``DENY x75  <caller>  <action>  <resource>  <words>``, when 10 seconds
    have passed since the window started, and when the program ends. Then a
    new window starts, and the next five print in full again. A second
    caller's refusals are its own, so they always print. The audit trail
    still has every call. With the ``vouch`` logger at DEBUG (``vouch -v``),
    every line is printed as it happens.
    """

    #: Seconds a window lasts: the time between two count lines of one refusal.
    WINDOW = 10.0
    #: The most refusals counted at once; past it, each is said and cleared.
    MOST = 256
    #: How many of one refusal print in full in a window before the rest are
    #: counted.
    FULL = 5

    def __init__(self, log: logging.Logger) -> None:
        self._log = log
        self._lock = threading.Lock()
        # Each refusal: [counted and not said yet, when its window started,
        # said in full in this window].
        self._groups: Dict[Tuple[str, ...], List[Any]] = {}
        import atexit
        import weakref

        atexit.register(_flush_repeated, weakref.ref(self))

    def say(self, key: Tuple[str, ...], fmt: str, *args: Any) -> None:
        """Log ``fmt % args`` the first :attr:`FULL` times in a window that
        ``key`` (caller, action, resource, words) is refused, then count it."""
        if self._log.isEnabledFor(logging.DEBUG):
            self._log.warning(fmt, *args)
            return
        now = time.monotonic()
        due: List[Tuple[Tuple[str, ...], int]] = []
        full = False
        with self._lock:
            group = self._groups.get(key)
            if group is None:
                if len(self._groups) >= self.MOST:
                    due = [(k, g[0]) for k, g in self._groups.items() if g[0]]
                    self._groups.clear()
                group = self._groups[key] = [0, now, 0]
            if now - group[1] >= self.WINDOW:
                # The window ended: its count is said, and a new one starts.
                if group[0]:
                    due.append((key, group[0]))
                group[0], group[1], group[2] = 0, now, 0
            if group[2] < self.FULL:
                group[2] += 1
                full = True
            else:
                group[0] += 1
        for one, count in due:
            self._count_line(one, count)
        if full:
            self._log.warning(fmt, *args)

    def flush(self) -> None:
        """Say every count not said yet."""
        now = time.monotonic()
        with self._lock:
            due = [(k, g[0]) for k, g in self._groups.items() if g[0]]
            for group in self._groups.values():
                if group[0]:
                    group[0], group[1], group[2] = 0, now, 0
        for one, count in due:
            self._count_line(one, count)

    def _count_line(self, key: Tuple[str, ...], count: int) -> None:
        self._log.warning(
            "DENY x%d  %s  (the same refusal again; the audit trail has each call)",
            count,
            "  ".join(key),
        )


def _flush_repeated(ref: Any) -> None:
    lines = ref()
    if lines is not None:
        try:
            lines.flush()
        except Exception:  # noqa: BLE001 - a count line at exit never matters more
            pass


# The note of an allowed call under a job card that carries the Ed25519
# proof alone, where one signature is enough, in the core's words
# (guard::NOTE_JOB_CALL_ED25519_ALONE).
NOTE_JOB_CALL_ED25519_ALONE = "the call under the job card is signed with Ed25519 alone"

#: The start of the note when an ML-DSA proof below the card was not checked,
#: since this guard has no ML-DSA key for who signed it; their names follow.
NOTE_ONLY_ED25519_CHECKED = "only the Ed25519 signature was checked for"

_ED25519_NOTES = (NOTE_JOB_CALL_ED25519_ALONE, NOTE_ONLY_ED25519_CHECKED)

#: The start of the log note for a credential that did not verify because
#: this policy pins no ML-DSA key for a did:key it trusts, in the core's
#: words (guard::NOTE_NO_MLDSA_PIN). The caller is never told.
NOTE_NO_MLDSA_PIN = "post-quantum checks are on, and the policy pins no ML-DSA key for"

#: The start of the log note for an agent whose grant does not say which
#: ML-DSA key is its own (guard::NOTE_GRANT_NAMES_NO_KEY).
NOTE_GRANT_NAMES_NO_KEY = "a grant does not name the ML-DSA key of"

#: Why a grant was refused, in the core's words (hybrid::CAUSE_KEY_NOT_KNOWN and
#: hybrid::CAUSE_PROOF_MISSING).
_CAUSE_KEY_NOT_KNOWN = "a proof whose key is not known"
_CAUSE_PROOF_MISSING = "a post-quantum proof is missing"

#: Why a call with one signature was refused, in the core's words
#: (decision::REASON_NEEDS_PQ_PROOF).
_REASON_NEEDS_PQ_PROOF = "a post-quantum proof is required"

#: The log note when a call let through on its card's pinned owner is not
#: one the card's lines decide.
NOTE_NOT_THE_CARDS = "the call is not one the job card decides"

#: The log note when the ``spiffe=`` object cannot say whom it knows, and only
#: a grant says which ML-DSA key an agent has.
NOTE_NO_SPIFFE_IDS = (
    "only a grant names the ML-DSA key of an agent in this chain, and the spiffe= object cannot "
    "say whether it knows that agent. Add spiffe_ids(did) to the object: it returns the SPIFFE "
    "IDs you keep for that agent, or an empty list. Or pin the agent's key in trust.keys"
)


def _grant_names_no_key_note(did: str) -> str:
    """The log note for the agent ``did``, and the two ways out (the core's
    words)."""
    return (
        f"{NOTE_GRANT_NAMES_NO_KEY} {did}. Have the agent write its line with `vouch whoami "
        "--keys > agent.txt`, and make its grant or job card again for that line (`vouch delegate "
        "--to agent.txt`). Or pin its key here: `vouch trust --mldsa-key agent.txt`. A helper made "
        "with 5.1.0 or later needs neither"
    )


#: A did:key of an Ed25519 key: plain letters and digits, so safe in a log line.
_ED25519_DID = re.compile(r"did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}")


def _is_grant_names_no_key_note(note: str) -> bool:
    """True for this guard's own words about a did:key, whatever the caller sent."""
    found = _ED25519_DID.match(note, len(NOTE_GRANT_NAMES_NO_KEY) + 1)
    return found is not None and note == _grant_names_no_key_note(found.group())


#: The start of the log note for a call or a grant with one signature, where
#: the policy asks for both (guard::NOTE_ONE_SIGNATURE).
NOTE_ONE_SIGNATURE = "this policy asks for two signatures, Ed25519 and ML-DSA, and"


def _one_signature_note_of(what: str) -> str:
    return (
        f"{NOTE_ONE_SIGNATURE} {what} has Ed25519 alone. Make the grant and sign the call with "
        "Vouch Protocol 5.1.0 or later, which signs with both. To take one signature instead, "
        "set credential.requirePostQuantum to false in this policy"
    )


_ONE_SIGNATURE_NOTES = tuple(map(_one_signature_note_of, ("the call", "a grant in its chain")))


def _one_signature_note(credential: Mapping[str, Any]) -> Optional[str]:
    """The log note when the call or a grant of its chain carries the Ed25519
    proof alone, and what to do (the core's words)."""
    of_call, of_grant = _ONE_SIGNATURE_NOTES
    if _ed25519_alone(credential):
        return of_call
    return of_grant if any(map(_ed25519_alone, _chain_grants(credential))) else None


def _signer_no_grant_names(
    credential: Mapping[str, Any], claimed: str, pinned: Mapping[str, Any]
) -> Optional[str]:
    """The first signer below the root whose ML-DSA proof has no key to check it
    with: this policy pins none, and the grant it signs under names none."""
    documents = [*_chain_grants(credential), credential]
    for grant, signed in zip(documents, documents[1:]):
        did = claimed if signed is credential else _issuer_did(signed)
        pin = pinned.get(did) if did is not None else None
        if did is None or not _ED25519_DID.fullmatch(did) or (pin is not None and pin.mldsa):
            continue
        subject = grant.get("credentialSubject")
        intent = subject.get("intent") if isinstance(subject, Mapping) else None
        named = intent.get("delegateeKeys") if isinstance(intent, Mapping) else None
        if _carries_mldsa(signed) and not (isinstance(named, Mapping) and "mldsa" in named):
            return did
    return None


def _no_pin_note(did: str) -> str:
    """The log note for ``did``, a did:key with no ML-DSA key pinned, and how
    to pin it (the core's words)."""
    ed25519 = did[len("did:key:") :]
    return (
        f"{NOTE_NO_MLDSA_PIN} {did}: a did:key names only its Ed25519 key. Pin its "
        f'ML-DSA key in trust.keys: "{did}": {{"ed25519": "{ed25519}", '
        f'"mldsa": "<what vouch whoami --mldsa-key prints on the signer'
        "'s computer>\"}"
    )


def _claimed_chain(credential: Any) -> List[Any]:
    """The DIDs a credential's delegation chain names, as claimed."""
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    links = subject.get("delegationChain") if isinstance(subject, dict) else None
    if not isinstance(links, list):
        return []
    links = [link for link in links if isinstance(link, dict)]
    return [did for link in links for did in (link.get("issuer"), link.get("subject"))]


def _asks_post_quantum(policy: Policy, card_pinned: bool) -> bool:
    """Whether ``policy`` asks this caller for a post-quantum proof, on its call
    and on its workload binding. Only under a card from a pinned owner may the
    Ed25519 proof decide alone; every other call follows the policy. A caller
    whose ML-DSA key is known, from a pin or from the card or grant it signs
    under, needs both proofs whatever this says."""
    return policy.credential.require_post_quantum and not card_pinned


def _carries_mldsa(credential: Any) -> bool:
    """True when the credential carries an ML-DSA proof."""
    proof = credential.get("proof") if isinstance(credential, dict) else None
    proofs = proof if isinstance(proof, list) else [proof]
    return any(
        isinstance(p, dict) and str(p.get("cryptosuite", "")).startswith("mldsa") for p in proofs
    )


def _ed25519_alone(credential: Mapping[str, Any]) -> bool:
    """True when every proof the credential carries is an Ed25519 one."""
    proof = credential.get("proof")
    proofs = proof if isinstance(proof, list) else [proof]
    return bool(proofs) and all(
        isinstance(p, Mapping) and p.get("cryptosuite") == "eddsa-jcs-2022" for p in proofs
    )


def _chain_grants(credential: Any) -> List[Mapping[str, Any]]:
    """The grants of the credential's embedded chain, root first."""
    subject = credential.get("credentialSubject") if isinstance(credential, Mapping) else None
    links = subject.get("delegationChain") if isinstance(subject, Mapping) else None
    grants = [
        link.get("parentCredential")
        for link in (links if isinstance(links, list) else [])
        if isinstance(link, Mapping)
    ]
    return [grant for grant in grants if isinstance(grant, Mapping)]


def _chain_root(credential: Any) -> Optional[Mapping[str, Any]]:
    """The first grant of the credential's embedded chain, or None."""
    return next(iter(_chain_grants(credential)), None)


def _issuer_did(credential: Mapping[str, Any]) -> Optional[str]:
    """The issuer DID a credential names, or None."""
    issuer = credential.get("issuer")
    if isinstance(issuer, Mapping):
        issuer = issuer.get("id")
    if isinstance(issuer, str) and issuer.startswith("did:") and len(issuer) > 4:
        return issuer
    return None


def _mldsa_raw(value: Any) -> Optional[bytes]:
    """The raw key of an ML-DSA Multikey ("u", base64url), or None."""
    from vouch.crypto import multikey

    if not isinstance(value, str) or not value.startswith("u"):
        return None
    try:
        algorithm, raw = multikey.decode(value)
    except ValueError:
        return None
    return raw if algorithm in multikey.MLDSA_ALGORITHMS else None


def _root_card_mldsa(grant: Mapping[str, Any]) -> Optional[bytes]:
    """The ML-DSA key a root job card names for its owner, or None: for a
    grant that is under another grant, a card that does not read, or a card
    that names no ML-DSA key."""
    from vouch.job import _rules as job_rules

    subject = grant.get("credentialSubject")
    if not isinstance(subject, Mapping):
        return None
    links = subject.get("delegationChain")
    if "parentGrantDigest" in subject or (isinstance(links, list) and links):
        return None
    job = job_rules.job_of(grant)
    if job is None:
        return None
    try:
        card = job_rules.rule("job.validate", card=job)["card"]
    except (ValueError, KeyError, TypeError):
        return None
    return _mldsa_raw(card.get("mldsaPublicKey") if isinstance(card, Mapping) else None)


def _card_owner_pinned(credential: Any, keys: Mapping[str, Any]) -> bool:
    """True when the credential's chain starts with a job card whose owner is
    pinned in ``keys`` with an ML-DSA key, and the card names that same key.
    Only such a call may carry the Ed25519 proof alone under
    ``requirePostQuantum``: the card itself still needs both proofs, under
    the owner's pinned keys."""
    root = _chain_root(credential)
    named = _root_card_mldsa(root) if root is not None else None
    if named is None:
        return False
    owner = _issuer_did(root)
    pin = keys.get(owner) if owner is not None else None
    return pin is not None and _mldsa_raw(pin.mldsa) == named


#: Said after the first allowed line a program with no logging set up sees.
FIRST_ALLOWED_NOTE = (
    "(Vouch Protocol shows only the first allowed call when logging is not set up. "
    "To see every one, add: logging.basicConfig(level=logging.INFO))"
)

_first_allowed_lock = threading.Lock()
_first_allowed_shown = False


def _logging_untouched() -> bool:
    """True when the program set up no logging at all: Python's defaults
    everywhere this guard's log lines pass, and no handler anywhere.

    No handler or level on ``vouch.guard``, ``vouch`` or the root (the root
    still at WARNING), nothing turned off, and no logger in the process with a
    handler other than a NullHandler. A server such as gunicorn or uvicorn
    puts handlers on its own loggers, so it counts as set up.
    """
    root = logging.getLogger()
    if root.handlers or root.level != logging.WARNING or logger.manager.disable:
        return False
    node: Optional[logging.Logger] = logger
    while node is not None and node is not root:
        if node.handlers or node.level != logging.NOTSET or node.disabled or not node.propagate:
            return False
        node = node.parent
    for other in list(logger.manager.loggerDict.values()):
        if isinstance(other, logging.Logger) and any(
            not isinstance(h, logging.NullHandler) for h in other.handlers
        ):
            return False
    return True


def _first_allowed(line: Tuple[Any, ...]) -> None:
    """Show the first allowed call of a guarded function once, on standard
    error, when the program set up no logging at all.

    Python then shows warnings only, so refused calls print and allowed ones
    do not, and someone trying the guard for the first time sees nothing when
    it works. The first allowed call decides, once: if the program set up
    logging in any way (see :func:`_logging_untouched`), or there is no
    last-resort output, nothing is ever shown, and a program's own settings
    are left as they are. Nothing more is shown after the first line.
    """
    global _first_allowed_shown
    if _first_allowed_shown:
        return
    with _first_allowed_lock:
        if _first_allowed_shown:
            return
        _first_allowed_shown = True
    last_resort = logging.lastResort
    if last_resort is None or not _logging_untouched():
        return
    fmt, *args = line
    record = logger.makeRecord(
        logger.name, logging.INFO, __file__, 0, fmt + FIRST_ALLOWED_NOTE, tuple(args), None
    )
    try:
        last_resort.handle(record)
    except Exception:  # noqa: BLE001 - showing a line never changes the decision
        pass


audit_logger = logging.getLogger("vouch.audit")


class _Recording:
    """Where a running guard records: the trail, whether an entry is
    required, the policy's id, and whether the default place could be
    written at start."""

    __slots__ = ("path", "required", "policy_id", "on")

    def __init__(self, path: str, required: bool, policy_id: str, on: bool) -> None:
        self.path = path
        self.required = required
        self.policy_id = policy_id
        self.on = on

    def ready(self) -> bool:
        """Whether an entry could be written now. It never raises."""
        from vouch._corecall import call as core_call

        try:
            return core_call("guard_audit", {"fn": "ready", "path": self.path}).get("ready") is True
        except Exception:  # noqa: BLE001 - not ready
            return False

    def write(self, decision: Decision, call: Call, now: datetime) -> bool:
        """Write one entry through the core's trail writer, the same one
        every SDK uses. True when it was written. It never raises."""
        from vouch._corecall import call as core_call

        shown: Dict[str, Any] = {"action": call.action}
        if call.log_args is not None or call.log_resource is not None:
            # An adapter that has the arguments says what may be shown of
            # what the call acts on: never the arguments themselves.
            shown["logResource"] = call.log_resource
        else:
            shown["resource"] = call.resource
        passport = decision.passport
        seen = None
        if passport is not None:
            found = {
                "issuer": getattr(passport, "issuer", None),
                "credentialId": getattr(passport, "credential_id", None),
                "keyNamedBy": getattr(passport, "key_named_by", None),
            }
            seen = {k: v for k, v in found.items() if isinstance(v, str) and v}
        try:
            answer = core_call(
                "guard_audit",
                {
                    "fn": "record",
                    "path": self.path,
                    "now": timefmt.format_protocol_time(now),
                    "policyId": self.policy_id,
                    "call": shown,
                    "decision": {
                        "allowed": bool(decision.allowed),
                        "reason": decision.reason,
                        "code": decision.code,
                        "issuer": decision.issuer if isinstance(decision.issuer, str) else None,
                        "ruleId": decision.rule_id if isinstance(decision.rule_id, str) else None,
                        "passport": seen,
                    },
                },
            )
        except Exception as exc:  # noqa: BLE001 - not written; said here
            audit_logger.warning(
                "Vouch Protocol cannot record decisions in %s (%s).", self.path, type(exc).__name__
            )
            return False
        _say(answer.get("say"))
        return answer.get("written") is True


def _say(say: Any) -> None:
    """Log what the core has to say about the trail, at its level."""
    if isinstance(say, dict) and isinstance(say.get("text"), str):
        level = logging.WARNING if say.get("level") == "warning" else logging.INFO
        audit_logger.log(level, "%s", say["text"])


def _audit_given(audit: Any) -> Any:
    """The ``audit=`` setting as the core reads it."""
    if audit is None or isinstance(audit, bool):
        return audit
    if isinstance(audit, (str, os.PathLike)):
        return os.fspath(audit)
    if isinstance(audit, Mapping):
        return {k: (os.fspath(v) if isinstance(v, os.PathLike) else v) for k, v in audit.items()}
    from vouch.accountability.audit_trail import AuditTrail

    if isinstance(audit, AuditTrail) and audit.path:
        return audit.path
    raise PolicyError(
        "audit takes False, a file's path, an AuditTrail kept in a file, or "
        '{"file": ..., "required": True}'
    )


def _policy_text(policy: Policy) -> str:
    """The policy as JSON the core reads: every default filled in. A Redis
    replay store's address is never shown, so any address stands for it."""
    document = policy.to_dict()
    network = document.get("network")
    if isinstance(network, dict) and network.get("replayStore") == "<url>":
        network["replayStore"] = "redis://replay-store"
    return json.dumps(document)


def _policy_file(policy: Policy) -> Optional[str]:
    return policy.file or (None if policy.source.startswith("<") else policy.source)


def audit_place(policy: Optional[Policy] = None, audit: Any = None) -> Optional[str]:
    """The file a guard with this policy records in, worked out without
    touching any file, or None when recording is off. With no policy, the
    place for rules written in code: ``vouch-audit.jsonl`` in the current
    folder."""
    from vouch._corecall import call as core_call

    if policy is None:
        policy = Policy()
    answer = core_call(
        "guard_audit",
        {
            "fn": "place",
            "policy": _policy_text(policy),
            "policyFile": _policy_file(policy),
            "folder": _here(),
            "given": _audit_given(audit),
        },
    )
    path = answer.get("path")
    return path if isinstance(path, str) else None


def _here() -> Optional[str]:
    """The current folder, or None when it was removed (a policy file's
    folder is then the one that counts)."""
    try:
        return os.getcwd()
    except OSError:
        return None


def _start_audit(policy: Policy, audit: Any) -> Optional[_Recording]:
    """Where the guard records, checked once: None when it is off."""
    from vouch._corecall import call as core_call

    file = _policy_file(policy)
    try:
        answer = core_call(
            "guard_audit",
            {
                "fn": "start",
                "policy": _policy_text(policy),
                "policyFile": file,
                "folder": _here(),
                "given": _audit_given(audit),
            },
        )
    except ValueError as exc:
        raise PolicyError(str(exc)) from None
    if isinstance(answer.get("error"), str):
        raise PolicyError(answer["error"])
    _say(answer.get("say"))
    path = answer.get("path")
    if not isinstance(path, str):
        return None
    return _Recording(
        path, answer.get("required") is True, str(answer.get("policyId")), answer.get("ok") is True
    )


def short_resource(value: Any) -> Optional[str]:
    """What an allowed log line shows a call acts on: ``value`` when it is
    printable text of at most 128 characters, else None. Every Python adapter
    uses this one rule, the same as the core and every SDK
    (test-vectors/guard-audit, "shown"): printable letters from any language
    are shown."""
    if isinstance(value, str) and len(value) <= 128 and value.isprintable():
        return value
    return None


def _fence_note(rules: Any) -> Optional[str]:
    """For the server's log: the entry whose ``except`` refused the call, and
    whether it covers the call or the resource is not in a strict form,
    which that ``except`` needs. The caller's refusal never names it."""
    if not rules.fence:
        return None
    return _fence_words(rules.fence, bool(getattr(rules, "not_plain", False)))


def _fence_words(rule_id: str, not_plain: bool) -> str:
    """The log note for the entry ``rule_id`` whose ``except`` refused a call
    (see :func:`_fence_note`)."""
    if not_plain:
        from vouch.policy.rules import STRICT_FORM

        return (
            f"the resource is not in a strict form, which the except in rule {rule_id} "
            f"needs: {STRICT_FORM}"
        )
    return f"an except in rule {rule_id}"


def _fence_notes(rules: Any) -> frozenset:
    """Every note :func:`_fence_note` can give for ``rules``: the policy's
    own words, which a refused log line shows as written."""
    fence_map = getattr(rules, "fence_map", None)
    if not callable(fence_map):
        return frozenset()
    ids = {rule.id for entries in fence_map().values() for rule in entries if rule.id}
    return frozenset(_fence_words(i, plain) for i in ids for plain in (False, True))


def _cut(value: str, limit: int = 160) -> str:
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _loggable(value: Any, limit: int = 160) -> str:
    """``value`` when it is printable text of at most ``limit`` characters,
    else a stand-in, so a log line stays one line."""
    if isinstance(value, str) and len(value) <= limit and value.isprintable():
        return value
    return "<unprintable>"


def _refused_resource(call: Call) -> str:
    """A refused line's resource: the digest of what the call acts on, and
    the arguments' digest after it when the adapter gave one."""
    from vouch.telemetry import log_digest

    shown = call.log_resource
    args = call.log_args
    if args is None:
        return log_digest(shown if shown is not None else call.resource)
    # An adapter's args digest is shown as it is; anything else is digested.
    args = args if isinstance(args, str) and _ARGS_DIGEST.fullmatch(args) else log_digest(args)
    return args if shown is None else f"{log_digest(shown)} {args}"


def _refused_detail(reason: Optional[str], detail: Optional[str]) -> Optional[str]:
    """A refused line's detail in fixed words, or None. The details that are
    built from the call or the credential (the claimed issuer, the claimed
    intent's action or target) are never shown as written. Why the arguments
    do not fit a resource template is shown: it names only the owner's
    template and its fields, never an argument's value."""
    if not detail:
        return None
    if detail.startswith(DETAIL_TEMPLATE + ": "):
        return _loggable(_cut(detail))
    if detail in _fixed_details():
        return detail
    if reason == REASON_MISMATCH:
        for name in ("intent.action", "intent.target"):
            if detail.startswith(name + " is "):
                return f"{name} differs"
    if reason == REASON_UNTRUSTED_ISSUER and detail.endswith(NO_GRANT):
        return NO_GRANT[2:]
    return None


def _refused_note(note: str) -> str:
    """A refused line's note in fixed words. A note is a code, an error's
    type name (``...Error``), a count, or one of the fixed sentences; any
    other part of it (which could hold a URL, a DID or other text from the
    call) is a digest."""
    from vouch.telemetry import log_digest

    if note in _FIXED_NOTES or note in _ADDED_WORDS:
        return note
    if _CODE.fullmatch(note) or _TYPE_NAME.fullmatch(note):
        return note
    if note.startswith(_RULES_FIRST) and note[len(_RULES_FIRST) :] in _RULE_REASONS:
        return note
    head, sep, tail = note.partition(":")
    if sep and _CODE.fullmatch(head):
        parts = tail.split(",")
        if not all(_TYPE_NAME.fullmatch(part) or _COUNT.fullmatch(part) for part in parts):
            return f"{head}:{log_digest(tail)}"
        if head == NOTE_AHEAD:
            # The grant's number is whatever its signer wrote: only the
            # guard's own number is shown.
            kept = [part for part in parts if not part.startswith("grant=")]
            return f"{head}:{','.join(kept)}" if kept else head
        return note
    return log_digest(note)


_ARGS_DIGEST = re.compile(r"args=(?:sha256:[0-9a-f]{16}|-)")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_TYPE_NAME = re.compile(r"[A-Z][A-Za-z0-9]{0,47}(?:Error|Exception|Warning)")
_COUNT = re.compile(r"[a-z]{1,16}=[0-9?]{1,20}")
_RULES_FIRST = "rules before verification: "


#: Fixed refusal words an adapter adds to its own refusals (the tool
#: governor, the A2A card check). See :func:`add_fixed_words`.
_ADDED_WORDS: Set[str] = set()


def add_fixed_words(*words: str) -> None:
    """Let a refused log line and span show these words as written.

    An adapter that refuses a call through the guard with its own detail or
    note calls this once, at import, with its constant sentences. Only fixed
    text the adapter wrote goes here, never text built from the call.
    """
    _ADDED_WORDS.update(words)


def _fixed_details() -> frozenset:
    from vouch.identity.spiffe import DETAILS

    return (
        frozenset(value for name, value in globals().items() if name.startswith("DETAIL_"))
        | frozenset(DETAILS)
        | frozenset(_ADDED_WORDS)
    )


def _span_start(call: Call) -> Dict[str, Any]:
    from vouch import telemetry

    return {
        telemetry.ATTR_TRANSPORT: telemetry.showable_text(call.transport or None, "<transport>"),
        telemetry.ATTR_TIER: telemetry.showable_text(call.tier or None, "<tier>"),
    }


def _span_decision(op: Any, decision: Decision, call: Call) -> None:
    """The decision on the guard's span: the fixed reason, the detail only
    when it is one of the fixed details (an untrusted issuer's detail is the
    DID it claimed) or starts with the one for a template, and the verified
    issuer only when allowed. A refused call's action is ``<action>``: the
    caller chose it, and may have written a DID or anything else there."""
    from vouch import telemetry

    if not telemetry.enabled():
        return
    action = telemetry.showable_action(call.action)
    if action is not None and not decision.allowed:
        action = telemetry.ACTION_STAND_IN
    op.set(telemetry.ATTR_ACTION, action)
    detail = decision.detail
    if detail is not None and detail.startswith(DETAIL_TEMPLATE + ": "):
        detail = DETAIL_TEMPLATE
    detail = detail if detail in _fixed_details() else None
    # A refusal reason that is not one of the guard's fixed reasons (say, one
    # an adapter built from the call) is shown as ``refused``, as the core does.
    reason = decision.reason if decision.reason in REASONS else "refused"
    op.decision(decision.allowed, reason, detail)
    if not decision.allowed:
        # Only a partner the operator named (enable(record_refused_issuers=...)).
        op.set(telemetry.ATTR_REFUSED_ISSUER, telemetry.refused_issuer(decision.issuer))
    if decision.allowed:
        passport = decision.passport
        op.set(telemetry.ATTR_RULE_ID, telemetry.showable_text(decision.rule_id or None, "<rule>"))
        if passport is not None:
            op.set(telemetry.ATTR_DID, telemetry.showable_text(passport.issuer or None, "<did>"))
            op.set(
                telemetry.ATTR_CREDENTIAL_ID,
                telemetry.showable_text(passport.credential_id, "<credential>"),
            )


def _registry_refusal(registry: Any, passport: Any, budget: float) -> Optional[Tuple[str, str]]:
    """Ask a DID revocation registry about the issuer and every DID in its
    chain, within ``budget`` seconds: None, or (reason, note)."""
    from vouch.status.registry import ask_is_revoked

    dids = [passport.issuer]
    for link in passport.delegation_chain or []:
        for did in (getattr(link, "issuer", None), getattr(link, "subject", None)):
            if isinstance(did, str) and did and did not in dids:
                dids.append(did)
    deadline = time.monotonic() + budget

    def left() -> float:
        return deadline - time.monotonic()

    try:
        for did in dids:
            if left() <= 0:
                return REASON_STATUS_UNAVAILABLE, "revocation_unavailable:budget"
            answer = ask_is_revoked(registry, did, left)
            if answer is True:
                return REASON_REVOKED, "issuer_revoked"
            if answer is not False:
                return REASON_STATUS_UNAVAILABLE, "revocation_unavailable"
    except Exception as exc:  # noqa: BLE001 - an unknown state is not "not revoked"
        return REASON_STATUS_UNAVAILABLE, f"revocation_unavailable:{type(exc).__name__}"
    return None


# -- configuration -------------------------------------------------------------


class _ThatCounts:
    """An authority or epoch source without what an authority on this server's
    own revoked list (``listed``, None when it has none) said. Every
    ``AuthorityEpochs`` it asks leaves that out. A source that keeps its
    epochs elsewhere can have a method ``without_revoked(is_revoked)`` that
    returns it without them."""

    def __init__(self, source: Any, listed: Optional[str]) -> None:
        self._listed = listed
        without = getattr(source, "without_revoked", None)
        has_it = listed is not None and callable(without)
        self._source = without(self._is_revoked) if has_it else source

    def _is_revoked(self, did: str) -> bool:
        return self._listed is not None and refused_by(self._listed, {"issuer": did}) is not None

    def __call__(self, issuer: str, live_pass: Any) -> Any:
        return self._ask(self._source, issuer, live_pass)

    def epoch(self, did: str) -> Any:
        return self._ask(self._source.epoch, did)

    def _ask(self, question: Callable[..., Any], *about: Any) -> Any:
        asking = True
        before = epochs_left_out.set(lambda did: asking and self._is_revoked(did))
        try:
            return question(*about)
        finally:
            epochs_left_out.reset(before)
            asking = False  # work the source left running is asked for no call


def that_counts(source: Any, listed: Optional[str]) -> Any:
    """``source``, for one call that is decided on the revoked list ``listed``."""
    return None if source is None else _ThatCounts(source, listed)


def _check_policy(policy: Policy, authority_source: Optional[AuthoritySource]) -> None:
    trust = policy.trust
    if not (trust.issuers or trust.keys or trust.roots or trust.allow_any_issuer):
        raise PolicyError(
            "the guard needs to know who may call it, and the policy trusts nobody yet: run "
            "vouch trust yourcompany.com (or set trust.issuers, trust.keys or trust.roots, or "
            "trust.allowAnyIssuer for an open endpoint)"
        )
    if not policy.rules.ok:
        raise PolicyError(f"the rules did not load: {policy.rules.malformed_reason}")
    if not policy.rules.by_did:
        raise PolicyError("the guard has no rules, so it would refuse every call")
    if policy.checks.chain == "required" and not trust.roots:
        raise PolicyError(
            "a chain is required but trust.roots is empty, so nothing says where a chain may start"
        )
    if trust.accept_delegates and not trust.roots:
        raise PolicyError("accepting delegates needs trust.roots")
    if not 1 <= policy.credential.max_lifetime <= MAX_LIFETIME_LIMIT:
        raise PolicyError(
            "credential.maxLifetime must be between 1s and 12h, so every accepted "
            "credential stays single use"
        )
    grant_limit = policy.credential.max_grant_lifetime
    if grant_limit is not None and not (
        MIN_GRANT_LIFETIME <= grant_limit <= MAX_GRANT_LIFETIME_LIMIT
    ):
        raise PolicyError("credential.maxGrantLifetime must be between 1m and 400d")
    if authority_source is None:
        for tier in policy.freshness.needs_authority():
            raise PolicyError(
                f'freshness tier "{tier}" checks authority state but this component has no '
                "authority source"
            )
    if not policy.heartbeat.trusted_vitals:
        for tier in policy.freshness.needs_session():
            raise PolicyError(
                f'freshness tier "{tier}" requires a session but heartbeat.vitals is empty'
            )


def _say_no_live_pass(policy: Policy) -> None:
    """Name the tiers that take calls with no live pass although the policy
    names a vitals service."""
    if not policy.heartbeat.trusted_vitals:
        return
    open_tiers = [n for n in TIERS if not policy.freshness.tier(n, True).require_session]
    if open_tiers:
        logger.warning(
            "Vouch Protocol: heartbeat.vitals is set, but these tiers take calls with no live "
            'pass, because the policy says "requireSession": false: %s',
            ", ".join(open_tiers),
        )


def _checks_epochs(policy: Policy) -> bool:
    """True when the policy writes a tier whose authority rule checks the
    epoch."""
    return any(
        t.authority is not None and t.authority.enforce_epoch
        for t in policy.freshness.tiers.values()
    )


def _vitals_keys(policy: Policy) -> Dict[str, Any]:
    """``{vitals DID: key}`` for the trusted vitals services: a pinned key, or
    the key a did:key carries."""
    keys: Dict[str, Any] = {}
    for did in policy.heartbeat.trusted_vitals:
        pinned = policy.trust.keys.get(did)
        if pinned is not None:
            from vouch.crypto.ed25519_check import public_key_from_bytes
            from vouch.crypto.multikey import decode

            keys[did] = public_key_from_bytes(decode(pinned.ed25519)[1])
        elif did.startswith("did:key:"):
            from vouch.verifier import _resolve_did_key

            key = _resolve_did_key(did)
            if key is None:
                raise PolicyError(f"heartbeat.vitals: {did[:80]} is not a usable did:key")
            keys[did] = key
        else:
            raise PolicyError(f"heartbeat.vitals: {did[:80]} has no key; pin it in trust.keys")
    return keys


# -- helpers -------------------------------------------------------------------


def _with(decision: Decision, **extra: Any) -> Decision:
    case = extra.pop("help_case", None)
    time = extra.pop("help_time", None)
    kept = decision._case_of(decision.reason, decision.detail)
    if kept is not None:
        time = decision._case_time_of(decision.reason, decision.detail)
    values = {
        "allowed": decision.allowed,
        "reason": decision.reason,
        "detail": decision.detail,
        "passport": decision.passport,
        "rule_id": decision.rule_id,
        "issuer": decision.issuer,
        "note": decision.note,
        "code": decision.code,
    }
    for key, value in extra.items():
        if value is not None and values.get(key) is None:
            values[key] = value
    out = Decision(**values)
    out._keep_case(kept if kept is not None else case, out.reason, out.detail, time)
    out._keep_one_signature(decision.one_signature)
    return out


def with_help_case(decision: Decision, case: str) -> Decision:
    """``decision`` with the help for ``case`` (see :func:`vouch._help.help_for`),
    for an adapter that knows more than the guard, such as that the tool is
    in the list the caller sees. Reason, detail, code and note stay as they
    are, and so does a case the decision already has."""
    return _with(decision, help_case=case)


#: The refusals over a status list that was not used, and what the log says
#: when one was fetched and nothing was wrong with the list itself.
_LIST_NOT_USED = (REASON_STATUS_UNAVAILABLE, REASON_GRANT_STATUS_UNAVAILABLE)
_LIST_NOT_FETCHED = "the status list could not be fetched"
_NOTHING_FETCHES = "nothing fetches status lists here: give the guard a status_fetch function"
_LIST_DOES_NOT_FIT = (
    "the status list does not fit this credential: it has expired, its signature is wrong, "
    "or it is another list"
)
#: The notes a refused line shows as written: each is fixed text.
_FIXED_NOTES = frozenset(
    (
        _LIST_NOT_FETCHED,
        _NOTHING_FETCHES,
        _LIST_DOES_NOT_FIT,
        "host not in fetchHosts",
        "build the guard with spiffe=SpiffeBindings(...)",
        "the authority source gave no answer",
        "the last seen epoch is not a whole number",
        "a status list URL is https with no user name or password",
        "the status list host is not in network.fetchHosts",
        "the status list has no validFrom, so its age is not known",
        "the status list is older than this tier accepts",
        # Which proof of a grant was refused (the core's causes).
        "a proof whose key is not known",
        "did_deactivated",
        "the signer's DID document could not be fetched, so its ML-DSA key is not known",
        "a post-quantum proof is missing",
        # Whether the signature of a credential refused for its time window
        # holds (the core's causes).
        "the signature holds",
        "the signature does not hold",
        NOTE_NO_SPIFFE_IDS,
    )
)


def _verify_refusal(reason: Optional[str]) -> Decision:
    """A fixed refusal for a failed verification. Nothing fetched is echoed."""
    if reason in _STATUS_REFUSALS:
        return _deny(_STATUS_REFUSALS[reason], _REVOKED_HERE.get(reason))
    if reason in _STORE_FAILURES:
        return _deny(REASON_DID_NOT_VERIFY, DETAIL_STORE_UNAVAILABLE)
    if isinstance(reason, str):
        if reason == "delegation_expired":
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_EXPIRED)
        if reason == "delegation_not_yet_valid":
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_NOT_YET_VALID)
        if reason == "scope_exceeds_parent:time":
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_WINDOW)
        if reason.startswith("scope_exceeds_parent:"):
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_SCOPE)
        if reason.startswith("the chain's starting point") or reason == "untrusted_principal":
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_CHAIN_UNTRUSTED)
        if reason == "delegation_chain_required":
            return _deny(REASON_DID_NOT_VERIFY, DETAIL_CHAIN_REQUIRED)
    return _deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED)


def _caps_spending(link: Any) -> bool:
    """True when the grant in a verified delegation link sets ``maxSpend``."""
    policy: Any = link
    for name in ("parentCredential", "credentialSubject", "intent", "policy"):
        policy = policy.get(name) if isinstance(policy, dict) else None
    return isinstance(policy, dict) and policy.get("maxSpend") is not None


#: A job card may count by an argument the tool never reads, so the call says
#: one number there and the tool runs with another.
_NOT_TAKEN = Decision(
    False,
    "outside the job card",
    "the call has an argument this tool does not take",
    code="job_outside",
)
_NOT_LISTED = Decision(
    False,
    "outside the job card",
    "this tool takes any argument, and the call has one that the tool does not list",
    code="job_outside",
)


#: The credential of a call that other guards of the same tool just let
#: through, and where those guards remember the credentials they saw.
_counted: "contextvars.ContextVar[Tuple[Any, Sequence[Any]]]" = contextvars.ContextVar(
    "vouch_counted", default=(None, ())
)


@contextlib.contextmanager
def counted_already(credential: Any, replay_stores: Sequence[Any]) -> Iterator[None]:
    """While a tool's second guard checks a call: its first guard marked and
    counted ``credential`` a moment ago, for this very call. In a replay store
    they share, one of ``replay_stores``, that is no second use, and neither is
    it in a job counter they share. Every other check is made as always. No
    ``replay_stores``: this guard is the first."""
    token = _counted.set((credential, replay_stores))
    try:
        yield
    finally:
        _counted.reset(token)


def _counted_before(credential: Any) -> Sequence[Any]:
    """The replay stores of the guards that just let ``credential`` through."""
    counted, stores = _counted.get()
    return stores if counted == credential else ()


def _same_store(one: Any, other: Any) -> bool:
    """Whether two replay stores are one: the same object, or the same place
    on the same Redis server, as each guard connects to it by itself."""
    from vouch.replay import RedisReplayStore

    if one is other:
        return True
    if type(one) is not RedisReplayStore or type(other) is not RedisReplayStore:
        return False
    pools = [getattr(store._redis, "connection_pool", None) for store in (one, other)]
    places = [getattr(pool, "connection_kwargs", None) for pool in pools]
    return one._prefix == other._prefix and (
        one._redis is other._redis or (bool(places[0]) and places[0] == places[1])
    )


def _not_taken(credential: Mapping[str, Any], call: Call) -> Optional[Decision]:
    """The refusal of a call under a job card that sends an argument the tool
    may not read, or None."""
    from vouch.job import _rules as job_rules

    if call.takes is None and not call.takes_any:
        return None
    sent = set(call.arguments or {})
    if sent <= set(call.takes or ()):
        return None
    if not call.takes_any:
        return _NOT_TAKEN
    links = credential["credentialSubject"]["delegationChain"]
    named = job_rules.arguments_named(links[0]["parentCredential"], call.action)
    return None if not named or (not call.takes and sent <= named) else _NOT_LISTED


def _job_resource(claimed: Any, arguments: Mapping[str, Any]) -> Optional[str]:
    """``claimed`` when it is a job call resource for exactly these arguments
    (``job:<card id>/sha256:<hex of their JCS>``), else None."""
    from vouch.job import _rules as job_rules

    card_id = job_rules.card_id_of(claimed)
    if card_id is None:
        return None
    try:
        expected = job_rules.call_resource(card_id, arguments)
    except (TypeError, ValueError):
        return None
    return claimed if expected == claimed else None


def _maybe_job(credential: Mapping[str, Any], call: Call) -> bool:
    """True when the call may be under a job card: the core is asked then."""
    from vouch.job import _rules as job_rules

    resource = call.resource if isinstance(call.resource, str) else ""
    return resource.startswith(job_rules.RESOURCE_PREFIX) or _root_has_card(credential)


def _job_pass_context(credential: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """``job.passContext`` for the credential, or None. A card the core cannot
    read gives None here: the job step refuses that call."""
    from vouch.job import _rules as job_rules

    try:
        return job_rules.pass_context(credential)
    except ValueError:
        return None


def _root_has_card(credential: Mapping[str, Any]) -> bool:
    """True when the first grant of the credential's chain is a job card."""
    from vouch.job import _rules as job_rules

    subject = credential.get("credentialSubject")
    links = subject.get("delegationChain") if isinstance(subject, Mapping) else None
    if not isinstance(links, list) or not links or not isinstance(links[0], Mapping):
        return False
    return job_rules.job_of(links[0].get("parentCredential")) is not None


#: Refusals for a job pass that is gone: after a stop the vitals service
#: gives no new pass, so a helper's call ends up here.
_PASS_GONE = frozenset({"job_pass_missing", "job_pass_stale", "job_session_proof_missing"})


def _job_decision(decided: Mapping[str, Any]) -> Decision:
    """The guard's refusal for the core's job answer."""
    # The note is why the counter gave no answer: for the owner's log alone.
    return _deny(
        str(decided.get("reason")),
        decided.get("detail"),
        code=decided.get("code"),
        note=decided.get("note"),
    )


def _intent_mismatch(intent: Any, call: Call, target: Optional[str]) -> Optional[Decision]:
    """A refusal when ``intent`` is not exactly this call, else None."""
    intent = intent if isinstance(intent, dict) else {}
    if "delegatee" in intent:
        # A grant hands authority to another agent, which signs its own
        # credential for each call. The grant itself never authorises a call.
        return _deny(REASON_MISMATCH, DETAIL_GRANT)
    if intent.get("action") != call.action:
        return _deny(
            REASON_MISMATCH,
            f"intent.action is {_short(intent.get('action'))}, called {call.action!r}",
        )
    if target is None:
        return _deny(REASON_MISMATCH, DETAIL_NO_TARGET)
    if intent.get("target") != target:
        return _deny(
            REASON_MISMATCH,
            f"intent.target is {_short(intent.get('target'))}, this server is {target!r}",
        )
    if intent.get("resource") != call.resource:
        return _deny(REASON_MISMATCH, DETAIL_RESOURCE)
    if call.amount is None or callable(call.amount):
        return None
    return _amount_mismatch(intent, call.amount)


def _amount_mismatch(intent: Dict[str, Any], amount: Any) -> Optional[Decision]:
    """A refusal when ``intent`` does not state what this call spends, else None."""
    spends = _comparable_amount(amount)
    if spends is None:
        return _deny(REASON_MISMATCH, DETAIL_CALL_AMOUNT)
    if _comparable_amount(intent.get("amount")) != spends:
        return _deny(REASON_MISMATCH, DETAIL_AMOUNT)
    return None


#: The deepest a credential may nest, the same in every language.
_MAX_CREDENTIAL_NESTING = 64


def _finite(text: str) -> float:
    """A JSON number. One too large for a double has no canonical form, so it
    is refused like NaN, which is not JSON at all."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("not a finite number")
    return value


def _json_int(text: str) -> int:
    if len(text) > 300:
        _finite(text)
    return int(text)


#: The largest integer every language holds exactly (2**53 - 1).
_MAX_SAFE_AMOUNT = 9_007_199_254_740_991


def _comparable_amount(value: Any) -> Optional[float]:
    """``value`` as a float when it is an amount every guard compares the same
    way: an int or a float (never a bool), finite, and at most 2**53 - 1 in
    size, where a double holds every integer exactly. Else None."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if abs(value) > _MAX_SAFE_AMOUNT:
        return None
    return float(value)


def _parse_credential(raw: Any, max_bytes: int) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """``(credential, None)``, ``(None, None)`` when none was sent, or
    ``(None, fixed detail)`` when what was sent cannot be used."""
    from vouch.keys import _json_too_deep
    from vouch._limits import too_deep

    if raw is None or (isinstance(raw, (str, bytes, bytearray)) and len(raw) == 0):
        return None, None
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            return None, DETAIL_TOO_LARGE
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return None, DETAIL_NOT_JSON
    if isinstance(raw, str):
        if len(raw.encode("utf-8", "surrogatepass")) > max_bytes:
            return None, DETAIL_TOO_LARGE
        if _json_too_deep(raw, _MAX_CREDENTIAL_NESTING):
            return None, DETAIL_TOO_DEEP
        try:
            credential = json.loads(
                raw, parse_constant=_finite, parse_float=_finite, parse_int=_json_int
            )
        except (ValueError, RecursionError):
            return None, DETAIL_NOT_JSON
    elif isinstance(raw, dict):
        if too_deep(raw, _MAX_CREDENTIAL_NESTING):
            return None, DETAIL_TOO_DEEP
        try:
            text = json.dumps(raw, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            return None, DETAIL_NOT_OBJECT
        if len(text.encode("utf-8", "surrogatepass")) > max_bytes:
            return None, DETAIL_TOO_LARGE
        credential = raw
    else:
        return None, DETAIL_NOT_OBJECT
    if not isinstance(credential, dict):
        return None, DETAIL_NOT_OBJECT
    return credential, None


def _received_text(raw: Any) -> Optional[str]:
    """The credential as the text it arrived as (None for an object)."""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("utf-8")
    return None


def _peek(raw: Any, max_bytes: int) -> Optional[Dict[str, Any]]:
    try:
        return _parse_credential(raw, max_bytes)[0]
    except Exception:  # noqa: BLE001 - the check itself refuses it
        return None


def may_be_under_a_card(raw: Any, max_bytes: int) -> bool:
    """False when a credential holds no grant, so it is under no job card. For
    an adapter that looks more up for a call that may be."""
    credential = _peek(raw, max_bytes)
    return credential is not None and _has_chain(credential)


def _has_chain(credential: Dict[str, Any]) -> bool:
    subject = credential.get("credentialSubject")
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    return isinstance(chain, list) and len(chain) > 0


def _window_seconds(valid_from: Any, valid_until: Any) -> Optional[float]:
    from vouch.timefmt import parse_protocol_time_ns

    try:
        span = parse_protocol_time_ns(valid_until) - parse_protocol_time_ns(valid_from)
    except Exception:  # noqa: BLE001 - an unreadable window has no length
        return None
    return span / 1_000_000_000


def _check_age(document: Any, now: datetime, max_age: float) -> None:
    from vouch.timefmt import parse_protocol_time_ns

    if not isinstance(document, dict):
        return
    try:
        issued = parse_protocol_time_ns(document.get("validFrom")) / 1_000_000_000
    except Exception:  # noqa: BLE001 - an age that cannot be known is too old
        # A list with no readable validFrom could be any age, so the tier's
        # statusMaxAge cannot be met.
        raise ValueError("the status list has no validFrom, so its age is not known") from None
    if now.timestamp() - issued > max_age:
        raise ValueError("the status list is older than this tier accepts")


def _claimed_issuer(credential: Dict[str, Any]) -> Optional[str]:
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


def _short(value: Any) -> str:
    """A bounded repr of an unverified value, for a refusal detail: a list or
    an object as JSON, as the other languages show it."""
    if isinstance(value, (dict, list)):
        text = json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    else:
        text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _printable(value: str) -> Optional[str]:
    """``value`` for a log line or refusal detail, or None if it is not a plain DID."""
    if len(value) > 256 or any(not ch.isprintable() or ch.isspace() for ch in value):
        return None
    return value


# -- DID documents ---------------------------------------------------------------


class DidDocumentCache:
    """Fetched did:web DID documents, kept for a short time, so a delegation
    chain shown again does not fetch every DID in it again.

    Only a document that was fetched and parsed is kept; a failed fetch is
    tried again next time. At most ``max_entries`` documents are kept (the
    oldest is dropped first), each for ``ttl_seconds``. A key removed from a
    DID document can still be accepted for up to ``ttl_seconds``. Safe to
    share between threads.
    """

    def __init__(self, ttl_seconds: float = 300.0, max_entries: int = 256) -> None:
        if ttl_seconds < 0 or max_entries < 1:
            raise ValueError("ttl_seconds must be 0 or more and max_entries at least 1")
        self._ttl = float(ttl_seconds)
        self._max = int(max_entries)
        self._lock = threading.Lock()
        self._entries: "OrderedDict[str, Tuple[Any, float]]" = OrderedDict()
        _forksafe.track(self)

    def _after_fork(self) -> None:
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._entries)

    def load(self, did: str, timeout: float) -> Any:
        """The DID document for ``did``: the kept one while it is fresh, else
        a new fetch (kept when it succeeds).

        Raises:
          Exception: whatever the fetch raises (nothing is kept then).
        """
        from vouch.did import web as did_web

        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(did)
            if entry is not None:
                if now < entry[1]:
                    return entry[0]
                del self._entries[did]
        document = did_web.resolve_did_web_sync(did, timeout=timeout)
        if self._ttl > 0 and document is not None and getattr(document, "id", None) == did:
            with self._lock:
                self._entries[did] = (document, time.monotonic() + self._ttl)
                self._entries.move_to_end(did)
                while len(self._entries) > self._max:
                    self._entries.popitem(last=False)
        return document


# -- busy limits ---------------------------------------------------------------


class _CheckSlots:
    """Credential checks in progress: in all, and per did:web host.

    A check takes a slot before it starts and gives it back when it ends.
    Past either cap the next check is refused at once, so callers whose DID
    documents answer slowly cannot hold every slot (or every worker thread).
    A check counts once against each host it may fetch from. A quarter of
    ``max_pending`` is kept back for checks of issuers the policy names.
    Safe to share between threads.
    """

    def __init__(self, max_pending: int, max_per_host: int) -> None:
        if max_pending < 1 or max_per_host < 1:
            raise PolicyError("network.maxPending and network.maxPendingPerHost must be at least 1")
        self._lock = threading.Lock()
        self._max_pending = int(max_pending)
        self._reserved = self._max_pending // 4
        self._max_per_host = int(max_per_host)
        self._pending = 0
        self._per_host: Dict[str, int] = {}

    def take(self, hosts: Iterable[str] = (), trusted: bool = False) -> Optional[str]:
        """Take a slot; None when taken, else the busy reason."""
        keys = tuple(dict.fromkeys(hosts))
        with self._lock:
            limit = self._max_pending if trusted else self._max_pending - self._reserved
            if self._pending >= limit:
                return REASON_BUSY
            for host in keys:
                if self._per_host.get(host, 0) >= self._max_per_host:
                    return REASON_BUSY_ISSUER
            self._pending += 1
            for host in keys:
                self._per_host[host] = self._per_host.get(host, 0) + 1
            return None

    def give_back(self, hosts: Iterable[str] = ()) -> None:
        keys = tuple(dict.fromkeys(hosts))
        with self._lock:
            self._pending -= 1
            for host in keys:
                left = self._per_host.get(host, 1) - 1
                if left > 0:
                    self._per_host[host] = left
                else:
                    self._per_host.pop(host, None)


def _host_group(host: str) -> str:
    """The key an unnamed did:web host is counted under: its last two DNS
    labels, without the port. An IP address counts as itself."""
    name = host
    if name.startswith("["):
        return name.split("]", 1)[0] + "]"
    if name.count(":") == 1:
        name = name.split(":", 1)[0]
    try:
        ipaddress.ip_address(name)
        return name
    except ValueError:
        pass
    labels = [label for label in name.rstrip(".").split(".") if label]
    return ".".join(labels[-2:]) if labels else name


def _credential_dids(credential: Dict[str, Any]) -> List[Any]:
    """The claimed issuer, then each delegation link's issuer and subject."""
    dids: List[Any] = [_claimed_issuer(credential)]
    subject = credential.get("credentialSubject")
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    if isinstance(chain, list):
        for link in chain:
            if isinstance(link, dict):
                dids.append(link.get("issuer"))
                dids.append(link.get("subject"))
    return dids


def _web_hosts(credential: Dict[str, Any], pinned: Container[str] = ()) -> Tuple[str, ...]:
    """Every did:web host a check of ``credential`` may fetch from, exactly
    as it would be fetched (lower case, with its port): the issuer's, and
    each delegation link's, once each."""
    keys: "OrderedDict[str, None]" = OrderedDict()
    for did in _credential_dids(credential):
        host = did_host(did, pinned)
        if host is not None:
            keys[host] = None
    return tuple(keys)


def _fetch_hosts(
    credential: Dict[str, Any], pinned: Container[str] = (), named: Container[str] = ()
) -> Tuple[str, ...]:
    """The busy-limit keys for a check of ``credential``: each host from
    :func:`_web_hosts` once. A named DID's host counts as itself; any other
    under :func:`_host_group`."""
    keys: "OrderedDict[str, None]" = OrderedDict()
    for did in _credential_dids(credential):
        host = did_host(did, pinned)
        if host is None:
            continue
        keys[host if did in named else _host_group(host)] = None
    return tuple(keys)
