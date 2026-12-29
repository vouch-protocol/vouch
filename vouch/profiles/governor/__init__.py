"""
The tool-call governor profile: Vouch Protocol credentials for any tool-call
governor or sidecar that decides what an AI agent (the worker) may do.

Two sides, both built on the guard, delegation grants and the reasoning
profile:

- **Inputs** (:mod:`.inputs`). Every span the governor reads gets a trust
  level from the envelope it arrived in, never from its text: Level 2 for
  the owner's signed request, Level 1 for a vouched, clean peer message or
  receipt from one of the owner's delegates, Level 0 for everything else,
  the worker's own output included. A :class:`vouch.guard.Guard` checks each
  envelope; any failure is Level 0.
- **Actions** (:mod:`.grants`, :mod:`.calls`, :mod:`.authority`). A
  policy compiler of the governor's choice (:class:`PolicyCompiler`) turns
  the owner's request into a task policy: tools, argument rules, a call
  count per tool and the argument that holds an amount. The governor
  issues it as short-lived task grants to the worker, one per tool,
  attenuated from the owner's standing grant, each carrying its policy
  forward and its call count as the grant's ``rate`` (:func:`compile_task`).
  A pinned value must be written in the owner's
  text (``owner``) or a signed peer's (``vouched``), and the record keeps
  the two apart. The worker signs every call under its tool's grant, with a
  Reasoned Action Proof saying why. At the tool, :class:`TaskGrantGuard`
  enforces the grant through the guard, including the live pass and
  intent seal a high-consequence tier requires, the stated amount, and the
  rate limit (counted at the tool for now; the count may later move into
  the guard). A raised authority epoch (:func:`end_worker_authority`) ends
  the worker's tasks at once on tiers that check it (:func:`tool_policy`),
  and for good, on every tier, because the grants record the epoch they
  were issued under and a tool with an authority source checks it
  (``worker_epoch=``; :class:`IssuingEpochs` publishes before it issues).

A signed decision record (:mod:`.records`) holds what the governor decided
and why, by hash, and goes to a hash-chained audit trail.

Threat model
------------
Assets: the level of each input (Level 2 picks tools and owner-sourced
argument values; Level 1 binds numbers and may tighten limits), the authority
a task grant carries, and the integrity of decision records.

Attackers: anyone who writes content the worker or a peer reads; an agent
that mints its own DID; a trusted peer that read poisoned input; the worker
itself, possibly hijacked; anyone who can replay, reorder or edit traffic
and stored records.

What stops them:

- Forged, altered, expired, revoked, replayed or misdirected credentials:
  the guard (signature, content hash in ``intent.resource``, lifetime cap,
  revocation of every DID in the chain, ``intent.target``, replay store).
- An unknown signer: only the owner and the owner's delegates are accepted,
  checked before any key is fetched.
- Laundering through a peer: Level 1 needs a justification whose evidence
  anchors are all owner content or Level 1 spans of the same request.
- The worker vouching for itself: Level 0 wherever it signs.
- A compiler pinning a value nobody trusted wrote, or labelling a peer's
  value as the owner's: :func:`compile_task` refuses a pinned value missing
  from the text its source names, and records peer-sourced values as
  ``vouched``.
- A hijacked worker calling another tool, changing an owner-sourced
  argument, or sending data outside its shape: the task grant names this
  task's tools and argument rules, and the tool checks them before it runs
  (the worker's signer checks them too, as a courtesy only).
- A hijacked worker repeating a call: each grant names one tool and allows
  ``rate.limit`` calls (default 1), counted at the tool.
- A task that must end early: the governor raises the worker's authority
  epoch. Tiers that check it refuse the worker's older live passes, and a tool
  that checks grant epochs refuses every grant issued before the raise.
- A worker that dates its own seals: the escrow stamps the seal time, so it
  runs outside the worker's runtime, with its own clock and key.
- Spending past the owner's cap: the task grant carries ``maxSpend``
  forward, the call states ``intent.amount``, and the tool refuses a call
  whose amount argument differs from it (the tool's own ``amounts`` hold
  even when a governor names none).
- A widened, expired or reused grant: attenuation, the grant window (plus
  the clock skew), and the replay store (a call credential works once).
- A high-consequence call without live trust: the tier's live pass
  and intent seal.
- Record tampering: one ``eddsa-jcs-2022`` proof by the named governor.
- A silent post-quantum downgrade: adding a justification signs a proof
  set again as a set, and the guard policies ask for both proofs, with
  each person's ML-DSA key pinned (``keys=``).

Not stopped at the tool:

- A justification with dishonest anchors. The tool does not have the
  request the anchors point into; on a tier without an intent seal a call
  needs no justification at all.
- Call displacement between tasks that share a worker key. A compromised
  worker runtime holds the key for all of its tasks, so it can make another
  live task's own call first, with that task's exact arguments, and the
  honest call is later refused as used up. Nothing runs outside the owner's
  grants, but who made the call and when can change. Where tasks need
  isolation from each other, give each its own worker key and runtime.

Assumptions: owner, governor and escrow keys stay outside the worker's
context, and the escrow runs outside the worker's runtime; a peer declares
its inputs honestly (a signature proves who spoke, not what they read), so
a governor lets Level 1 bind numbers but never pick a tool; a value written
in the owner's text is one the owner meant (the match is textual, see
:mod:`.matching`); :func:`issue_task_grant` called directly trusts its
caller's rules, and only :func:`compile_task` checks them against the
request.
"""

from __future__ import annotations

from vouch.guard import CREDENTIAL_ARG, GRANT_EPOCH_KEY
from vouch.guard._engine import DETAIL_GRANT_EPOCH
from vouch.profiles.governor._common import content_bytes, content_hash
from vouch.profiles.governor.grants import (
    ARGUMENTS_KEY,
    CALL_RESOURCE,
    AMOUNTS_KEY,
    PolicyCompiler,
    TaskPlan,
    TaskPolicy,
    SOURCE_DATA,
    SOURCE_OWNER,
    SOURCE_VOUCHED,
    argument_caveats,
    argument_sources,
    call_resource,
    check_arguments,
    compile_task,
    issue_task_grant,
    tool_spec,
)
from vouch.profiles.governor.calls import (
    DETAIL_AMOUNT,
    DETAIL_ARGUMENTS,
    DETAIL_CALLS,
    DETAIL_NOT_TASK_GRANT,
    DETAIL_RESERVED,
    GovernedCall,
    TaskGrantGuard,
    sign_governed_call,
    tool_policy,
)
from vouch.profiles.governor.authority import (
    EpochNotConfirmed,
    IssuingEpochs,
    AuthorityEpochs,
    end_worker_authority,
    publish_to,
)
from vouch.profiles.governor.inputs import (
    INPUT_RESOURCE,
    LEVEL_OWNER,
    LEVEL_PEER,
    LEVEL_UNTRUSTED,
    OWNER_COMPATIBLE,
    OWNER_STRICT,
    PEER_SCOPES,
    InputLevels,
    LevelAssignment,
    Span,
    input_policy,
    input_resource,
    peer_grant,
    sign_owner_request,
    sign_peer_message,
)
from vouch.profiles.governor.matching import value_appears_in
from vouch.profiles.governor.uses import MAX_USES
from vouch.profiles.governor.records import (
    RECORD_TYPE,
    VERDICT_ALLOW,
    VERDICT_DENY,
    append_decision_record,
    build_decision_record,
    policy_hash,
    sign_decision_record,
    verify_decision_record,
)

__all__ = [
    "AMOUNTS_KEY",
    "ARGUMENTS_KEY",
    "DETAIL_AMOUNT",
    "DETAIL_CALLS",
    "DETAIL_GRANT_EPOCH",
    "GRANT_EPOCH_KEY",
    "DETAIL_RESERVED",
    "MAX_USES",
    "CREDENTIAL_ARG",
    "CALL_RESOURCE",
    "DETAIL_ARGUMENTS",
    "DETAIL_NOT_TASK_GRANT",
    "INPUT_RESOURCE",
    "LEVEL_OWNER",
    "LEVEL_PEER",
    "LEVEL_UNTRUSTED",
    "OWNER_COMPATIBLE",
    "OWNER_STRICT",
    "PEER_SCOPES",
    "RECORD_TYPE",
    "SOURCE_DATA",
    "SOURCE_OWNER",
    "SOURCE_VOUCHED",
    "VERDICT_ALLOW",
    "VERDICT_DENY",
    "EpochNotConfirmed",
    "GovernedCall",
    "IssuingEpochs",
    "AuthorityEpochs",
    "InputLevels",
    "LevelAssignment",
    "PolicyCompiler",
    "Span",
    "TaskGrantGuard",
    "TaskPlan",
    "TaskPolicy",
    "append_decision_record",
    "argument_caveats",
    "argument_sources",
    "build_decision_record",
    "call_resource",
    "check_arguments",
    "compile_task",
    "content_bytes",
    "content_hash",
    "end_worker_authority",
    "input_policy",
    "input_resource",
    "issue_task_grant",
    "peer_grant",
    "policy_hash",
    "publish_to",
    "sign_decision_record",
    "sign_governed_call",
    "sign_owner_request",
    "sign_peer_message",
    "tool_policy",
    "tool_spec",
    "value_appears_in",
    "verify_decision_record",
]
