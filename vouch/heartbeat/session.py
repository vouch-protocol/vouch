"""
Heartbeat Protocol orchestration for Vouch Protocol.

Implements the renewal protocol described in Specification §11. A
long-running agent submits a heartbeat request to a validator (or
validator quorum) at regular intervals; the validator confirms the
request and issues a fresh SessionVoucher VC valid for the next
interval. If the agent stops heartbeating, the SessionVoucher expires
naturally and downstream verifiers stop accepting actions.

The protocol assembles three primitives from sibling modules:

- canary.py: commit/reveal chain that makes a skipped heartbeat
 cryptographically detectable.
- behavioral_attestation.py: per-interval signal collection
 (api calls, tokens, resources, intent drift).
- merkle.py: actionMerkleRoot over the agent's actions in the interval.
- trust.py and voucher.py: decay parameters and voucher checks for verifiers.

Wire format (Specification §11.3):

  {
   "version": "1.0",
   "type": "heartbeat_request",
   "subject_did": "<agent DID>",
   "session_id": "<UUID-URN>",
   "interval_index": <int>,
   "issued_at": "<ISO-8601 UTC>",
   "actionMerkleRoot": "u<multibase>",
   "canaryCommitment": "u<multibase>",
   "canaryReveal": "u<multibase>" (not on a session's first heartbeat),
   "canaryEarlierReveals": ["u<multibase>", ...] (optional),
   "behavioralDigest": { ... per §11.3 ... },
   "actionLeafHashes": ["u<multibase>", ...],
   "audience": "<validator DID>" or ["<validator DID>", ...] (optional),
   "proof": { eddsa-jcs-2022 Data Integrity proof by subject_did }
  }

Integers (`interval_index`, `authorityEpoch`, the digest counters) are whole
numbers from 0 to 2^53 - 1, never booleans, so every JSON reader agrees on
them. Canary values are exactly "u" and 43 base64url characters (32 bytes).
`audience` names the validator (or validators) the heartbeat is meant for;
it sits inside the signed body, so a copy cannot be taken to another
validator. `canaryEarlierReveals` repeats the reveals of the heartbeats just
before this one (1 to 16 of them, oldest first), so a validator that missed
some of them can still check the canary chain.

`actionLeafHashes` carries the per-action leaf hashes (never the actions), so
the validator recomputes `actionMerkleRoot` itself. The `proof` is made by the
agent's own key (`HeartbeatSession(signer=...)`); the validator requires it by
default.

Validator policy (HeartbeatValidator):

- `subject_did` must be a DID (DID syntax), and the request must be signed
  by it, under a name its key is published by (for a did:key agent
  `did:key:<key>#<key>` or `did:key:<key>#key-1`);
- a session's first heartbeat (`interval_index` 0) reveals no canary, and only
  that one names a `predecessor`;
- `issued_at` must be within `max_request_age_seconds` of the validator's clock
  and no more than `max_clock_skew_seconds` ahead of it (in quorum mode, no
  more than 15 seconds behind it and no more than 2 seconds ahead);
- `actionMerkleRoot` must equal the root of `actionLeafHashes`;
- `audience`, when present, must name this validator (`require_audience`
  also refuses a heartbeat without one);
- `interval_index` must be strictly greater than the last accepted one, with
  one exception: the agent resending the very heartbeat that was last
  accepted (same content, re-signed with a later `issued_at`, with or
  without its audience) gets an answer again, with a voucher dated from the
  first acceptance, so a lost answer can be retried. An exact copy (same
  `issued_at`) is a replay and is refused. An older heartbeat is told only
  that it is out of order (`stale_interval_index`): its canary is not
  checked. Two kinds of heartbeat break the canary chain instead, because
  only a second copy of the agent's key sends them: one with other content
  (not counting its audience) for the interval accepted last, and one for
  an older interval dated (in whole seconds) after the newest heartbeat
  accepted. A replay of a genuine older heartbeat is dated earlier;
- a reveal that does not open the last commitment breaks the canary chain,
  and the session stays broken until `reset_session` is called. Every answer
  for a broken session carries `evidence`: the signed heartbeats that broke
  it (the one accepted last and the one that conflicted with it, each kept
  only when it is at most MAX_EVIDENCE_BYTES long), so the agent can check
  that its key really signed a heartbeat it never sent. When the
  validator missed heartbeats (a later `interval_index` than the next one),
  the secret it saw committed last must be opened by the matching entry of
  `canaryEarlierReveals`; the skipped intervals count as missed beats. A
  heartbeat that carries fewer earlier reveals than the intervals skipped
  cannot be checked, and lapses the session (`missed_heartbeats_unverifiable`);
- missed beats: if more than `max_missed_intervals` intervals pass (by the
  validator's clock or by `interval_index`) since the last accepted beat, the
  session lapses. No voucher is issued, so the agent's trust decays out, and
  every later beat is refused until `reset_session` is called.

A lapse is caught only while the validator still keeps the session. A session
that stays quiet past the idle time (`session_idle_seconds`, 10 intervals with
the defaults) is dropped instead: it ends, and the agent's next heartbeat
starts a new session with a fresh chain. (A validator with
`lapse_requires_reset` in enforce mode keeps it as a lapsed one.) A session
that lapsed or broke while kept stays refused until an operator calls
`reset_session` (`POST /reset` on `vouch validator`). The reference store
keeps the latch of an agent on the operator's list (`exempt`) for as long as
it takes. The latches of other agents share a quarter of the store's room,
oldest let go first, and each is let go a day after it latched. With
`lapse_requires_reset` in enforce mode, a lapse or a broken chain is never
let go that way: it stays until the reset, and new sessions of unlisted
agents are refused while such latches fill their share. Each agent keeps at
most its per-agent session cap of latches; past that, latching one more
session lets go of that same agent's oldest one (one it replaced, first).

Agent side: when a send fails or its answer is lost, resend the same
heartbeat with `HeartbeatSession.retry_request()` at the next tick instead of
building a new one (not in a tight loop: each resend is dated a second later).
`HeartbeatScheduler` does this on its own. A heartbeat carries at most
10,000 actions, and the rest go into the next one. A
session's first heartbeat is kept to 4096 bytes: it takes the first actions
that fit, so a validator can keep it and the next session can carry it as a
link. What a heartbeat reported is kept until a validator takes it, and
goes into the new session when one starts first. A
session belongs to the process that made it: a forked copy of that process
makes a session of its own. A resend is answered once: an
exact copy of it is a replay and is refused. A new heartbeat is never dated
before the one sent last. The session remembers the heartbeats it signed, so
the scheduler can tell a validator's evidence of a broken chain (a heartbeat
signed with its key that it never signed) from its own heartbeats. The scheduler also names the
validator in later heartbeats once a validator has answered with a voucher
that names the agent and verifies under the issuer's key: a did:key
validator from its first answer, any other validator only when the scheduler
is given its key (`voucher_key_resolver`). Otherwise set `audience` yourself,
and always for a quorum.

Quorum mode (several validators run apart, each by its own operator): give
every validator the same `quorum_members` (the validator DIDs of the quorum)
and the same trust settings. Each one then builds the very same voucher body
on its own: its `id` is derived from the heartbeat's content digest and the
validator set, its `validFrom` is the accepted heartbeat's `issued_at`, its
`issuer` is the whole set, and its trust fields come from the shared settings.
Each validator signs its copy with its own key, and the verifier combines the
copies with `vouch.heartbeat.voucher.verify_session_voucher_quorum` (or a guard whose policy
names them in `heartbeat.trustedValidators`). No validator needs another's
key and nothing is sent between them. A heartbeat dated more than 2 seconds
after a member's clock, or more than 15 seconds before it, is refused there.

The agent sends the same heartbeat (naming all of them in `audience`) to each
validator; `HeartbeatScheduler` does this when its callback returns one answer
per validator. It moves on to a new heartbeat when at least one member
accepted, resends only when none did, and raises when fewer than its
`quorum_threshold` accepted. A member that missed a heartbeat
(it was down, or the send to it failed) takes the next one: it checks the
canary chain with the earlier reveals the heartbeat carries, and counts the
skipped intervals as missed, so missing more than `max_missed_intervals`
still lapses the session there. When a validator answers that the session
lapsed (one validator, or any member of a quorum), the scheduler starts a new
session, and its next heartbeat opens it. It also starts one when a validator
refused more than `max_missed_intervals` heartbeats in a row. So an agent
recovers by itself after its computer slept or its clock jumped.
A broken chain is reported instead: it means a second copy
of the agent's key is sending heartbeats in the session. It raises
HeartbeatChainBroken when the member's evidence holds a heartbeat signed
with the agent's key that the agent never signed, and a plain HeartbeatError
naming the member when the claim cannot be checked. A member that keeps
answering `stale_interval_index` holds a later heartbeat of the session than
the agent's, and is reported the same way. Copies differ, and the quorum check
refuses them, when the validators were set up differently or did not accept
the same send of a heartbeat (one saw the first send and another only a
resend); the next interval agrees again.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import re
import threading
import uuid
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from vouch.heartbeat.behavioral import (
    BehavioralAttestationError,
    BehavioralCollector,
    validate_behavioral_digest,
)
from vouch.crypto import data_integrity, jcs, multikey
from vouch import _forksafe, timefmt
from vouch.status.authority import MAX_AUTHORITY_STATE_BYTES
from vouch.heartbeat.canary import CanaryChain, CanaryChainError, CanaryVerifier, check_canary_value
from vouch.crypto.merkle import (
    MerkleError,
    _decode_multibase,
    _encode_multibase,
    compute_action_merkle_root,
    hash_leaf,
    root_from_leaf_hashes,
)
from vouch.heartbeat.lineage import (
    DEFAULT_LINEAGE_MODE,
    GENESIS,
    LINEAGE_ENFORCE,
    LINEAGE_MODES,
    LINEAGE_OFF,
    MAX_LINEAGE_LINKS,
    MAX_OPENING_BYTES,
    REASON_AGENT_FROZEN,
    REASON_SESSION_SUPERSEDED,
    LineageDecision,
    LineageRegistry,
    key_fingerprint,
    opening_text,
    predecessor_problem,
    strip_sidecars,
)
from vouch.credential import build_session_voucher, quorum_voucher_id

HEARTBEAT_PROTOCOL_VERSION = "1.0"
HEARTBEAT_REQUEST_TYPE = "heartbeat_request"


# The largest integer every JSON reader holds exactly (JavaScript, and any
# reader that keeps numbers as doubles).
MAX_SAFE_INTEGER = 2**53 - 1
MAX_DID_LENGTH = 1024
MAX_SESSION_ID_LENGTH = 256
# A heartbeat may name a handful of validators (a quorum), never more.
MAX_AUDIENCE = 16
# How many earlier canary reveals a heartbeat carries by default, so a
# validator that missed that many heartbeats can still check the chain (the
# validator's default `max_missed_intervals`), and the most it may carry.
DEFAULT_EARLIER_REVEALS = 2
MAX_EARLIER_REVEALS = 16
# In quorum mode a heartbeat's `issued_at` becomes the voucher's validFrom, so
# a heartbeat dated more than this many seconds after the validator's clock
# is refused, and so is one dated more than QUORUM_MAX_REQUEST_AGE_SECONDS
# before it (a resend carries a fresh time, so it still passes).
QUORUM_MAX_CLOCK_SKEW_SECONDS = 2
QUORUM_MAX_REQUEST_AGE_SECONDS = 15
# The longest lifetime of an AuthorityState a validator takes by default.
DEFAULT_MAX_AUTHORITY_STATE_SECONDS = 3600
# Refusal reasons that mean the session lapsed at that validator. The
# scheduler starts a new session when a quorum member answers one of them.
LAPSE_REASONS = ("session_lapsed", "missed_heartbeats_unverifiable")
LAPSE_REASON_PREFIXES = ("missed_heartbeats:",)
# The refusal reason of a broken canary chain.
CHAIN_BROKEN_REASON = "canary_chain_broken"
# The refusal reason (a prefix: the indexes follow) of a heartbeat for an
# interval older than the one the validator accepted last.
STALE_REASON_PREFIX = "stale_interval_index"
# A validator that holds a session's chain broken answers with the heartbeats
# that broke it (`evidence`): at most this many, each kept only when its JSON
# (JCS) form is at most MAX_EVIDENCE_BYTES long. The scheduler reads no more.
MAX_EVIDENCE_ITEMS = 2
MAX_EVIDENCE_BYTES = 4096
# The most actions one heartbeat reports (its `actionLeafHashes`). A validator
# service takes no more. What is over goes into the next heartbeat.
_MAX_ACTIONS_PER_HEARTBEAT = 10_000
# When more actions than this wait to be reported, the session logs a
# warning (once each time the number goes past it): the agent records more
# than its heartbeats carry, or no validator has taken a heartbeat for a
# while. Nothing is refused or dropped: each waiting action is kept as its
# 32-byte leaf hash only.
_WAITING_ACTIONS_WARNING = 4 * _MAX_ACTIONS_PER_HEARTBEAT
# What one more action adds to a heartbeat's JSON text: its leaf hash (a
# multibase SHA-256 digest), two quotes and a comma.
_LEAF_BYTES = len(_encode_multibase(hash_leaf(b""))) + 3
# Room a session's first heartbeat leaves for an audience named later (the
# scheduler may learn the validator's name after it built the heartbeat).
_AUDIENCE_ROOM = 256
# How many heartbeats a session remembers signing (the newest ones), so the
# scheduler can tell its own heartbeats from those of another key holder.
MAX_SIGNED_REMEMBERED = 64
# Refusal reasons that mean the session can no longer renew at that validator.
LATCH_REASONS = LAPSE_REASONS + (CHAIN_BROKEN_REASON,)
LATCH_REASON_PREFIXES = LAPSE_REASON_PREFIXES
# A subject DID in DID syntax: "did:", a lowercase method name, ":", and a
# method-specific id of letters, digits, ".", "-", "_", "%XX" and ":" (not
# ending in ":").
_ID_CHAR = r"(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})"
_DID_SYNTAX = re.compile(rf"did:[a-z0-9]+:(?:{_ID_CHAR}*:)*{_ID_CHAR}+", re.ASCII)

Audience = Union[str, List[str]]
# "u" + base64url of 0x12 0x20 and a SHA-256 digest (34 bytes, 46 characters).
_AUTHORITY_DIGEST = re.compile(r"uEi[A-Za-z0-9_-]{44}", re.ASCII)


class HeartbeatError(Exception):
    """Raised on heartbeat protocol failures."""


class HeartbeatChainBroken(HeartbeatError):
    """A validator holds this session's canary chain broken, and showed a
    heartbeat signed with this agent's key that this agent never signed.

    Each heartbeat reveals the secret the one before it committed to, and an
    agent resends a heartbeat with the same content (at most without its
    audience), and never dates a heartbeat before one it sent earlier. So a
    validator knows that two different chains are being sent in one session
    when it sees a reveal that does not open the last commitment it accepted,
    a second heartbeat with other content for the interval it accepted last,
    or a heartbeat for an older interval dated after the newest one it
    accepted. Then a second copy of the agent's key (a restored snapshot, a
    second replica, or someone who took the key) is sending heartbeats. The
    validator answers with the heartbeats that broke the chain, and
    `HeartbeatScheduler` raises this error only when one of them verifies
    under the agent's own key and is not one the agent signed. It reports it
    (this error, and `on_failure`) instead of starting a new session on its
    own, so the copy is noticed. Find out which copy is genuine before
    starting a new session. A broken-chain answer that the scheduler cannot
    check this way raises a plain HeartbeatError that names the validator.

    Attributes:
      session_id: The session whose chain is broken.
      members: For a quorum, the indexes (in the callback's answer list) of
        the validators that answered `canary_chain_broken` with such a
        heartbeat; empty for a single validator.
    """

    def __init__(self, message: str, *, session_id: str = "", members: Any = ()) -> None:
        super().__init__(message)
        self.session_id = session_id
        self.members: List[int] = list(members)


class HeartbeatQuorumNotMet(HeartbeatError):
    """Fewer quorum members accepted a heartbeat than `quorum_threshold`."""


class HeartbeatSessionSuperseded(HeartbeatError):
    """A validator says a newer session of this agent superseded this one
    (`session_superseded`): another holder of the key opened a session that
    follows it. `HeartbeatScheduler` reports it (this error, and
    `on_failure`) and opens a new session naming its own last one, so the two
    openings that follow the same session become an equivocation proof at
    the validators.

    Attributes:
      session_id: The superseded session.
      members: For a quorum, the answer-list indexes that said so.
    """

    def __init__(self, message: str, *, session_id: str = "", members: Any = ()) -> None:
        super().__init__(message)
        self.session_id = session_id
        self.members: List[int] = list(members)


class HeartbeatAgentFrozen(HeartbeatError):
    """A validator froze this agent for its key (`agent_frozen`) and showed
    an equivocation proof.

    Attributes:
      verdict: "key_copy_proven" (the proof holds and one of its openings was
        never signed by this agent: another holder of the key exists; rotate
        the key), "lineage_bug" (both openings are this agent's own: it lost
        track of its own sessions), "key_copy_or_lineage_lost" (the proof
        holds, but this agent keeps no record of the openings it signed: a
        second holder of the key, or this agent lost its lineage file), or
        "unproven" (the answer shows nothing that holds: treat it as a
        claim).
      proof: The proof the validator showed, or None.
      members: For a quorum, the answer-list indexes that said so.
    """

    def __init__(
        self,
        message: str,
        *,
        verdict: str = "unproven",
        proof: Optional[Dict[str, Any]] = None,
        members: Any = (),
    ) -> None:
        super().__init__(message)
        self.verdict = verdict
        self.proof = proof
        self.members: List[int] = list(members)


class HeartbeatKeyCopySuspected(HeartbeatError):
    """A validator could not place this agent's session in its chain, and
    the chain head it showed is an opening signed with this agent's key that
    this agent never signed: another holder of the key reached that
    validator first. `HeartbeatScheduler` reports it (this error, and
    `on_failure`) and keeps resending: rotate the key, and ask the
    validator's operator for a reset that names the new key.

    Attributes:
      opening: The head's opening the validator showed.
      members: For a quorum, the answer-list indexes that showed it.
    """

    def __init__(
        self, message: str, *, opening: Optional[Dict[str, Any]] = None, members: Any = ()
    ) -> None:
        super().__init__(message)
        self.opening = opening
        self.members: List[int] = list(members)


class _CanaryShapeError(HeartbeatError):
    """A canary value on the wire is not a well-formed canary value."""


class SessionLimitError(HeartbeatError):
    """Opening one more session would go over a session cap."""


def _process_copy_error() -> HeartbeatError:
    """The error for a session used in a forked copy of its process."""
    return HeartbeatError(
        "this process is a copy (a fork) of the one that made this heartbeat session, and "
        "two processes cannot share a session. Make a new HeartbeatSession in this process, "
        "and open its AgentLineageStore here too if it keeps one. If the first process goes "
        "on, give this one an identity of its own: "
        "vouch.delegation.replica.issue_replica_identity(...)"
    )


def _is_safe_uint(value: Any) -> bool:
    """A JSON whole number from 0 to 2^53 - 1 (a bool is not a number)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SAFE_INTEGER


def _shown(value: Any, limit: int = 40) -> str:
    """A short, bounded rendering of a received value for an error message."""
    text = repr(value)
    return text if len(text) <= limit else text[:limit] + "..."


def _members_text(members: List[int], count: int) -> str:
    """Name quorum members by their place in the answer list (from 0)."""
    places = ", ".join(str(i) for i in members)
    noun = "validator" if len(members) == 1 else "validators"
    return f"{noun} {places} (by place in the answer list, of {count})"


def _agree(members: List[int], one: str, many: str) -> str:
    """The word for one member or for several."""
    return one if len(members) == 1 else many


def _is_lapse_reason(reason: Any) -> bool:
    """True for a refusal reason that means the session lapsed there."""
    if not isinstance(reason, str):
        return False
    return reason in LAPSE_REASONS or reason.startswith(LAPSE_REASON_PREFIXES)


def _audience_list(audience: Any) -> Optional[List[str]]:
    """The audience as a list of DIDs, or None when it is not well formed."""
    items = [audience] if isinstance(audience, str) else audience
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_AUDIENCE:
        return None
    for item in items:
        if not isinstance(item, str) or not item or len(item) > MAX_DID_LENGTH:
            return None
    return list(items)


# ---------------------------------------------------------------------------
# Wire format
# ---------------------------------------------------------------------------


@dataclass
class HeartbeatRequest:
    """The §11.3 wire-format object an agent submits to a validator."""

    subject_did: str
    session_id: str
    interval_index: int
    issued_at: datetime
    action_merkle_root: str
    canary_commitment: str
    behavioral_digest: Dict[str, Any]
    canary_reveal: Optional[str] = None
    authority_epoch: Optional[int] = None
    action_leaf_hashes: Optional[List[str]] = None
    audience: Optional[Audience] = None
    proof: Optional[Dict[str, Any]] = None
    canary_earlier_reveals: Optional[List[str]] = None
    # Signed: the content digest of the AuthorityState the heartbeat carries,
    # and (on an opening) the session this one follows.
    authority_state_digest: Optional[str] = None
    predecessor: Optional[Any] = None
    # Outside the signed body (sidecars): the AuthorityState itself, and the
    # earlier signed openings that link a validator's chain head to this
    # session.
    authority_state: Optional[Dict[str, Any]] = None
    lineage: Optional[List[Dict[str, Any]]] = None

    def unsigned_dict(self) -> Dict[str, Any]:
        """The wire object without its proof or sidecars (what the proof
        signs)."""
        d: Dict[str, Any] = {
            "version": HEARTBEAT_PROTOCOL_VERSION,
            "type": HEARTBEAT_REQUEST_TYPE,
            "subject_did": self.subject_did,
            "session_id": self.session_id,
            "interval_index": self.interval_index,
            "issued_at": _iso(self.issued_at),
            "actionMerkleRoot": self.action_merkle_root,
            "canaryCommitment": self.canary_commitment,
            "behavioralDigest": self.behavioral_digest,
        }
        if self.canary_reveal is not None:
            d["canaryReveal"] = self.canary_reveal
        if self.canary_earlier_reveals is not None:
            d["canaryEarlierReveals"] = list(self.canary_earlier_reveals)
        if self.authority_epoch is not None:
            d["authorityEpoch"] = self.authority_epoch
        if self.action_leaf_hashes is not None:
            d["actionLeafHashes"] = list(self.action_leaf_hashes)
        if self.audience is not None:
            d["audience"] = (
                list(self.audience) if isinstance(self.audience, list) else self.audience
            )
        if self.authority_state_digest is not None:
            d["authorityStateDigest"] = self.authority_state_digest
        if self.predecessor is not None:
            d["predecessor"] = (
                dict(self.predecessor) if isinstance(self.predecessor, dict) else self.predecessor
            )
        return d

    def sign(self, signer: Any) -> None:
        """Attach an eddsa-jcs-2022 proof made by `signer` over the request."""
        key = getattr(signer, "_raw_priv", None) or getattr(signer, "_sign_func", None)
        if key is None:
            raise HeartbeatError("signer cannot sign: no private key or sign callback available")
        self.proof = data_integrity.build_proof(
            self.unsigned_dict(), key, signer.verification_method_id(), created=self.issued_at
        )

    def to_dict(self, *, resign: Any = None) -> Dict[str, Any]:
        """The wire object. With `resign`, re-sign it first (after an edit)."""
        if resign is not None:
            self.sign(resign)
        d = self.unsigned_dict()
        if self.proof is not None:
            d["proof"] = self.proof
        if self.authority_state is not None:
            d["authorityState"] = self.authority_state
        if self.lineage:
            d["lineage"] = list(self.lineage)
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "HeartbeatRequest":
        _validate_request_shape(d)
        return cls(
            subject_did=d["subject_did"],
            session_id=d["session_id"],
            interval_index=d["interval_index"],
            issued_at=_parse_iso(d["issued_at"]),
            action_merkle_root=d["actionMerkleRoot"],
            canary_commitment=d["canaryCommitment"],
            behavioral_digest=d["behavioralDigest"],
            canary_reveal=d.get("canaryReveal"),
            authority_epoch=d.get("authorityEpoch"),
            action_leaf_hashes=d.get("actionLeafHashes"),
            audience=d.get("audience"),
            proof=d.get("proof"),
            canary_earlier_reveals=d.get("canaryEarlierReveals"),
            authority_state_digest=d.get("authorityStateDigest"),
            predecessor=d.get("predecessor"),
            authority_state=d.get("authorityState"),
            lineage=d.get("lineage"),
        )

    def content_digest(self, *, include_audience: bool = True) -> str:
        """A digest of everything the heartbeat reports except when it was
        sent (`issued_at`) and its proof: two sends of the same heartbeat
        have the same content digest.

        With `include_audience=False` it also leaves out who the heartbeat
        is meant for, so a resend signed again without its audience has the
        same digest as the first send.
        """
        body = self.unsigned_dict()
        body.pop("issued_at", None)
        if not include_audience:
            body.pop("audience", None)
        return hashlib.sha256(jcs.canonicalize(body)).hexdigest()


def _validate_request_shape(d: Dict[str, Any]) -> None:
    if not isinstance(d, dict):
        raise HeartbeatError("heartbeat request must be a dict")
    if d.get("version") != HEARTBEAT_PROTOCOL_VERSION:
        raise HeartbeatError(
            f"version must be {HEARTBEAT_PROTOCOL_VERSION!r}, got {_shown(d.get('version'))}"
        )
    if d.get("type") != HEARTBEAT_REQUEST_TYPE:
        raise HeartbeatError(
            f"type must be {HEARTBEAT_REQUEST_TYPE!r}, got {_shown(d.get('type'))}"
        )
    for required in (
        "subject_did",
        "session_id",
        "interval_index",
        "issued_at",
        "actionMerkleRoot",
        "canaryCommitment",
        "behavioralDigest",
    ):
        if required not in d:
            raise HeartbeatError(f"{required} is required")
    for name, limit in (("subject_did", MAX_DID_LENGTH), ("session_id", MAX_SESSION_ID_LENGTH)):
        value = d[name]
        if not isinstance(value, str) or not value:
            raise HeartbeatError(f"{name} must be a non-empty string")
        if len(value) > limit:
            raise HeartbeatError(f"{name} is longer than {limit} characters")
    if not _DID_SYNTAX.fullmatch(d["subject_did"]):
        raise HeartbeatError("subject_did must be a DID")
    if not _is_safe_uint(d["interval_index"]):
        raise HeartbeatError("interval_index must be a whole number from 0 to 2^53 - 1")
    if "authorityEpoch" in d and not _is_safe_uint(d["authorityEpoch"]):
        raise HeartbeatError("authorityEpoch must be a whole number from 0 to 2^53 - 1")
    if not isinstance(d["actionMerkleRoot"], str) or len(d["actionMerkleRoot"]) > 128:
        raise HeartbeatError("actionMerkleRoot must be a multibase string")
    try:
        check_canary_value(d["canaryCommitment"], "canaryCommitment")
        if "canaryReveal" in d:
            check_canary_value(d["canaryReveal"], "canaryReveal")
        if "canaryEarlierReveals" in d:
            earlier = d["canaryEarlierReveals"]
            if not isinstance(earlier, list) or not 1 <= len(earlier) <= MAX_EARLIER_REVEALS:
                raise CanaryChainError(
                    f"canaryEarlierReveals must be a list of 1 to {MAX_EARLIER_REVEALS} "
                    "canary values"
                )
            for value in earlier:
                check_canary_value(value, "canaryEarlierReveals item")
    except CanaryChainError as exc:
        raise _CanaryShapeError(str(exc)) from None
    digest = d["behavioralDigest"]
    if not isinstance(digest, dict):
        raise HeartbeatError("behavioralDigest must be an object")
    for counter in ("apiCalls", "tokensConsumed"):
        if counter in digest and not _is_safe_uint(digest[counter]):
            raise HeartbeatError(
                f"behavioralDigest.{counter} must be a whole number from 0 to 2^53 - 1"
            )
    if isinstance(digest.get("intentDriftScore"), bool):
        raise HeartbeatError("behavioralDigest.intentDriftScore must be a number")
    if "audience" in d and _audience_list(d["audience"]) is None:
        raise HeartbeatError(
            f"audience must be a validator DID or a list of 1 to {MAX_AUDIENCE} of them"
        )
    if "actionLeafHashes" in d:
        hashes = d["actionLeafHashes"]
        if not isinstance(hashes, list) or not all(isinstance(h, str) for h in hashes):
            raise HeartbeatError("actionLeafHashes must be a list of multibase strings")
    if "proof" in d and not isinstance(d["proof"], dict):
        raise HeartbeatError("proof must be an object")
    if "authorityStateDigest" in d:
        value = d["authorityStateDigest"]
        if not isinstance(value, str) or not _AUTHORITY_DIGEST.fullmatch(value):
            raise HeartbeatError("authorityStateDigest must be a multibase SHA-256 digest")
    if "authorityState" in d and not (
        isinstance(d["authorityState"], dict)
        and _fits(d["authorityState"], 2 * MAX_AUTHORITY_STATE_BYTES)
    ):
        raise HeartbeatError("authorityState must be an object of at most 8 KiB")
    if "predecessor" in d:
        problem = predecessor_problem(d["predecessor"])
        if problem is not None:
            raise HeartbeatError(problem)
    if "lineage" in d:
        links = d["lineage"]
        if not isinstance(links, list) or not 1 <= len(links) <= MAX_LINEAGE_LINKS + 1:
            raise HeartbeatError(
                f"lineage must be a list of 1 to {MAX_LINEAGE_LINKS + 1} signed openings"
            )
        if not all(
            isinstance(link, dict) and _fits(link, 2 * MAX_EVIDENCE_BYTES) for link in links
        ):
            raise HeartbeatError("lineage items must be signed openings of at most 4 KiB")
    try:
        _parse_iso(d["issued_at"])
    except (TypeError, ValueError, OverflowError, AttributeError) as exc:
        raise HeartbeatError(
            f"issued_at must be an ISO-8601 UTC timestamp: {_shown(str(exc), 80)}"
        ) from exc


def _first_heartbeat_problem(request: HeartbeatRequest) -> Optional[str]:
    """Why a heartbeat does not fit its place in its session, or None: a
    session's first heartbeat has nothing to reveal, and only that one names
    the session it follows."""
    if request.interval_index == 0:
        if request.canary_reveal is not None or request.canary_earlier_reveals is not None:
            return "a session's first heartbeat has no canary reveal"
    elif request.predecessor is not None:
        return "only a session's first heartbeat names a predecessor"
    return None


# ---------------------------------------------------------------------------
# Agent side: HeartbeatSession + HeartbeatScheduler
# ---------------------------------------------------------------------------


@dataclass
class HeartbeatSession:
    """
    Stateful session on the agent side. Bundles the canary chain, the
    behavioral collector, and an action tracker for the current interval.

    Typical lifecycle:

      session = HeartbeatSession(
          subject_did="did:web:agent.example.com",
          signer=signer,
          audience="did:key:z6Mk...validator",
      )
      # ... agent records actions and signals as it runs ...
      session.record_action(b"submit_claim:HC-001")
      session.collector.record_api_call(...)
      # ... heartbeat time ...
      req = session.build_request()
      # Submit req.to_dict() to the validator. If the send fails or the
      # answer is lost, send session.retry_request() instead of building a
      # new heartbeat: the validator answers a resent heartbeat again.

    Attributes:
      subject_did: The agent's DID.
      session_id: A stable identifier for this run of the agent.
      collector: Behavioral signal collector (created if not supplied).
      chain: Canary commit/reveal chain (created if not supplied).
      audience: The validator DID (or, for a quorum, the list of validator
        DIDs) the heartbeats are meant for. It is signed into every
        heartbeat, so a validator refuses a copy meant for another one. Set
        it whenever the validator is known (its /healthz names it).
      earlier_reveals: How many earlier canary reveals each heartbeat
        carries (`canaryEarlierReveals`), 0 to 16. A validator that missed
        up to that many heartbeats (a quorum member that was down, or a
        heartbeat that was built and never sent) checks the chain with
        them and counts the skipped intervals as missed. Each was already
        in an earlier heartbeat, so carrying it again gives nothing new
        away. Set it at least as high as the validators'
        `max_missed_intervals` (`--max-missed`, default 2; `vouch validator`
        shows it on `GET /healthz`): a validator that missed more heartbeats
        than the heartbeat carries reveals for cannot check the chain, and
        the session lapses there (`missed_heartbeats_unverifiable`).
      authority_state: The signed AuthorityState the agent's authority
        issued for it (its subject is this agent). Each heartbeat signs its
        digest (`authorityStateDigest`) and carries the state beside the
        signed body (`authorityState`); the validator verifies it and
        records it in the voucher. Replace it (`set_authority_state`) when
        the authority issues a newer one. `authority_epoch` is the agent's
        own claim: validators never put it in a voucher.
      predecessor: What the first heartbeat of this session names as the
        session it follows: "genesis" for the agent's first session, else
        {"session": "<previous session id>"}. `start_new_session` sets it.
        None (the default) names nothing: the agent's history is not known
        here. A validator that keeps a chain head for the agent then answers
        `lineage_required` with that head (enforce mode), and
        `HeartbeatScheduler` starts a session that follows it.
      lineage_store: An `vouch.heartbeat.lineage.AgentLineageStore` for this DID. The
        session then takes its predecessor and earlier openings from it
        ("genesis" only from a store made with `create=True` when the key
        was made), writes each opening there before it is sent, and holds
        the DID's lineage lock, so a second process with the same key cannot
        run.

    A session belongs to the process that made it. In a forked copy of that
    process every call that uses it (record_action included) raises
    HeartbeatError: make a new session there, or record what the child
    process did in the first process, which reports it.

    Example:
      ```python
      from vouch import AgentIdentity, HeartbeatSession

      agent = AgentIdentity(persist=False)
      session = HeartbeatSession(subject_did=agent.did, signer=agent.signer)
      session.record_action(b"read:calendar")
      request = session.build_request().to_dict()  # send this to your validator
      print(request["subject_did"] == agent.did)  # True
      ```
    """

    subject_did: str
    session_id: str = field(default_factory=lambda: f"urn:uuid:{uuid.uuid4()}")
    collector: BehavioralCollector = field(default_factory=BehavioralCollector)
    chain: CanaryChain = field(default_factory=CanaryChain)
    authority_epoch: Optional[int] = None
    signer: Optional[Any] = None
    allow_foreign_signer: bool = False
    audience: Optional[Audience] = None
    earlier_reveals: int = DEFAULT_EARLIER_REVEALS
    authority_state: Optional[Dict[str, Any]] = None
    predecessor: Any = None
    lineage_store: Optional[Any] = field(default=None, repr=False)
    # Send the session's openings beside every heartbeat, the later ones
    # too (set by the scheduler after a validator could not place this
    # session in its chain).
    attach_lineage: bool = field(default=False, init=False, repr=False)
    _recent_openings: List[Dict[str, Any]] = field(default_factory=list, init=False, repr=False)
    _opening_digests: List[str] = field(default_factory=list, init=False, repr=False)
    _resend_opening: Optional[Dict[str, Any]] = field(default=None, init=False, repr=False)
    _interval_index: int = field(default=0, init=False)
    _actions: List[bytes] = field(default_factory=list, init=False)
    # The warning about many waiting actions was logged, and their number
    # has not gone back down since.
    _backlog_told: bool = field(default=False, init=False, repr=False)
    _pending: Optional[HeartbeatRequest] = field(default=None, init=False, repr=False)
    # What the heartbeat in `_pending` reported (its actions, and the
    # collector's signals), until a validator takes it.
    _waiting: Optional[Tuple[List[bytes], Any]] = field(default=None, init=False, repr=False)
    _sent_reveals: List[str] = field(default_factory=list, init=False, repr=False)
    # The heartbeats signed in this session, newest last: content digest ->
    # [interval index, first issued_at, last issued_at] (whole seconds).
    # Intervals below `_signed_forgotten_below` may have been let go.
    _signed: "OrderedDict[str, List[Any]]" = field(
        default_factory=OrderedDict, init=False, repr=False
    )
    _signed_forgotten_below: int = field(default=0, init=False, repr=False)
    # The last session whose opening a validator accepted.
    _confirmed_session: Optional[str] = field(default=None, init=False, repr=False)
    # The process this session belongs to.
    _process: Tuple[int, int] = field(
        default_factory=_forksafe.process_mark, init=False, repr=False, compare=False
    )
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def __post_init__(self) -> None:
        if (
            self.signer is not None
            and not self.allow_foreign_signer
            and getattr(self.signer, "did", None) != self.subject_did
        ):
            raise HeartbeatError("the heartbeat signer's DID must be the session's subject_did")
        if self.audience is not None and _audience_list(self.audience) is None:
            raise HeartbeatError(
                f"audience must be a validator DID or a list of 1 to {MAX_AUDIENCE} of them"
            )
        if (
            not isinstance(self.earlier_reveals, int)
            or isinstance(self.earlier_reveals, bool)
            or not 0 <= self.earlier_reveals <= MAX_EARLIER_REVEALS
        ):
            raise HeartbeatError(
                f"earlier_reveals must be a whole number from 0 to {MAX_EARLIER_REVEALS}"
            )
        problem = predecessor_problem(self.predecessor) if self.predecessor is not None else None
        if problem is not None:
            raise HeartbeatError(problem)
        if self.authority_state is not None:
            self.set_authority_state(self.authority_state)
        store = self.lineage_store
        if store is not None:
            if getattr(store, "did", None) != self.subject_did:
                raise HeartbeatError("the lineage store belongs to another DID")
            self._recent_openings = store.openings
            self._opening_digests = store.digests
            pending = store.pending
            if store.head is not None:
                # A restart: the new session follows the last one opened.
                self.predecessor = {"session": store.head}
            elif getattr(store, "starts_at_genesis", False):
                # A store made with the key: the agent's first session.
                self.predecessor = GENESIS
            if pending is not None:
                # Its opening may never have reached a validator: send it
                # again first, so no validator sees this session's opening
                # name the same predecessor as an opening it never got.
                self._resend_opening = pending
            confirmed = getattr(store, "confirmed", None)
            if isinstance(confirmed, str):
                self._confirmed_session = confirmed
            elif pending is None:
                self._confirmed_session = store.head
            # Else the file does not say which session a validator took
            # last: every opening it keeps counts as waiting.

    def _check_process(self) -> None:
        """Refuse to go on in a forked copy of the session's process. Asked
        before any lock: a lock held at the fork stays held in the copy."""
        if _forksafe.process_mark() != self._process:
            raise _process_copy_error()

    def set_authority_state(self, state: Dict[str, Any]) -> None:
        """Carry `state` (a signed AuthorityState) from the next heartbeat on.

        Raises:
          HeartbeatError: it is not an AuthorityState about this agent, or
            larger than 8 KiB, or this is a forked copy of the session's
            process.
        """
        from vouch.status.authority import AuthorityStateError, authority_state_digest

        self._check_process()

        subject = state.get("credentialSubject") if isinstance(state, dict) else None
        if not isinstance(subject, dict) or subject.get("id") != self.subject_did:
            raise HeartbeatError("the AuthorityState must name this agent as its subject")
        try:
            authority_state_digest(state)
            size = len(jcs.canonicalize(state))
        except (AuthorityStateError, ValueError, TypeError, RecursionError) as e:
            raise HeartbeatError(f"the AuthorityState cannot be used: {e}") from None
        if size > MAX_AUTHORITY_STATE_BYTES:
            raise HeartbeatError("the AuthorityState is larger than 8 KiB")
        self.authority_state = state

    def follow(self, session_id: str) -> None:
        """Name `session_id` as the session this one follows (a cold start
        from a validator's `GET /lineage/{did}`, when the lineage file was
        lost). Only before the session's first heartbeat.

        Raises:
          HeartbeatError: the session already sent its first heartbeat.
        """
        self._check_process()
        predecessor = {"session": session_id}
        problem = predecessor_problem(predecessor)
        if problem is not None:
            raise HeartbeatError(problem)
        with self._lock:
            if self._interval_index != 0:
                raise HeartbeatError("the session already sent its first heartbeat")
            self.predecessor = predecessor

    def take_opening_resend(self, *, now: Optional[datetime] = None) -> Optional[HeartbeatRequest]:
        """The unconfirmed opening found in the lineage store at start, signed
        again with a fresh time and the audience set now, with the openings
        before it beside it (None when there is none). It is handed out once,
        and at every call while the session waits for it (see
        `HeartbeatScheduler`).

        It is dated a second after the stored copy, or by the clock when the
        stored copy is dated ahead of the clock: no validator confirmed it,
        so the clock was ahead when it was made. It keeps the audience it
        had only when the audience set now would make it longer than a
        validator keeps."""
        self._check_process()
        with self._lock:
            pending = self._resend_opening
            if pending is None:
                return None
            if not self._waits_locked():
                self._resend_opening = None
            try:
                request = HeartbeatRequest.from_dict(pending)
            except HeartbeatError:
                self._resend_opening = None
                return None
            issued_at = _resend_time(now, request.issued_at, by_clock=True)
            stored_audience = request.audience
            request = dataclasses.replace(
                request, issued_at=issued_at, proof=None, audience=self.audience
            )
            request.lineage = self._lineage_links(request) or None
            if self.signer is not None:
                request.sign(self.signer)
            if self.audience != stored_audience and _signed_bytes(request) > MAX_OPENING_BYTES:
                request = dataclasses.replace(request, proof=None, audience=stored_audience)
                if self.signer is not None:
                    request.sign(self.signer)
            return request

    def _chain_is_full(self) -> bool:
        """True when one more session could not be linked to the last one a
        validator took (call with the lock held): a heartbeat carries the
        openings of MAX_LINEAGE_LINKS earlier sessions."""
        return self._unconfirmed_openings > MAX_LINEAGE_LINKS

    def _waits_locked(self) -> bool:
        """See `_waits_for_opening` (call with the lock held). An opening too
        long for a validator to keep can never be a link, so nothing waits
        for it."""
        pending = self._resend_opening
        return pending is not None and self._chain_is_full() and opening_text(pending) is not None

    @property
    def _waits_for_opening(self) -> bool:
        """True while the session opened before this program started still
        waits for a validator, and one more session could not be linked to
        the last one a validator took. `HeartbeatScheduler` then sends that
        opening again (`take_opening_resend`) and builds this session's
        first heartbeat only after a validator took it, or after it gave up
        on it (`_skip_opening_resend`)."""
        with self._lock:
            return self._waits_locked()

    def _skip_opening_resend(self) -> None:
        """Stop sending the unconfirmed opening found at start."""
        with self._lock:
            self._resend_opening = None

    def confirm_opening(self, session_id: str) -> None:
        """A validator accepted a heartbeat of `session_id`: its opening is
        confirmed in the lineage store. For this session, the heartbeat sent
        last is the one accepted, so what it reported is settled."""
        self._check_process()
        with self._lock:
            self._confirmed_session = session_id
            if session_id == self.session_id:
                self._waiting = None
            waiting = self._resend_opening
            if isinstance(waiting, dict) and waiting.get("session_id") == session_id:
                self._resend_opening = None
        if self.lineage_store is not None:
            self.lineage_store.confirm(session_id)

    @property
    def _unconfirmed_openings(self) -> int:
        """How many sessions this agent opened since the last one a validator
        took, this one included. A new session carries the openings of the
        MAX_LINEAGE_LINKS sessions before it, so past that number a validator
        can no longer link it to the session it took last."""
        openings = list(self._recent_openings)
        for count, opening in enumerate(reversed(openings)):
            if opening.get("session_id") == self._confirmed_session:
                return count
        return len(openings)

    @property
    def opening_digests(self) -> List[str]:
        """Digests of the openings this agent signed (kept across sessions)."""
        return list(self._opening_digests)

    @property
    def interval_index(self) -> int:
        """The number of the next heartbeat in this session, from 0."""
        return self._interval_index

    def start_new_session(self, *, follow: Optional[str] = None) -> str:
        """Start a new session: a new `session_id`, a fresh canary chain and
        interval 0. The next heartbeat built is the first of the new session.
        What the agent recorded since the last heartbeat goes into it. The
        audience and the signer stay. Returns the new session id.

        A validator keeps a lapsed or broken session refused; the agent goes
        on in a new session instead (`HeartbeatScheduler` does this when a
        validator answers that the session lapsed). A heartbeat still waiting
        to be accepted is not sent again. What it reported (its actions and
        its behavioral signals) goes into the new session's heartbeats, the
        oldest first, so nothing the agent recorded is left out. A heartbeat
        counts as accepted once `confirm_opening` was called for its session
        (`HeartbeatScheduler` does that).

        `follow` names another session as the one the new session follows
        (the chain head a validator showed to an agent that does not know
        its own history); by default it follows this session.
        """
        self._check_process()
        predecessor = {"session": follow if follow is not None else self.session_id}
        problem = predecessor_problem(predecessor)
        if problem is not None:
            raise HeartbeatError(problem)
        with self._lock:
            waiting, self._waiting = self._waiting, None
            if waiting is not None:
                actions, signals = waiting
                self._actions[0:0] = actions
                restore = getattr(self.collector, "_restore", None)
                if signals is not None and callable(restore):
                    restore(signals)
            self.predecessor = predecessor
            self.session_id = f"urn:uuid:{uuid.uuid4()}"
            self.chain = CanaryChain()
            self._interval_index = 0
            self._pending = None
            self._sent_reveals = []
            self._signed = OrderedDict()
            self._signed_forgotten_below = 0
            return self.session_id

    def _lineage_links(self, req: HeartbeatRequest) -> List[Dict[str, Any]]:
        """The openings that ride along with `req` (call with the lock held):
        for an opening, the earlier ones; for a later heartbeat, its own
        session's opening too. An opening too long for a validator to keep
        is no use as a link, so it is left out."""
        if req.interval_index == 0:
            earlier = [o for o in self._recent_openings if o.get("session_id") != req.session_id]
            links = earlier[-MAX_LINEAGE_LINKS:]
        else:
            links = self._recent_openings[-(MAX_LINEAGE_LINKS + 1) :]
        return [link for link in links if opening_text(link) is not None]

    def _before_unkeepable(self, req: HeartbeatRequest) -> Optional[str]:
        """When `req` is a session's first heartbeat that follows an opening
        of this agent too long for a validator to keep (one an older version
        made), the session that opening follows. A validator whose chain
        head is that session never took the long opening, and no link can
        carry it, so the next session follows that head instead. None when
        a validator took the long opening: following the session before it
        would then put two sessions after one at that validator."""
        before = req.predecessor if req.interval_index == 0 else None
        followed = before.get("session") if isinstance(before, dict) else None
        if not isinstance(followed, str):
            return None
        with self._lock:
            if followed == self._confirmed_session:
                return None
            for opening in self._recent_openings:
                if opening.get("session_id") != followed or opening_text(opening) is not None:
                    continue
                earlier = opening.get("predecessor")
                session = earlier.get("session") if isinstance(earlier, dict) else None
                return session if isinstance(session, str) else None
        return None

    def _remember_opening(self, req: HeartbeatRequest) -> None:
        """Keep a new session's opening (call with the lock held): in the
        lineage store first, written to disk before it is sent."""
        from vouch.heartbeat.lineage import opening_digest

        signed = strip_sidecars(req.to_dict())
        digest = opening_digest(signed)
        if self.lineage_store is not None and digest is not None:
            self.lineage_store.record_opening(req.session_id, signed, digest)
        self._recent_openings = [
            o for o in self._recent_openings if o.get("session_id") != req.session_id
        ][-MAX_LINEAGE_LINKS:] + [signed]
        if digest is not None:
            self._opening_digests = [d for d in self._opening_digests if d != digest][-63:] + [
                digest
            ]

    def _note_signed(self, req: HeartbeatRequest) -> None:
        """Remember that this session made `req` (call with the lock held)."""
        try:
            digest = req.content_digest()
        except (ValueError, TypeError, RecursionError):
            return
        when = _iso(req.issued_at)
        entry = self._signed.get(digest)
        if entry is None:
            self._signed[digest] = [req.interval_index, when, when]
        else:
            if _parse_iso(when) < _parse_iso(entry[1]):
                entry[1] = when
            if _parse_iso(when) > _parse_iso(entry[2]):
                entry[2] = when
            self._signed.move_to_end(digest)
        while len(self._signed) > MAX_SIGNED_REMEMBERED:
            _, (interval, _, _) = self._signed.popitem(last=False)
            self._signed_forgotten_below = max(self._signed_forgotten_below, interval + 1)

    def _may_have_signed(self, heartbeat: HeartbeatRequest) -> bool:
        """False only when this session surely never made `heartbeat`: it
        never made a heartbeat with that content, or never dated one with
        that content at that time. True when it did, or may have (an
        interval it no longer remembers)."""
        try:
            digest = heartbeat.content_digest()
        except (ValueError, TypeError, RecursionError):
            return True
        with self._lock:
            if heartbeat.session_id != self.session_id:
                return True
            entry = self._signed.get(digest)
            if entry is None:
                return heartbeat.interval_index < self._signed_forgotten_below
            when = _parse_iso(_iso(heartbeat.issued_at))
            return _parse_iso(entry[1]) <= when <= _parse_iso(entry[2])

    def drop_audience(self, audience: Audience, *, include_pending: bool = False) -> bool:
        """Stop naming `audience` in the heartbeats built from now on, when it
        is the audience set now. Returns True when it was dropped.

        With `include_pending`, the heartbeat already built (the one
        `retry_request` sends again) is also signed again without it. It keeps
        its interval and its canary values, so sending it again keeps the
        canary chain whole. `retry_request` names the audience set at the
        time of the resend in any case, so the resend is the same either way.
        """
        self._check_process()
        with self._lock:
            if self.audience is None or self.audience != audience:
                return False
            pending = self._pending
            if include_pending and pending is not None and pending.audience == audience:
                stripped = dataclasses.replace(pending, audience=None, proof=None)
                if self.signer is not None:
                    stripped.sign(self.signer)
                self._pending = stripped
                self._note_signed(stripped)
            self.audience = None
            return True

    def adopt_audience(self, audience: Audience) -> bool:
        """Name `audience` in every heartbeat built from now on, when no
        audience is set yet. A heartbeat already built keeps what it was
        signed with until it is sent again: a resend (`retry_request`) names
        the audience set by then. Returns True when it was set.

        Raises:
          HeartbeatError: `audience` is not a validator DID or a list of them.
        """
        self._check_process()
        if _audience_list(audience) is None:
            raise HeartbeatError(
                f"audience must be a validator DID or a list of 1 to {MAX_AUDIENCE} of them"
            )
        with self._lock:
            if self.audience is not None:
                return False
            self.audience = list(audience) if isinstance(audience, list) else audience
            return True

    @property
    def pending_request(self) -> Optional[HeartbeatRequest]:
        """The last heartbeat built, which `retry_request` sends again."""
        return self._pending

    def record_action(self, action_bytes: bytes) -> None:
        """
        Record one action taken by the agent in the current interval.

        The action is hashed into the actionMerkleRoot when the heartbeat
        is built. Callers serialize each action to a deterministic byte
        string (typically JCS canonical bytes of the action payload).
        Only its leaf hash is kept (32 bytes).
        Actions past the first 10,000 wait for the next heartbeat.
        Every action is kept until a heartbeat reports it. When more than
        40,000 wait (four heartbeats' worth), a warning is logged once: record
        fewer actions, or send heartbeats more often (a shorter
        `interval_seconds`).

        Raises:
          HeartbeatError: `action_bytes` is not bytes, or this is a forked
            copy of the session's process.
        """
        self._check_process()
        if not isinstance(action_bytes, (bytes, bytearray)):
            raise HeartbeatError("action_bytes must be bytes")
        leaf = hash_leaf(bytes(action_bytes))
        with self._lock:
            self._actions.append(leaf)
            warn = len(self._actions) > _WAITING_ACTIONS_WARNING and not self._backlog_told
            if warn:
                self._backlog_told = True
            elif self._backlog_told and len(self._actions) <= _WAITING_ACTIONS_WARNING:
                self._backlog_told = False
        if warn:
            _log().warning(
                "%d actions wait to be reported, and a heartbeat carries at most %d: record "
                "fewer actions, or send heartbeats more often (a shorter interval_seconds). "
                "They are all kept until a heartbeat reports them",
                _WAITING_ACTIONS_WARNING,
                _MAX_ACTIONS_PER_HEARTBEAT,
            )

    def build_request(self, *, now: Optional[datetime] = None) -> HeartbeatRequest:
        """
        Build and return the heartbeat request for the next interval.

        After this call:
        - The canary chain advances (a fresh secret is generated, the
         previous one is revealed).
        - The behavioral collector and action list are reset, ready for
         the next interval. A heartbeat takes the oldest
         10,000 actions; the rest stay for the next one.
        - `interval_index` is incremented.

        A session's first heartbeat is kept to 4096 bytes, so a validator
        can keep it and the next session can carry it as a link. It takes
        the first actions that fit (about 60), and the rest go into the next
        heartbeat. When the fixed parts alone are longer (many long resource
        names, say), it lists fewer resources and marks the list as cut
        (`resourcesTruncated`, `resourcesTotal`).

        Send each built request before building the next one. When a send
        fails, or it may have arrived but the answer was lost, send
        `retry_request()` instead. A new build after an unsent one skips an
        interval: the validator counts it as missed, and checks the chain
        with the earlier reveals the new heartbeat carries
        (`earlier_reveals`). With fewer than it skipped, the validator cannot
        check the chain and the session lapses there.

        If building or signing fails (a remote signer that times out, say),
        nothing moves: the canary chain, the interval and the recorded
        actions stay as they were, so the next build is the same interval.

        A heartbeat is never dated before the one sent last (its resends
        included), counting whole seconds: a validator that sees a heartbeat
        for an older interval dated after the newest one it accepted holds
        the chain broken.
        """
        self._check_process()
        if self.authority_epoch is not None and not _is_safe_uint(self.authority_epoch):
            raise HeartbeatError("authority_epoch must be a whole number from 0 to 2^53 - 1")
        with self._lock:
            issued_at = timefmt.resolve_now(now)
            if self._pending is not None:
                floor = self._pending.issued_at.replace(microsecond=0)
                if issued_at < floor:
                    issued_at = floor
            chain = self.chain
            with chain._lock:  # noqa: SLF001 - the session owns its chain
                saved = (chain._pending_secret, chain._started)  # noqa: SLF001
            cm = chain.next_heartbeat()
            try:
                opening = self._interval_index == 0
                digest = self.collector.digest()
                snapshot = getattr(self.collector, "_snapshot", None)
                signals = snapshot() if callable(snapshot) else None
                count = min(len(self._actions), _MAX_ACTIONS_PER_HEARTBEAT)
                if opening:
                    digest, count = self._fit_opening(cm, issued_at, digest, count)
                while True:
                    req = self._request(cm, issued_at, digest, count)
                    if self.signer is not None:
                        req.sign(self.signer)
                    over = _signed_bytes(req) - MAX_OPENING_BYTES if opening else 0
                    if over <= 0 or count == 0:
                        break
                    # The proof took more room than was counted for it.
                    count = max(0, count - over // _LEAF_BYTES - 1)
                if opening:
                    self._remember_opening(req)
            except BaseException:
                # Put the chain back where it was: the secret it just made was
                # never sent, so the next heartbeat must not reveal it.
                with chain._lock:  # noqa: SLF001
                    chain._pending_secret, chain._started = saved  # noqa: SLF001
                raise
            if cm.reveal is not None:
                self._sent_reveals.append(cm.reveal)
                del self._sent_reveals[:-MAX_EARLIER_REVEALS]
            self._interval_index += 1
            # Kept until a validator takes this heartbeat: a new session
            # that starts first reports them again.
            self._waiting = (self._actions[:count], signals)
            del self._actions[:count]
            self.collector.reset()
            self._pending = dataclasses.replace(req)
            self._note_signed(req)
            return req

    def _request(
        self, cm: Any, issued_at: datetime, digest: Dict[str, Any], count: int
    ) -> HeartbeatRequest:
        """The next heartbeat, unsigned, with the oldest `count` actions
        (call with the lock held)."""
        leaves = self._actions[:count]
        earlier = self._sent_reveals[-self.earlier_reveals :] if self.earlier_reveals else []
        req = HeartbeatRequest(
            subject_did=self.subject_did,
            session_id=self.session_id,
            interval_index=self._interval_index,
            issued_at=issued_at,
            action_merkle_root=(
                _encode_multibase(root_from_leaf_hashes(leaves))
                if leaves
                else compute_action_merkle_root([])
            ),
            canary_commitment=cm.commitment,
            canary_reveal=cm.reveal,
            behavioral_digest=digest,
            authority_epoch=self.authority_epoch,
            action_leaf_hashes=[_encode_multibase(leaf) for leaf in leaves],
            audience=self.audience,
            canary_earlier_reveals=list(earlier) or None,
        )
        opening = self._interval_index == 0
        if self.authority_state is not None:
            from vouch.status.authority import authority_state_digest

            req.authority_state_digest = authority_state_digest(self.authority_state)
            req.authority_state = self.authority_state
        if opening:
            req.predecessor = self.predecessor
        if opening or self.attach_lineage:
            req.lineage = self._lineage_links(req) or None
        return req

    def _fit_opening(
        self, cm: Any, issued_at: datetime, digest: Dict[str, Any], count: int
    ) -> Tuple[Dict[str, Any], int]:
        """The digest and the number of actions (at most `count`) that keep a
        session's first heartbeat, signed, within MAX_OPENING_BYTES (call
        with the lock held). The digest lists fewer resources only when the
        heartbeat is too long with no action in it."""
        proof = 0
        if self.signer is not None:
            # The longest proof this signer makes: a signature is at most 88
            # base58 characters.
            proof = len(',"proof":') + len(
                jcs.canonicalize(
                    {
                        "type": "DataIntegrityProof",
                        "cryptosuite": "eddsa-jcs-2022",
                        "created": _iso(issued_at),
                        "verificationMethod": self.signer.verification_method_id(),
                        "proofPurpose": "assertionMethod",
                        "proofValue": "z" + "1" * 88,
                    }
                )
            )

        def room(with_digest: Dict[str, Any]) -> int:
            bare = self._request(cm, issued_at, with_digest, 0)
            return MAX_OPENING_BYTES - proof - len(jcs.canonicalize(bare.unsigned_dict()))

        left = room(digest)
        if left < 0:
            digest = _with_fewer_resources(digest, -left)
            left = room(digest)
        if self.audience is None:
            left -= _AUDIENCE_ROOM
        return digest, min(count, max(0, (left + 1) // _LEAF_BYTES))

    def retry_request(self, *, now: Optional[datetime] = None) -> HeartbeatRequest:
        """
        The last built heartbeat again, with a fresh `issued_at` (re-signed).

        Everything it reports stays the same: the interval index, the canary
        commitment and reveal, the actions and the behavioral digest; it is
        dated at least a second after the last send, and it names the
        audience the session names now (a session's first heartbeat keeps
        the audience it had when the new one would make it longer than 4096
        bytes: start a new session to name it). Use it after a failed
        send or a lost answer. If the validator never got the
        first send, this is simply its first delivery. If it did, the
        validator recognises the same heartbeat and answers again, with a
        voucher dated from the first acceptance. Either way the chain stays
        intact. Nothing the agent records meanwhile is lost: it goes into the
        next heartbeat.

        Resend at the next scheduler tick (the next interval), not in a tight
        loop. Each resend is dated at least a second after the one before,
        so many quick resends date the heartbeat ahead of the clock, and a
        quorum member refuses a heartbeat dated more than 2 seconds ahead of
        its own (`issued_at_in_future`). `HeartbeatScheduler` resends at its
        next tick.

        Raises:
          HeartbeatError: no heartbeat has been built yet.
        """
        return self._retry_request(now=now)

    def _retry_request(
        self, *, now: Optional[datetime] = None, by_clock: bool = False
    ) -> HeartbeatRequest:
        """`retry_request`. `by_clock` dates the resend by the clock even when
        the last send is dated more than a second after it: only when no
        validator took that send because of its date (the clock was ahead
        when it was made, and is right again). The scheduler uses it."""
        self._check_process()
        with self._lock:
            pending = self._pending
            if pending is None:
                raise HeartbeatError("there is no heartbeat to retry: build one first")
            # Protocol times are whole seconds, and a validator answers a resend
            # only when it is dated after the copy it accepted (an exact copy is
            # a replay). So the resend is at least a second later.
            issued_at = _resend_time(now, pending.issued_at, by_clock=by_clock)
            req = self._readdressed(pending, issued_at, self.audience)
            if (
                pending.interval_index == 0
                and self.audience != pending.audience
                and _signed_bytes(req) > MAX_OPENING_BYTES
            ):
                req = self._readdressed(pending, issued_at, pending.audience)
            self._pending = dataclasses.replace(req)
            self._note_signed(req)
            return req

    def _readdressed(
        self, pending: HeartbeatRequest, issued_at: datetime, audience: Optional[Audience]
    ) -> HeartbeatRequest:
        """`pending` dated `issued_at` and naming `audience`, signed again
        (call with the lock held)."""
        req = dataclasses.replace(pending, issued_at=issued_at, proof=None, audience=audience)
        if self.attach_lineage:
            # A validator could not place this session: the openings
            # ride along beside the signed body on every resend too.
            req.lineage = self._lineage_links(req) or None
        if self.signer is not None:
            req.sign(self.signer)
        return req

    def _opening_outgrew_audience(self) -> bool:
        """True when the heartbeat waiting to be sent again is a session's
        first one, and the audience set now would make it longer than
        MAX_OPENING_BYTES: a new session can name that audience, a resend
        cannot."""
        with self._lock:
            pending = self._pending
            if pending is None or pending.interval_index != 0 or self.audience == pending.audience:
                return False
            return _signed_bytes(self._readdressed(pending, pending.issued_at, self.audience)) > (
                MAX_OPENING_BYTES
            )


def _resend_time(now: Optional[datetime], sent: datetime, *, by_clock: bool) -> datetime:
    """When a resend of a heartbeat dated `sent` is dated: a second after it
    at least, or by the clock (`by_clock`) when `sent` is more than a second
    ahead of the clock."""
    issued_at = timefmt.resolve_now(now).replace(microsecond=0)
    sent = sent.replace(microsecond=0)
    if by_clock and sent - issued_at > timedelta(seconds=1):
        return issued_at
    return max(issued_at, sent + timedelta(seconds=1))


def _signed_bytes(req: HeartbeatRequest) -> int:
    """How long a heartbeat is as a validator keeps it: its signed body as
    JSON (JCS) text, sidecars left out."""
    return len(jcs.canonicalize(strip_sidecars(req.to_dict())))


def _with_fewer_resources(digest: Dict[str, Any], over: int) -> Dict[str, Any]:
    """`digest` with as many resources left off the end of its list as make
    its JSON text `over` bytes shorter, marked as cut the way the collector
    marks a list it cut. Unchanged when it lists none."""
    listed = digest.get("resourcesAccessed")
    if not isinstance(listed, list) or not listed:
        return digest
    target = len(jcs.canonicalize(digest)) - over
    total = digest.get("resourcesTotal")
    cut = dict(digest, resourcesTruncated=True)
    cut["resourcesTotal"] = max(total, len(listed)) if _is_safe_uint(total) else len(listed)
    kept = list(listed)
    while kept:
        kept.pop()
        cut["resourcesAccessed"] = list(kept)
        if len(jcs.canonicalize(cut)) <= target:
            break
    return cut


def _fits(value: Any, limit: int, depth: int = 8) -> bool:
    """True when a JSON value takes roughly at most `limit` bytes and nests
    at most `depth` deep. It stops as soon as the budget runs out, so it
    never walks a large value."""
    budget = limit
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        item, level = stack.pop()
        if level > depth:
            return False
        if isinstance(item, str):
            budget -= len(item) + 2
        elif item is None or isinstance(item, (bool, int, float)):
            budget -= 8
        elif isinstance(item, dict):
            budget -= 2
            for key, sub in item.items():
                if not isinstance(key, str):
                    return False
                budget -= len(key) + 4
                if budget < 0:
                    return False
                stack.append((sub, level + 1))
        elif isinstance(item, list):
            budget -= 2
            for sub in item:
                budget -= 1
                if budget < 0:
                    return False
                stack.append((sub, level + 1))
        else:
            return False
        if budget < 0:
            return False
    return True


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _iso(dt: datetime) -> str:
    return timefmt.format_protocol_time(dt)


def _log() -> Any:
    import logging

    return logging.getLogger("vouch.heartbeat")


def _parse_iso(s: str) -> datetime:
    """Parse a protocol time with the one strict grammar (vouch.timefmt)."""
    return timefmt.parse_protocol_time(s)


__all__ = [
    "HEARTBEAT_PROTOCOL_VERSION",
    "HEARTBEAT_REQUEST_TYPE",
    "HeartbeatError",
    "HeartbeatChainBroken",
    "HeartbeatQuorumNotMet",
    "HeartbeatKeyCopySuspected",
    "SessionLimitError",
    "MAX_SAFE_INTEGER",
    "HeartbeatRequest",
    "HeartbeatSession",
    "DEFAULT_EARLIER_REVEALS",
    "MAX_EARLIER_REVEALS",
    "QUORUM_MAX_CLOCK_SKEW_SECONDS",
    "QUORUM_MAX_REQUEST_AGE_SECONDS",
    "MAX_EVIDENCE_ITEMS",
    "MAX_EVIDENCE_BYTES",
    "STALE_REASON_PREFIX",
]
