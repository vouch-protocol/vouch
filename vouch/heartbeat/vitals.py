"""
The vitals service side of the Heartbeat Protocol (Specification section 11):
Vitals (one call checks a heartbeat and gives back a signed live pass),
HeartbeatVitals underneath it, its session stores and HeartbeatValidationResult.

The request format and the errors are in :mod:`vouch.heartbeat.session`.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import logging
import math
import re
import threading
import uuid
from abc import ABC, abstractmethod
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Dict, List, Mapping, Optional, Set, Tuple, Union

from vouch.heartbeat.behavioral import (
    BehavioralAttestationError,
    BehavioralCollector,
    validate_behavioral_digest,
)
from vouch.crypto import data_integrity, jcs, multikey
from vouch import timefmt
from vouch.status.authority import MAX_AUTHORITY_STATE_BYTES
from vouch.heartbeat.job_freezes import JobFreezes
from vouch.heartbeat.canary import (
    CanaryChain,
    CanaryChainError,
    CanaryVerifier,
    check_canary_value,
    verify_reveal,
)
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
    REASON_AGENT_FROZEN,
    REASON_LINEAGE_REQUIRED,
    REASON_PREDECESSOR_MISMATCH,
    REASON_SESSION_SUPERSEDED,
    LineageDecision,
    LineageRegistry,
    key_fingerprint,
    long_opening,
    predecessor_problem,
    strip_sidecars,
)
from vouch.credential import build_live_pass, quorum_live_pass_id
from vouch.heartbeat.session import (
    CHAIN_BROKEN_REASON,
    DEFAULT_MAX_AUTHORITY_STATE_SECONDS,
    HeartbeatError,
    HeartbeatRequest,
    MAX_AUDIENCE,
    MAX_EVIDENCE_BYTES,
    MAX_EVIDENCE_ITEMS,
    QUORUM_MAX_CLOCK_SKEW_SECONDS,
    QUORUM_MAX_REQUEST_AGE_SECONDS,
    SessionLimitError,
    _CanaryShapeError,
    _audience_list,
    _fits,
    _iso,
    _log,
    _first_heartbeat_problem,
    _parse_iso,
    _plain,
    _shown,
)

# ---------------------------------------------------------------------------
# Pluggable storage for vitals service state
# ---------------------------------------------------------------------------


#: The refusal for a heartbeat from the vitals service's own identity (its DID, or
#: its key under another DID). Only a `vouch.heartbeat.vitals.Vitals` asks
#: for this check: an agent never gets a live pass from itself.
SUBJECT_IS_VITALS = "subject_is_vitals"
# No job pass: the session's opening named no ML-DSA session key.
JOB_KEY_WITHOUT_MLDSA = "job_session_has_no_mldsa_key"


class HeartbeatStoreInterface(ABC):
    """
    Abstract storage backend for HeartbeatVitals per-session state.

    Implementations persist a small JSON-serializable state dict per
    (subject_did, session_id) key. The state dict has the shape:

      {
        "last_commitment": <multibase str or None>,
        "expecting_reveal": <bool>,
        "last_interval": <int or None>,
        "last_seen_at": <ISO-8601 UTC str or None>,
        "lapsed": <bool>,
        "canary_broken": <bool>,
        "last_request_digest": <hex str or None>,
        "last_chain_digest": <hex str or None>,
        "last_issued_at": <ISO-8601 UTC str or None>,
        "answered_issued_at": <ISO-8601 UTC str or None>,
        "last_heartbeat": <JSON text or None>,
        "evidence": [<JSON text>, ...] (only once the chain broke)
      }

    `canary_broken` latches a broken canary chain; `last_request_digest`
    (its content), `last_chain_digest` (its content without the audience)
    and `last_issued_at` identify the last accepted heartbeat so a later
    resend of it can be answered again, and `answered_issued_at` is the
    latest copy of it answered (a resend is answered once). `last_heartbeat`
    is that heartbeat as it arrived (JCS text, kept only when it is at most
    MAX_EVIDENCE_BYTES long), and `evidence` holds the heartbeats that broke
    the chain, which the vitals service shows the agent. State written by older
    versions lacks them, which reads as False and None.

    A state with `lapsed` or `canary_broken` set is latched: a store keeps it
    until `delete` (an operator's reset), however long the session stays
    quiet. A store may let go of a session that is not latched once it has
    been quiet for a while, and may bound the latches of agents not on the
    operator's list (MemoryHeartbeatStore keeps them for a day, in a share
    of its room).

    Session keys are JSON arrays [subject_did, session_id]. Keys written by
    older versions are "subject_did::session_id"; the vitals service reads such a
    key only when its "::" split is unambiguous, and moves it to the new
    form.

    The reference MemoryHeartbeatStore (in this module) keeps state in
    a process-local dict, suitable for development and single-process
    deployments. Production deployments substitute a Redis, Postgres,
    Kafka, or S3 store via this interface; concrete backends ship in
    the commercial `vouch.pro` layer.

    Implementations MUST be thread-safe. Vitals services typically hold a
    single Store instance and dispatch concurrent heartbeat requests
    against it. An implementation that caps the number of sessions raises
    SessionLimitError from `put`; the vitals service turns it into a refusal.
    """

    @abstractmethod
    def get(self, session_key: str) -> Optional[Dict[str, Any]]:
        """Return the state dict for `session_key`, or None if absent."""

    @abstractmethod
    def put(self, session_key: str, state: Dict[str, Any]) -> None:
        """Atomically replace the state dict for `session_key`."""

    @abstractmethod
    def delete(self, session_key: str) -> None:
        """Drop all state for `session_key`. Idempotent."""

    @abstractmethod
    def known_sessions(self) -> List[str]:
        """Return the list of session keys currently tracked."""


logger = logging.getLogger(__name__)

# Session caps of the reference store. A session's state is about 1 KB plus
# the last accepted heartbeat, kept only when it is at most
# MAX_EVIDENCE_BYTES (a broken session keeps at most two heartbeats), so the
# total cap keeps a store to a few hundred MiB at the very most.
DEFAULT_MAX_SESSIONS = 20_000
DEFAULT_MAX_SESSIONS_PER_AGENT = 100
# How long an idle session is kept when no vitals service has set it.
DEFAULT_SESSION_IDLE_SECONDS = 3600.0
# A session is forgotten only after it has been quiet for this many intervals
# (and never before it would have lapsed).
SESSION_IDLE_INTERVALS = 10
# Latched sessions of agents not on the operator's list (not `exempt`) take at
# most this share of the total cap (1/4), and are kept this long.
UNLISTED_LATCH_SHARE_DIVISOR = 4
DEFAULT_UNLISTED_LATCH_SECONDS = 24 * 3600.0


def session_key(subject_did: str, session_id: str) -> str:
    """The store key of one session: the JSON array [subject_did, session_id],
    unambiguous for any DID and session id."""
    return json.dumps([subject_did, session_id], separators=(",", ":"))


def _legacy_session_key(subject_did: str, session_id: str) -> Optional[str]:
    """The "subject_did::session_id" key older versions wrote, or None when
    that text could also name another DID and session id (it holds "::" more
    than once, overlaps included) or could be a current key (it starts with
    "["), so it is never read as this session."""
    key = f"{subject_did}::{session_id}"
    if key.startswith("["):
        return None
    places = sum(1 for i in range(len(key) - 1) if key[i] == ":" and key[i + 1] == ":")
    return key if places == 1 else None


def _agent_of_key(session_key: str) -> str:
    """The agent DID a session key names: keys are a JSON array
    [subject_did, session_id] or, written by older versions,
    "subject_did::session_id"."""
    if session_key.startswith("["):
        try:
            value = json.loads(session_key)
        except ValueError:
            value = None
        if isinstance(value, list) and value and isinstance(value[0], str):
            return value[0]
    return session_key.split("::", 1)[0]


def is_latched(state: Optional[Dict[str, Any]]) -> bool:
    """True for a session that has lapsed, whose canary chain broke, or that
    a newer session of the agent superseded: it stays refused until an
    operator resets it."""
    return bool(state) and bool(
        state.get("lapsed") or state.get("canary_broken") or state.get("superseded")
    )


class MemoryHeartbeatStore(HeartbeatStoreInterface):
    """
    Reference in-memory store. Thread-safe via an internal lock.

    Loses all state on process restart, by design; production
    deployments swap in a durable store. The state-dict shape is the
    contract; subclasses MUST keep the same shape so verifier logic
    is backend-agnostic.

    Memory is bounded. A live session is forgotten once `idle_seconds` pass
    since its state last changed (its last accepted heartbeat). A latched
    session (lapsed, or its canary chain broken) of an agent in `exempt` (a
    vitals service's listed agents) is never forgotten because of time: it is
    kept until `delete` (an operator's reset). Each agent may hold
    `max_sessions_per_agent` live sessions and as many latched ones.
    An agent at its live cap that opens one more gets the place of its own
    oldest live session if that one has been quiet for `evict_idle_seconds`,
    else it is refused. When one more of its sessions latches, that agent's
    own oldest latched session is let go, so no other agent's traffic can
    ever clear the latch of an agent in `exempt`.
    All agents together hold at most `max_sessions` sessions, live and
    latched; a heartbeat that would open one more is refused
    (SessionLimitError, which the vitals service reports as a reason). Agents in
    `exempt` count toward the total but are never refused by it.

    Latches of agents outside `exempt` are bounded, so they can never fill
    the store for good: together they hold at most
    `max_unlisted_latched` sessions (a quarter of `max_sessions` by
    default), and when that share is full the oldest of them is let go
    first. Each is also let go `unlisted_latch_seconds` (a day by default)
    after it latched. A session let go is forgotten: the agent's next
    heartbeat for it starts a new session.

    Fair share: `max_sessions_per_other_agent` gives agents outside `exempt`
    a smaller per-agent cap (an open vitals service sets it). When the total is
    reached, a new session first takes the place of the oldest live session
    of an agent outside `exempt` that has been quiet for at least
    `evict_idle_seconds` (a session that would lapse at its next heartbeat,
    which no replayed heartbeat can reach); a latched session is never taken.

    When `idle_seconds`, `evict_idle_seconds` or `clock` is not given, the
    HeartbeatVitals that uses the store sets them from its own settings:
    the idle time outlasts the lapse, the live pass and any heartbeat that
    could still be replayed. When several vitals services share the store, it
    keeps each of the two times at the longest any of them asks for.

    Args:
      idle_seconds: How long a quiet live session is kept.
      max_sessions: The most sessions kept for all agents together.
      max_sessions_per_agent: The most live sessions kept for one agent (and
        the most latched ones).
      max_sessions_per_other_agent: A smaller cap for agents not in `exempt`.
      evict_idle_seconds: How long a live session must have been quiet before
        a new session may take its place when the total is reached.
      clock: The clock idle time is measured with (default: the vitals service's
        clock, else the system clock).
      exempt: Agent DIDs never refused by the total cap, and whose latches
        are never let go but by their own sessions or a reset.
      on_drop: Called with the session key of every session forgotten.
      max_unlisted_latched: The most latched sessions all agents outside
        `exempt` hold together (default: a quarter of `max_sessions`).
      unlisted_latch_seconds: How long a latched session of an agent outside
        `exempt` is kept after it latched (default: a day).
    """

    def __init__(
        self,
        *,
        idle_seconds: Optional[float] = None,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        max_sessions_per_agent: int = DEFAULT_MAX_SESSIONS_PER_AGENT,
        clock: Optional[Callable[[], datetime]] = None,
        exempt: Any = (),
        on_drop: Optional[Callable[[str], None]] = None,
        max_sessions_per_other_agent: Optional[int] = None,
        evict_idle_seconds: Optional[float] = None,
        max_unlisted_latched: Optional[int] = None,
        unlisted_latch_seconds: float = DEFAULT_UNLISTED_LATCH_SECONDS,
    ) -> None:
        for name, seconds in (
            ("idle_seconds", idle_seconds),
            ("evict_idle_seconds", evict_idle_seconds),
            ("unlisted_latch_seconds", unlisted_latch_seconds),
        ):
            if seconds is not None and not seconds > 0:
                raise ValueError(f"{name} must be positive")
        for name, cap in (
            ("max_sessions", max_sessions),
            ("max_sessions_per_agent", max_sessions_per_agent),
            ("max_sessions_per_other_agent", max_sessions_per_other_agent),
            ("max_unlisted_latched", max_unlisted_latched),
        ):
            if cap is None and name in ("max_sessions_per_other_agent", "max_unlisted_latched"):
                continue
            if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
                raise ValueError(f"{name} must be a positive integer")
        self._lock = threading.Lock()
        self._idle = float(idle_seconds) if idle_seconds is not None else None
        self._evict_idle = float(evict_idle_seconds) if evict_idle_seconds is not None else None
        # The times given here, kept as given; times a vitals service sets follow
        # the longest any vitals service asks for.
        self._idle_given = self._idle
        self._evict_idle_given = self._evict_idle
        self._clock = clock
        self._max_total = max_sessions
        self._max_per_agent = max_sessions_per_agent
        self._max_per_other = max_sessions_per_other_agent
        self._exempt = frozenset(exempt)
        self._on_drop = on_drop
        self._max_unlisted_latched = (
            max_unlisted_latched
            if max_unlisted_latched is not None
            else max(1, max_sessions // UNLISTED_LATCH_SHARE_DIVISOR)
        )
        self._unlisted_latch_seconds = float(unlisted_latch_seconds)
        # Live sessions, oldest change first.
        self._data: "OrderedDict[str, Tuple[float, Dict[str, Any]]]" = OrderedDict()
        # Each agent's live sessions, oldest change first.
        self._live_of: Dict[str, "OrderedDict[str, None]"] = {}
        # Latched sessions; per agent, oldest latch first.
        self._latched: Dict[str, Dict[str, Any]] = {}
        self._latched_of: Dict[str, "OrderedDict[str, None]"] = {}
        # Latched sessions of agents outside `exempt`, oldest latch first, with
        # the time each latched. Only these are ever let go by time or share.
        self._unlisted_latched: "OrderedDict[str, float]" = OrderedDict()
        self._orphans: List[str] = []

    def adopt_defaults(self, *, idle_seconds: float, clock: Callable[[], datetime]) -> None:
        """Set the idle time and clock where the store was given none.

        Several vitals services may share one store, each with its own settings.
        The store then keeps a quiet session for the longest idle time any of
        them asks for, whatever order they were built in, so no session is
        forgotten while one of them could still accept a heartbeat replayed
        into it. A time given to the store itself is kept as given.
        """
        with self._lock:
            if self._idle_given is None:
                self._idle = max(self._idle or 0.0, float(idle_seconds))
            if self._clock is None:
                self._clock = clock

    def adopt_evict_seconds(self, seconds: float) -> None:
        """Set the fair-share quiet time where the store was given none: the
        longest any vitals service that shares the store asks for."""
        with self._lock:
            if self._evict_idle_given is None:
                self._evict_idle = max(self._evict_idle or 0.0, float(seconds))

    def _now(self) -> float:
        clock = self._clock
        moment = clock() if clock is not None else datetime.now(timezone.utc)
        return moment.timestamp()

    def _idle_seconds(self) -> float:
        return self._idle if self._idle is not None else DEFAULT_SESSION_IDLE_SECONDS

    def _cap_for(self, agent: str) -> int:
        if self._max_per_other is not None and agent not in self._exempt:
            return min(self._max_per_agent, self._max_per_other)
        return self._max_per_agent

    def _held_locked(self, agent: str) -> int:
        return len(self._live_of.get(agent, ())) + len(self._latched_of.get(agent, ()))

    def _dropped_locked(self, key: str, agent: str) -> None:
        if self._on_drop is not None:
            self._on_drop(key)
        if self._held_locked(agent) == 0:
            self._orphans.append(agent)

    def _unlist_live_locked(self, key: str) -> str:
        del self._data[key]
        agent = _agent_of_key(key)
        keys = self._live_of.get(agent)
        if keys is not None:
            keys.pop(key, None)
            if not keys:
                del self._live_of[agent]
        return agent

    def _drop_locked(self, key: str) -> None:
        self._dropped_locked(key, self._unlist_live_locked(key))

    def _drop_latched_locked(self, key: str) -> None:
        del self._latched[key]
        self._unlisted_latched.pop(key, None)
        agent = _agent_of_key(key)
        keys = self._latched_of.get(agent)
        if keys is not None:
            keys.pop(key, None)
            if not keys:
                del self._latched_of[agent]
        self._dropped_locked(key, agent)

    def _unlisted_latch_expired(self, key: str, now: float) -> bool:
        latched_at = self._unlisted_latched.get(key)
        return latched_at is not None and now - latched_at >= self._unlisted_latch_seconds

    def _prune_locked(self, now: float) -> None:
        # Live entries move to the end whenever they change, so the oldest
        # are first.
        idle = self._idle_seconds()
        while self._data:
            first = next(iter(self._data))
            if now - self._data[first][0] < idle:
                break
            self._drop_locked(first)
        # Latches of unlisted agents run out a while after they latched,
        # oldest first. Time never drops the latch of a listed agent.
        while self._unlisted_latched:
            first = next(iter(self._unlisted_latched))
            if not self._unlisted_latch_expired(first, now):
                break
            self._drop_latched_locked(first)

    def _make_own_room_locked(self, live: "OrderedDict[str, None]", now: float) -> None:
        """Room for one more session of an agent at its cap: its own oldest
        live session gives way when it has been quiet for `evict_idle_seconds`
        (an agent that restarts often never locks itself out), or refuse."""
        oldest = next(iter(live))
        if self._evict_idle is not None and now - self._data[oldest][0] >= self._evict_idle:
            self._drop_locked(oldest)
            return
        raise SessionLimitError("too_many_sessions_for_agent")

    def _make_room_locked(self, agent: str, now: float) -> None:
        """Room for one more session of `agent` under the total cap: take the
        place of the oldest quiet live session of an agent outside `exempt`,
        or refuse."""
        if agent in self._exempt or len(self._data) + len(self._latched) < self._max_total:
            return
        if self._evict_idle is not None:
            victim = None
            for key, (changed, _) in self._data.items():
                if now - changed < self._evict_idle:
                    break  # the rest changed more recently
                if _agent_of_key(key) not in self._exempt:
                    victim = key
                    break
            if victim is not None:
                self._drop_locked(victim)
                return
        raise SessionLimitError("too_many_sessions")

    def _latch_locked(self, key: str, agent: str, state: Dict[str, Any], now: float) -> None:
        if key in self._latched:
            self._latched[key] = dict(state)
            return
        if key in self._data:
            self._unlist_live_locked(key)  # it stays known, now latched
        else:
            self._make_room_locked(agent, now)
        keys = self._latched_of.setdefault(agent, OrderedDict())
        while len(keys) >= self._cap_for(agent):
            # An agent's own sessions push out its latches.
            self._drop_latched_locked(next(iter(keys)))
            keys = self._latched_of.setdefault(agent, OrderedDict())
        if agent not in self._exempt:
            # Unlisted agents' latches share a bounded part of the room: the
            # oldest of them goes first. A listed agent's latch never goes.
            while len(self._unlisted_latched) >= self._max_unlisted_latched:
                self._drop_latched_locked(next(iter(self._unlisted_latched)))
            self._unlisted_latched[key] = now
        keys = self._latched_of.setdefault(agent, OrderedDict())
        keys[key] = None
        self._latched[key] = dict(state)

    def get(self, session_key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            latched = self._latched.get(session_key)
            if latched is not None:
                if self._unlisted_latch_expired(session_key, self._now()):
                    self._drop_latched_locked(session_key)
                    return None
                return dict(latched)
            entry = self._data.get(session_key)
            if entry is None:
                return None
            if self._now() - entry[0] >= self._idle_seconds():
                self._drop_locked(session_key)
                return None
            return dict(entry[1])

    def put(self, session_key: str, state: Dict[str, Any]) -> None:
        with self._lock:
            now = self._now()
            self._prune_locked(now)
            agent = _agent_of_key(session_key)
            if is_latched(state):
                self._latch_locked(session_key, agent, state, now)
                return
            if session_key in self._latched:
                # A latch is cleared only by delete (an operator's reset).
                return
            if session_key not in self._data:
                live = self._live_of.get(agent)
                if live is not None and len(live) >= self._cap_for(agent):
                    self._make_own_room_locked(live, now)
                self._make_room_locked(agent, now)
                self._live_of.setdefault(agent, OrderedDict())[session_key] = None
            else:
                self._live_of[agent].move_to_end(session_key)
            self._data[session_key] = (now, dict(state))
            self._data.move_to_end(session_key)

    def delete(self, session_key: str) -> None:
        with self._lock:
            if session_key in self._latched:
                self._drop_latched_locked(session_key)
            elif session_key in self._data:
                self._drop_locked(session_key)

    def known_sessions(self) -> List[str]:
        with self._lock:
            self._prune_locked(self._now())
            return list(self._data.keys()) + list(self._latched.keys())

    def latched_sessions(self) -> List[str]:
        """The session keys kept latched (lapsed or chain broken)."""
        with self._lock:
            self._prune_locked(self._now())
            return list(self._latched.keys())

    def sessions_of(self, agent: str) -> int:
        """How many sessions `agent` holds, live and latched."""
        with self._lock:
            return self._held_locked(agent)

    def take_orphans(self) -> List[str]:
        """Agents whose last session was dropped since the last call."""
        with self._lock:
            orphans, self._orphans = self._orphans, []
            return orphans


# ---------------------------------------------------------------------------
# Vitals service side: HeartbeatVitals
# ---------------------------------------------------------------------------


@dataclass
class HeartbeatValidationResult:
    """
    Outcome of validating a single heartbeat request.

    Attributes:
      ok: True if the request is structurally valid AND the canary chain
        remains intact.
      reasons: Empty when ok=True. When ok=False, a list of structured
        failure reasons (e.g., "canary_chain_broken", "schema_invalid",
        "behavioral_digest_invalid", "stale_interval_index").
      live_pass: If ok=True, an unsigned LivePass VC ready
        for the vitals service to sign and return to the agent. None when
        ok=False.
      evidence: With `canary_chain_broken` for a session this vitals service
        holds broken: the signed heartbeats that broke the chain, as they
        arrived (the one accepted last and the one that conflicted with it),
        at most MAX_EVIDENCE_ITEMS, each only when its JSON (JCS) form is at
        most MAX_EVIDENCE_BYTES. The agent checks them: only a holder of its
        key can have signed a heartbeat it never signed. Empty otherwise.
    """

    ok: bool
    reasons: List[str] = field(default_factory=list)
    live_pass: Optional[Dict[str, Any]] = None
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    # With agent_frozen: the equivocation proof that froze the agent.
    equivocation: Optional[Dict[str, Any]] = None
    # In lineage report mode: what enforce mode would have refused.
    warnings: List[str] = field(default_factory=list)
    # With predecessor_mismatch or lineage_required: the chain head kept for
    # the agent, {"session": id, "opening": its signed opening or None}.
    lineage_head: Optional[Dict[str, Any]] = None


def _evidence_of(text: Any) -> Any:
    """A signed heartbeat kept as JSON text, read back (or the text)."""
    try:
        return json.loads(text) if isinstance(text, str) else text
    except ValueError:
        return text


#: The most sessions with a session key kept in mind for one agent.
MAX_JOB_SESSIONS_KEPT = 32

#: What a session keeps for its job passes, carried from heartbeat to heartbeat.
_JOB_STATE_KEYS = (
    "session_key",
    "session_mldsa_key",
    "job_ended",
    "job_frozen",
    "job_restart_commitment",
    "job_clean",
    "job_proved",
    "job_wait_for",
    "job_named_by",
    "job_succeeded",
    "job_contested",
)


@dataclass
class HeartbeatVitals:
    """
    Single-vitals implementation of the Heartbeat Protocol verifier side.

    For everyday use, `vouch.heartbeat.vitals.Vitals` wraps this class with
    the identity that signs the live passes (LivePasses):
    `Vitals(identity).check(heartbeat)` validates and signs in one call.

    Maintains per-(subject_did, session_id) canary chain state. On each
    heartbeat:

    1. Validates request shape (Specification §11.3 schema).
    2. Verifies the request's proof was made by `subject_did`
      (`require_signature`, on by default).
    3. Checks the request's `audience` names this vitals service
      (`require_audience` also refuses a request with none).
    4. Checks `issued_at` against the vitals service's clock (in quorum mode it
      may be at most 2 seconds ahead of it).
    5. Recomputes `actionMerkleRoot` from `actionLeafHashes`.
    6. Validates behavioral digest structure.
    7. Refuses a lapsed or broken session (a broken one with the heartbeats
      that broke it as evidence); answers a resend of the last accepted
      heartbeat once, with or without its audience (with a live pass dated
      from its first acceptance); validates that interval_index is strictly
      greater than the last accepted one, and breaks the chain for a
      heartbeat with other content for that interval or an older interval
      dated after it; lapses the session if more than
      `max_missed_intervals` were missed.
    8. Walks the canary chain via CanaryVerifier. After intervals this
      vitals service missed, the reveal it checks is the matching entry of
      `canaryEarlierReveals`. A reveal that fails on a fresh interval breaks
      the session until `reset_session`.
    9. On success, returns an unsigned LivePass VC carrying the
      configured initialTrust and decayLambda, issued at the vitals service's clock
      (in quorum mode, the shared live pass body described in the module
      docstring).

    Attributes:
      vitals_did: Vitals service's own DID, used as the LivePass issuer.
      initial_trust: initialTrust value embedded in the LivePass.
      decay_lambda: decayLambda value embedded in the LivePass.
      max_ttl_seconds: max_ttl_seconds in the LivePass.
      live_pass_valid_seconds: validity window of the issued live pass.
        SHOULD be slightly longer than the heartbeat interval.
      scope: Scope list embedded in the LivePass.
      store: Where session state is kept. The default MemoryHeartbeatStore
        forgets quiet sessions and caps how many are kept.
      require_signature: Refuse a request without a valid proof by its subject.
        Without it, anyone can also break a session's chain on purpose.
      require_audience: Refuse a request that does not name its vitals service.
        Off by default so older agents keep working; a request that names
        another vitals service is always refused.
      key_resolver: `did -> key` for agents whose keys are looked up (the
        Ed25519 key of a did:key is read from the DID). It may give both keys
        as {"ed25519": key, "mldsa": "u..."}, a DID document or an identity.
      agent_keys: The keys of agents you know: {DID: {"mldsa": "u..."}} (with
        "ed25519" too for a DID that is not a did:key), or a list of
        identities. A heartbeat has two signatures, and a did:key names only
        the Ed25519 key, so the agent's ML-DSA key is given here. The agent
        prints it with `vouch whoami --mldsa-key`.
      require_post_quantum: Refuse a heartbeat with one signature
        (`post_quantum_required`), or with two when the agent's ML-DSA key is
        not known (`mldsa_key_missing`). False checks the Ed25519 signature
        alone, for agents on an older version.
      require_action_leaf_hashes: Refuse a request that does not carry the
        leaf hashes its actionMerkleRoot was built from.
      interval_seconds: The expected heartbeat interval.
      max_missed_intervals: How many intervals may be missed before the
        session lapses.
      max_request_age_seconds / max_clock_skew_seconds: The issued_at window.
      max_tracked_epochs: The most agents whose highest authority epoch is
        kept. An agent's epoch is forgotten once it holds no session; past
        this cap the least recently updated one goes first.
      clock: The vitals service's clock (injectable for tests and simulations).
      quorum_members: Quorum mode: the DIDs of every vitals service in the quorum,
        this one included (2 to 16). Each vitals service given the same members
        and the same trust settings builds the same live pass body, so the
        copies they sign apart can be combined by
        `vouch.heartbeat.live_pass.verify_live_pass_quorum`. Give every member the
        same trusted authorities too.
      trusted_authorities: The authorities whose AuthorityState this
        vitals service takes, as {authority DID: key} (or a list of did:key
        DIDs). An authority signs its states with two keys, so give {"ed25519":
        key, "mldsa": "u..."} as its key, or its own identity. A heartbeat's state counts only when it verifies under the key
        of the DID it names as its issuer. Its digest, epoch, status and
        issuer then go into the live pass, whose validUntil is capped by the
        state's. Records of the highest epoch per (issuer, subject) are kept
        until `reset_authority` (`POST /reset`); once a state was seen for an
        agent, a heartbeat with none (or an expired one) is refused
        (`authority_state_missing`), and a held state that is not active
        refuses every live pass (`authority_status_not_active`).
      max_authority_state_seconds: The longest lifetime (validUntil minus
        validFrom) of a state this vitals service takes.
      require_post_quantum_authority_states: A state needs both proofs. False
        checks the Ed25519 proof alone, for an authority on an older version.
      is_revoked: Tells whether this server revoked a DID itself. What an
        authority it names signed is refused (`authority_revoked`), and what
        that authority said earlier does not count. It may raise
        `RevocationUnavailable` when it cannot tell.
      session_lineage: "off", "report" (default) or "enforce": the session
        lineage rules of `vouch.heartbeat.lineage`.
      lapse_requires_reset: Refuse a new session that follows a lapsed one
        until an operator resets the lapsed session (in enforce mode). A
        session then lapses by the clock alone: once it has been quiet for
        `max_missed_intervals` + 2 intervals, whether or not a late heartbeat
        came, and a
        heartbeat numbered past intervals that have not passed is refused
        (`interval_index_ahead_of_clock`). A session this vitals service holds no
        state for (forgotten, or lost in a restart) counts as lapsed once it
        could have, and is cleared by `reset_session` too. The lineage keeps
        every head it may still have to refuse a successor for; when they
        fill its room, a new agent that is not listed is refused
        (`too_many_sessions`) until an operator resets some or lists it.
      lineage: Where chain heads, freezes and authority records are kept (a
        `vouch.heartbeat.lineage.LineageRegistry`; `vouch vitals` keeps it in its
        data directory). Default: in memory.

    Example:
      ```python
      from vouch import AgentIdentity, HeartbeatSession, HeartbeatVitals
      from vouch.credential import sign_live_pass

      agent = AgentIdentity(persist=False)
      vitals_identity = AgentIdentity(persist=False)
      session = HeartbeatSession(subject_did=agent.did, signer=agent.signer)
      vitals = HeartbeatVitals(
          vitals_did=vitals_identity.did, interval_seconds=60, agent_keys=[agent]
      )
      result = vitals.validate(session.build_request().to_dict())
      live_pass = sign_live_pass(result.live_pass, vitals_identity.signer)
      print(result.ok, live_pass["type"][-1])  # True LivePass
      ```
    """

    vitals_did: str
    initial_trust: float = 1.0
    decay_lambda: float = 0.01
    max_ttl_seconds: int = 3600
    live_pass_valid_seconds: int = 120
    scope: List[str] = field(default_factory=lambda: ["agent_actions"])
    store: HeartbeatStoreInterface = field(default_factory=MemoryHeartbeatStore)
    require_signature: bool = True
    key_resolver: Optional[Callable[[str], Any]] = None
    require_action_leaf_hashes: bool = True
    interval_seconds: float = 60.0
    max_missed_intervals: int = 2
    max_request_age_seconds: int = 120
    max_clock_skew_seconds: int = 30
    require_audience: bool = False
    max_tracked_epochs: int = DEFAULT_MAX_SESSIONS
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(timezone.utc), repr=False)
    quorum_members: Optional[List[str]] = None
    trusted_authorities: Optional[Any] = None
    max_authority_state_seconds: int = DEFAULT_MAX_AUTHORITY_STATE_SECONDS
    is_revoked: Optional[Callable[[str], bool]] = field(default=None, repr=False)
    session_lineage: str = DEFAULT_LINEAGE_MODE
    lapse_requires_reset: bool = False
    lineage: Optional[LineageRegistry] = None
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _highest_epoch: "OrderedDict[str, int]" = field(
        default_factory=OrderedDict, init=False, repr=False
    )
    _trusted: Dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    # Set by vouch.heartbeat.vitals.Vitals: refuse a heartbeat whose subject
    # is this vitals service's own DID, or whose proof verifies under `_own_key`
    # (the raw Ed25519 public key of the identity that signs the passes).
    _refuse_own: bool = field(default=False, init=False, repr=False)
    _own_key: Optional[bytes] = field(default=None, init=False, repr=False)
    # The lineage registry this vitals service last asked to keep its heads.
    _kept_in: Any = field(default=None, init=False, repr=False)
    # When this vitals service started: a session it holds nothing for is given a
    # whole lapse time from then before it counts as lapsed.
    _started: Optional[datetime] = field(default=None, init=False, repr=False)
    # When the full-room warning was logged last.
    _room_warned: Optional[datetime] = field(default=None, init=False, repr=False)
    # Agents that get no job pass from now on: two holders of the key were
    # seen (two sessions naming one predecessor, or a session that beat on
    # after the session that followed it showed its secret). Give a
    # JobFreezes with a file to keep them across restarts.
    job_freezes: Optional[JobFreezes] = field(default=None, repr=False)
    require_post_quantum_authority_states: bool = True
    require_post_quantum: bool = True
    agent_keys: Optional[Any] = None
    _agent_keys: Dict[str, Any] = field(default_factory=dict, init=False, repr=False)
    _job_sessions: Optional[Dict[str, List[str]]] = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        from vouch.crypto.record_proofs import check_rule
        from vouch.status.authority import trusted_authority_pins

        try:
            self._trusted = trusted_authority_pins(self.trusted_authorities)
            check_rule(self.require_post_quantum_authority_states)
            check_rule(self.require_post_quantum)
            self._agent_keys = _known_agent_keys(self.agent_keys)
        except ValueError as e:
            raise HeartbeatError(str(e)) from None
        if self.session_lineage not in LINEAGE_MODES:
            raise HeartbeatError(f"session_lineage must be one of {', '.join(LINEAGE_MODES)}")
        if (
            not isinstance(self.max_authority_state_seconds, int)
            or isinstance(self.max_authority_state_seconds, bool)
            or self.max_authority_state_seconds < 1
        ):
            raise HeartbeatError("max_authority_state_seconds must be a positive whole number")
        if self.lineage is None:
            self.lineage = LineageRegistry()
        if self.quorum_members is not None:
            members = _audience_list(list(self.quorum_members))
            if members is None or len(set(members)) < 2:
                raise HeartbeatError(
                    f"quorum_members must name 2 to {MAX_AUDIENCE} vitals service DIDs"
                )
            if self.vitals_did not in members:
                raise HeartbeatError("quorum_members must include this vitals service's own DID")
            self.quorum_members = sorted(set(members))
        adopt = getattr(self.store, "adopt_defaults", None)
        if callable(adopt):
            adopt(idle_seconds=self.session_idle_seconds(), clock=lambda: self.clock())
        adopt_evict = getattr(self.store, "adopt_evict_seconds", None)
        if callable(adopt_evict):
            adopt_evict(self.session_evict_seconds())
        self._started = timefmt.require_aware(self.clock(), "clock()")
        self._fit_lineage()

    def _keeps_lapses(self) -> bool:
        """Whether a lapse holds until an operator's reset: then a session is
        judged by the clock, and one this vitals service knows nothing of counts
        as lapsed."""
        return self.lapse_requires_reset and self.session_lineage == LINEAGE_ENFORCE

    def _fit_lineage(self) -> None:
        """With `lapse_requires_reset` in enforce mode, have the lineage
        registry keep every head this vitals service could still have to refuse a
        successor for. A registry asked once keeps that rule, whatever other
        vitals services that share it ask. Run when the vitals service is made and
        before each heartbeat, so a setting or registry changed later is
        fitted too."""
        lineage = self.lineage
        if lineage is None or lineage is self._kept_in or not self._keeps_lapses():
            return
        self._kept_in = lineage
        lineage.keep_heads_of(self._keeps_head)

    def _keeps_head(self, did: str, head: Dict[str, Any]) -> bool:
        """The rule this vitals service gives its lineage registry: keep a head
        unless its session is still beating (or its chain broke, which never
        holds a successor back)."""
        return self._head_condition(did, head) not in (None, "broken")

    def _lapse_seconds(self) -> float:
        """How long a session may stay quiet before it lapses by the clock:
        more than `max_missed_intervals` intervals missed."""
        return (self.max_missed_intervals + 2) * float(self.interval_seconds)

    def _overdue(self, since: Any, now: datetime, lapse: Optional[float] = None) -> bool:
        """Whether a session last seen at `since` (ISO text) has lapsed by
        the clock (quiet for `lapse` seconds, a lapse time by default); a
        time that cannot be read counts as lapsed."""
        try:
            seen = _parse_iso(since)
        except (TypeError, ValueError):
            return True
        limit = self._lapse_seconds() if lapse is None else lapse
        return (now - seen).total_seconds() >= limit

    def _head_condition(self, did: str, head: Dict[str, Any]) -> Optional[str]:
        """The condition of `did`'s chain head when lapses hold until a reset:
        "lapsed", "broken", "superseded", or None for a session still beating.
        A session quiet past `_lapse_seconds()` has lapsed, whether or not its
        late heartbeat ever came. One this vitals service holds no state for (it
        was forgotten, or the vitals service restarted) counts as lapsed, unless
        it started too recently to have lapsed."""
        now = timefmt.require_aware(self.clock(), "clock()")
        session_id = head.get("session")
        state = self._load_state(did, session_id) if isinstance(session_id, str) else None
        if state:
            if state.get("lapsed"):
                return "lapsed"
            if state.get("canary_broken"):
                return "broken"
            if state.get("superseded"):
                return "superseded"
            return "lapsed" if self._overdue(state.get("last_seen_at"), now) else None
        # No state here: judge by when the lineage last saw it beating. One
        # that was still beating when this vitals service started gets a whole
        # lapse time from then; one that had lapsed by then stays lapsed.
        last = head.get("seen") or head.get("at")
        started = self._started or now
        if last is None:
            # Written before lapses were held, so no time was recorded: count
            # it as seen when this vitals service started. Turning the setting on
            # then does not stop agents that are still beating.
            since = started
        elif self._overdue(last, started, self._restart_lapse_seconds()):
            # The record may be up to an interval behind the last heartbeat.
            return "lapsed"
        else:
            since = max(_parse_iso(last), started)
        return "lapsed" if (now - since).total_seconds() >= self._lapse_seconds() else None

    def _listed(self, did: str) -> bool:
        """Whether `did` is one of the operator's listed agents (named to the
        lineage registry or to the session store)."""
        lineage = self.lineage
        if lineage is not None and lineage.lists(did):
            return True
        return did in getattr(self.store, "_exempt", ())

    def _touch_seconds(self) -> float:
        """How old the lineage's record of a head's last heartbeat may get
        before an accepted heartbeat writes it again: one interval. So the
        journal gets at most one such line per agent per interval, and a
        restart allows exactly that much (`_restart_lapse_seconds`)."""
        return float(self.interval_seconds)

    def _restart_lapse_seconds(self) -> float:
        """How long before this vitals service started a head's recorded last
        heartbeat may be for its session to count as still beating: a lapse
        time, plus the interval the record may be behind the last heartbeat."""
        return self._lapse_seconds() + self._touch_seconds()

    def _touch_due(self, did: str, session_id: str, now: datetime) -> bool:
        """Whether this heartbeat should be written down as the head's last
        (`_touch_head`): it is the head's session and the record is at least
        an interval old."""
        assert self.lineage is not None
        head = self.lineage.head(did)
        if head is None or head.get("session") != session_id:
            return False
        last = head.get("seen") or head.get("at")
        try:
            age = (now - _parse_iso(last)).total_seconds()
        except (TypeError, ValueError):
            return True
        return age >= self._touch_seconds()

    def _touch_head(self, did: str, session_id: str, now: datetime) -> None:
        """Write down in the lineage when the agent's head session last beat.
        Called with no vitals lock held: the journal line is synced to disk
        before the answer, outside every lock."""
        assert self.lineage is not None
        self.lineage.touch_head(did, session_id, _seen_iso(now))

    def _room_full(self, now: datetime) -> HeartbeatValidationResult:
        """Refuse a new unlisted agent while the lineage's room is full of
        sessions waiting for a reset, and say so in the log now and then."""
        last = self._room_warned
        if last is None or (now - last).total_seconds() >= self._lapse_seconds():
            self._room_warned = now
            _log().warning(
                "new agents that are not listed are turned away: the room for them is full of "
                "lapsed sessions waiting for a reset. Reset them all with POST /reset "
                '{"unlisted_lapsed": true}, or list the agents you trust in '
                "heartbeat.vitalsService.agents"
            )
        return HeartbeatValidationResult(ok=False, reasons=["too_many_sessions"])

    def session_idle_seconds(self) -> float:
        """How long a quiet session must be kept: past its lapse, past its
        live_pass, and past the moment any heartbeat that could be replayed
        into it is too old to be accepted."""
        interval = max(float(self.interval_seconds), 1.0)
        return max(
            max(SESSION_IDLE_INTERVALS, self.max_missed_intervals + 3) * interval,
            self.max_request_age_seconds + self.max_clock_skew_seconds + interval,
            float(self.live_pass_valid_seconds),
        )

    def session_evict_seconds(self) -> float:
        """How long a live session must have been quiet before a new session
        may take its place in a full store: by then its next heartbeat would
        lapse it, and no heartbeat that could be replayed into it is young
        enough to be accepted."""
        interval = max(float(self.interval_seconds), 1.0)
        return max(
            (self.max_missed_intervals + 2) * interval,
            self.max_request_age_seconds + self.max_clock_skew_seconds + interval,
        )

    def _session_key(self, subject_did: str, session_id: str) -> str:
        return session_key(subject_did, session_id)

    def _legacy_key(self, subject_did: str, session_id: str) -> Optional[str]:
        legacy = _legacy_session_key(subject_did, session_id)
        if legacy is None or legacy == self._session_key(subject_did, session_id):
            return None
        return legacy

    def _load_state(self, subject_did: str, session_id: str) -> Optional[Dict[str, Any]]:
        """The stored state of one session. State an older version kept under
        a "did::session_id" key is read when that key is unambiguous, and moved
        to the current key (written there first, so a latch is never lost)."""
        key = self._session_key(subject_did, session_id)
        state = self.store.get(key)
        if state is not None:
            return state
        legacy = self._legacy_key(subject_did, session_id)
        if legacy is None:
            return None
        old = self.store.get(legacy)
        if old is None:
            return None
        self.store.put(key, old)
        self.store.delete(legacy)
        return old

    def highest_authority_epoch(self, subject_did: str) -> Optional[int]:
        """
        Return the highest authority epoch this vitals service verified for the
        agent `subject_did` (from AuthorityState credentials of its trusted
        authorities, any issuer), or None if it verified none. An epoch an
        agent reports on its own is never counted.
        """
        assert self.lineage is not None
        return max((r["epoch"] for r in self._authority_records(subject_did)), default=None)

    def _authority_records(self, subject_did: str) -> List[Dict[str, Any]]:
        """What each authority said of the agent, without the revoked ones."""
        assert self.lineage is not None
        return [
            record
            for record in self.lineage.authority_records_of(subject_did)
            if self.is_revoked is None or not self.is_revoked(record["issuer"])
        ]

    def push_authority_state(self, state: Any) -> Tuple[bool, str]:
        """Take a newer AuthorityState from anyone (`POST /authority-state`):
        it must verify under a trusted authority's key and stay within
        `max_authority_state_seconds`. A state that is not active then
        refuses the agent's live passes until a newer active one arrives.
        Returns (kept, reason)."""
        reason, record = self._verified_authority(state, None, self.clock(), pushed=True)
        if reason is not None:
            return False, reason
        assert self.lineage is not None and record is not None
        held = self.lineage.authority_record(record["issuer"], record["subject"])
        if held is not None and held["epoch"] > record["epoch"]:
            return False, "authority_state_stale"
        if held is not None and held["epoch"] == record["epoch"]:
            # The same epoch replaces the held record only when it was issued
            # later; a replay of an older or the same state is stale.
            held_from = _held_valid_from(held)
            if held_from is None or record["valid_from"] <= held_from:
                return False, "authority_state_stale"
        self.lineage.put_authority(record["issuer"], record["subject"], _stored_record(record))
        return True, "kept"

    def reset_authority(self, subject_did: str, issuer: Optional[str] = None) -> int:
        """The operator's reset of the authority records kept for an agent
        (all issuers, or one). Returns how many were dropped."""
        assert self.lineage is not None
        dropped = self.lineage.reset_authority(subject_did, issuer)
        _log().warning(
            "authority records reset by the operator: subject=%s issuer=%s dropped=%d",
            subject_did,
            issuer or "*",
            dropped,
        )
        return dropped

    def rotate_agent_key(self, subject_did: str, new_key: Any) -> bool:
        """The operator's reset after an agent rotated its key: openings
        signed with `new_key` start a new lineage; a frozen key stays frozen.
        Returns True when the agent was frozen.

        Raises:
          HeartbeatError: `new_key` is not an Ed25519 public key.
        """
        from vouch.heartbeat.lineage import key_fingerprint
        from vouch.verifier import _coerce_any_public_key

        resolved = _coerce_any_public_key(new_key)
        mk = key_fingerprint(resolved) if resolved is not None else None
        if mk is None:
            raise HeartbeatError("new_key must be an Ed25519 public key")
        assert self.lineage is not None
        return self.lineage.rotate_key(subject_did, mk)

    def _verified_authority(
        self, state: Any, subject_did: Optional[str], now: datetime, *, pushed: bool = False
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Check an AuthorityState: (refusal reason, record). The record holds
        digest, epoch, status, issuer, subject and valid_until."""
        from vouch.status.authority import (
            AUTHORITY_ISSUER_UNTRUSTED,
            AUTHORITY_STATE_MISSING,
            AuthorityStateError,
            _checked_state,
            authority_state_digest,
        )

        if not isinstance(state, dict) or not _fits(state, 2 * MAX_AUTHORITY_STATE_BYTES):
            return "authority_state_invalid", None
        try:
            digest = authority_state_digest(state)
            if len(jcs.canonicalize(state)) > MAX_AUTHORITY_STATE_BYTES:
                return "authority_state_too_large", None
        except (AuthorityStateError, ValueError, TypeError, RecursionError):
            return "authority_state_invalid", None
        issuer = state.get("issuer")
        issuer = issuer[0] if isinstance(issuer, list) and issuer else issuer
        if not isinstance(issuer, str) or issuer not in self._trusted:
            return AUTHORITY_ISSUER_UNTRUSTED, None
        if self.is_revoked is not None and self.is_revoked(issuer):
            return "authority_revoked", None
        keys = self._trusted[issuer]
        ok, passport = _checked_state(
            state,
            trusted_authorities={issuer: keys},
            require_post_quantum=self.require_post_quantum_authority_states,
            at_time=now,
            clock_skew_seconds=min(self.max_clock_skew_seconds, 120),
            option="require_post_quantum_authority_states=False "
            "(vouch vitals --no-require-post-quantum-states)",
        )
        if not ok or passport is None:
            valid_until = state.get("validUntil")
            try:
                expired = isinstance(valid_until, str) and _parse_iso(valid_until) < now
            except (TypeError, ValueError):
                expired = False
            return (AUTHORITY_STATE_MISSING if expired else "authority_state_invalid"), None
        if subject_did is not None and passport.subject_did != subject_did:
            return "authority_state_subject_mismatch", None
        lifetime = (passport.valid_until - passport.valid_from).total_seconds()
        if lifetime > self.max_authority_state_seconds:
            return "authority_state_lifetime_too_long", None
        return None, {
            "digest": digest,
            "epoch": passport.authority_epoch,
            "status": passport.status,
            "issuer": passport.issuer_did,
            "subject": passport.subject_did,
            "valid_from": passport.valid_from,
            "valid_until": passport.valid_until,
            "state": jcs.canonicalize(state).decode("utf-8"),
        }

    def _authority_check(
        self, req: HeartbeatRequest, now: datetime
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Authority state by reference for one heartbeat: (refusal reason,
        the verified record for the live pass, or None when there is none)."""
        from vouch.status.authority import (
            AUTHORITY_STATE_DIGEST_MISMATCH,
            AUTHORITY_STATE_MISSING,
            authority_state_digest,
            parse_authority_state_text,
        )

        assert self.lineage is not None
        held = self._authority_records(req.subject_did)
        state = req.authority_state
        if state is None and req.authority_state_digest is not None:
            # A state pushed earlier (POST /authority-state) with this digest.
            for record in held:
                if record.get("digest") == req.authority_state_digest and record.get("state"):
                    state = parse_authority_state_text(record["state"])
                    break
        if state is None:
            if req.authority_state_digest is not None or held:
                return AUTHORITY_STATE_MISSING, None
            return None, None
        if req.authority_state_digest is None:
            return AUTHORITY_STATE_DIGEST_MISMATCH, None
        try:
            if authority_state_digest(state) != req.authority_state_digest:
                return AUTHORITY_STATE_DIGEST_MISMATCH, None
        except Exception:  # noqa: BLE001 - a state with no digest matches nothing
            return AUTHORITY_STATE_DIGEST_MISMATCH, None
        reason, record = self._verified_authority(state, req.subject_did, now)
        if reason is not None:
            return reason, None
        assert record is not None
        mine = self.lineage.authority_record(record["issuer"], req.subject_did)
        if mine is not None and mine["epoch"] > record["epoch"]:
            return "authority_state_stale", None
        for other in held:
            # A held state that is not active, and not replaced by this one.
            replaced = other["issuer"] == record["issuer"] and other["epoch"] <= record["epoch"]
            if other.get("status") != "active" and not replaced:
                return "authority_status_not_active", None
        if record["status"] != "active":
            return "authority_status_not_active", None
        if req.authority_epoch is not None and req.authority_epoch != record["epoch"]:
            return "authority_epoch_mismatch", None
        return None, record

    def validate(self, request: Dict[str, Any]) -> HeartbeatValidationResult:
        """Validate a heartbeat request dict and emit a (possibly empty) result.

        With vouch.telemetry on, each call is one ``vouch.heartbeat`` span:
        the decision with its first fixed reason, the interval, agent and
        session only for an accepted heartbeat, and a
        ``vouch.heartbeat.equivocation`` or ``vouch.live_pass.issued`` event
        when one happened."""
        from vouch import telemetry

        if not telemetry.enabled():
            return self._validate_once(request)
        body = request if isinstance(request, dict) else {}
        start = {telemetry.ATTR_VITALS: self.vitals_did}
        with telemetry.operation("vouch.heartbeat", "heartbeat", **start) as op:
            result = self._validate_once(request)
            op.decision(result.ok, result.reasons[0] if result.reasons else None)
            # A refused heartbeat's interval, agent and session are only what
            # it claims, so they stay off the span.
            if result.ok:
                interval = body.get("interval_index")
                if isinstance(interval, int) and not isinstance(interval, bool):
                    op.set(telemetry.ATTR_INTERVAL, interval)
                for attr, name, stand_in in (
                    (telemetry.ATTR_DID, "subject_did", "<did>"),
                    (telemetry.ATTR_SESSION_ID, "session_id", "<session>"),
                ):
                    if isinstance(body.get(name), str):
                        op.set(attr, telemetry.showable_text(body[name], stand_in))
            if result.equivocation is not None:
                op.event(telemetry.EVENT_EQUIVOCATION)
            if result.live_pass is not None:
                op.event(telemetry.EVENT_LIVE_PASS_ISSUED)
            return result

    def _validate_once(self, request: Dict[str, Any]) -> HeartbeatValidationResult:
        try:
            with self._lock:
                self._fit_lineage()
            return self._validate(request)
        except SessionLimitError as exc:
            return HeartbeatValidationResult(ok=False, reasons=[str(exc)])
        finally:
            # A freeze this heartbeat made is on disk before its answer goes.
            if self.job_freezes is not None:
                self.job_freezes.flush()
            self._forget_epochs()

    def _validate(self, request: Dict[str, Any]) -> HeartbeatValidationResult:
        reasons: List[str] = []
        try:
            req = HeartbeatRequest.from_dict(request)
            content = req.content_digest()
            # The same, without who it is meant for: a resend signed again
            # without its audience is the same heartbeat (audience is checked
            # on its own below).
            chain_content = req.content_digest(include_audience=False)
        except _CanaryShapeError as exc:
            return HeartbeatValidationResult(ok=False, reasons=[f"canary_chain_error:{exc}"])
        except HeartbeatError as exc:
            return HeartbeatValidationResult(ok=False, reasons=[f"schema_invalid:{exc}"])
        except (ValueError, TypeError, RecursionError):
            return HeartbeatValidationResult(
                ok=False, reasons=["schema_invalid:the request cannot be canonicalized"]
            )
        misplaced = _first_heartbeat_problem(req)
        if misplaced is not None:
            return HeartbeatValidationResult(ok=False, reasons=[f"schema_invalid:{misplaced}"])

        agent_key: Any = None
        if self.require_signature:
            sig_reason, agent_key = self._signature_key(request, req.subject_did)
            if sig_reason is not None:
                return HeartbeatValidationResult(ok=False, reasons=[sig_reason])
        if self._refuse_own and self._is_own(req.subject_did, agent_key):
            # A Vitals service never gives a live pass to itself (by its DID or its key).
            return HeartbeatValidationResult(ok=False, reasons=[SUBJECT_IS_VITALS])

        if req.audience is None:
            if self.require_audience:
                return HeartbeatValidationResult(ok=False, reasons=["audience_missing"])
        elif self.vitals_did not in (_audience_list(req.audience) or []):
            return HeartbeatValidationResult(ok=False, reasons=["audience_mismatch"])

        now = timefmt.require_aware(self.clock(), "clock()")
        age = (now - req.issued_at).total_seconds()
        age_limit = self.max_request_age_seconds
        future_limit = self.max_clock_skew_seconds
        if self.quorum_members is not None:
            # The heartbeat's issued_at becomes the live pass's validFrom here,
            # so the agent may not date it ahead of the vitals service's clock,
            # nor far behind it (a resend carries a fresh time).
            age_limit = min(age_limit, QUORUM_MAX_REQUEST_AGE_SECONDS)
            future_limit = min(future_limit, QUORUM_MAX_CLOCK_SKEW_SECONDS)
        if age > age_limit:
            return HeartbeatValidationResult(ok=False, reasons=["issued_at_too_old"])
        if -age > future_limit:
            return HeartbeatValidationResult(ok=False, reasons=["issued_at_in_future"])

        merkle_reason = self._check_action_root(req)
        if merkle_reason is not None:
            return HeartbeatValidationResult(ok=False, reasons=[merkle_reason])

        try:
            validate_behavioral_digest(req.behavioral_digest)
        except BehavioralAttestationError as exc:
            reasons.append(f"behavioral_digest_invalid:{_shown(str(exc), 120)}")

        key = self._session_key(req.subject_did, req.session_id)
        live_pass_time = now
        touch: Optional[Tuple[str, str, datetime]] = None

        with self._lock:
            assert self.lineage is not None
            mode = self.session_lineage
            key_mk = key_fingerprint(agent_key) if agent_key is not None else None
            warnings: List[str] = []
            if mode != LINEAGE_OFF and key_mk is not None:
                frozen = self.lineage.frozen(req.subject_did, key_mk)
                if frozen is not None:
                    if mode == LINEAGE_ENFORCE:
                        return HeartbeatValidationResult(
                            ok=False, reasons=[REASON_AGENT_FROZEN], equivocation=frozen
                        )
                    warnings.append(REASON_AGENT_FROZEN)
            loaded = self._load_state(req.subject_did, req.session_id)
            state = loaded or {
                "last_commitment": None,
                "expecting_reveal": False,
                "last_interval": None,
                "last_seen_at": None,
                "lapsed": False,
            }
            if state.get("lapsed"):
                return HeartbeatValidationResult(ok=False, reasons=["session_lapsed"])
            if state.get("canary_broken"):
                return HeartbeatValidationResult(
                    ok=False, reasons=[CHAIN_BROKEN_REASON], evidence=_read_evidence(state)
                )
            if state.get("superseded"):
                return HeartbeatValidationResult(ok=False, reasons=[REASON_SESSION_SUPERSEDED])

            authority_reason, authority = self._authority_check(req, now)
            if authority_reason is not None:
                return HeartbeatValidationResult(ok=False, reasons=[authority_reason])

            decision = None
            keeps = mode == LINEAGE_ENFORCE and self._keeps_lapses()
            if keeps and loaded is None:
                head = self.lineage.head(req.subject_did)
                if head is None:
                    if not self._listed(req.subject_did) and not self.lineage.room_for(
                        req.subject_did,
                        strip_sidecars(request) if req.predecessor is not None else None,
                    ):
                        # Every head kept may still have to refuse a
                        # successor: no room for one more agent that is not
                        # listed until an operator resets some. A listed
                        # agent is never turned away here.
                        return self._room_full(now)
                elif head["session"] == req.session_id and (
                    self._head_condition(req.subject_did, head) == "lapsed"
                ):
                    # This vitals service holds nothing for the agent's current
                    # session (it was forgotten, or the vitals service restarted)
                    # and it is old enough to have lapsed.
                    return HeartbeatValidationResult(ok=False, reasons=["session_lapsed"])
            if mode != LINEAGE_OFF and loaded is None:
                decision = self.lineage.decide(
                    did=req.subject_did,
                    key=key_mk,
                    session_id=req.session_id,
                    opening=strip_sidecars(request) if req.predecessor is not None else None,
                    predecessor=req.predecessor,
                    links=req.lineage,
                    mldsa_key=self.keys_of(req.subject_did)[1] if req.lineage else None,
                    require_post_quantum=self.require_post_quantum,
                    head_state=(
                        (lambda sid: self._head_state_by_clock(req.subject_did, sid))
                        if keeps
                        else (lambda sid: self._session_condition(req.subject_did, sid))
                    ),
                    lapse_requires_reset=self.lapse_requires_reset,
                )
                if decision.proof is not None:
                    if mode == LINEAGE_ENFORCE:
                        self.lineage.freeze(req.subject_did, key_mk, decision.proof)
                        return HeartbeatValidationResult(
                            ok=False, reasons=[REASON_AGENT_FROZEN], equivocation=decision.proof
                        )
                    # Report mode: say what enforce mode would do, and keep
                    # nothing (an agent restarted without its lineage file
                    # looks the same, and must not be frozen later for it).
                    # It gets no job pass, though: those need a clean line.
                    warnings.append(REASON_AGENT_FROZEN)
                    self._freeze_job_passes(
                        req.subject_did,
                        {"kind": "two_sessions_follow_one", "equivocation": decision.proof},
                    )
                    decision = LineageDecision(new_head=(req.session_id, None))
                elif not decision.accept:
                    self._freeze_if_another_is_live(req, request, decision, now)
                    if mode == LINEAGE_ENFORCE:
                        return HeartbeatValidationResult(
                            ok=False, reasons=[str(decision.reason)], lineage_head=decision.head
                        )
                    warnings.append(str(decision.reason))
                    # Report mode: keep following the agent's sessions.
                    decision = dataclasses.replace(
                        decision,
                        accept=True,
                        superseded=None,
                        new_head=decision.new_head or (req.session_id, None),
                    )
                elif mode != LINEAGE_ENFORCE:
                    decision = dataclasses.replace(decision, superseded=None)

            last_interval = state.get("last_interval")
            accepted_chain = state.get("last_chain_digest")
            if isinstance(accepted_chain, str):
                same_heartbeat = accepted_chain == chain_content
            else:
                # State written by an older version: only the full digest.
                same_heartbeat = state.get("last_request_digest") == content
            # A resend is answered once: it must be dated after every copy of
            # this heartbeat answered so far, so an exact copy is a replay.
            answered = state.get("answered_issued_at") or state.get("last_issued_at")
            resend = (
                not reasons
                and last_interval is not None
                and req.interval_index == last_interval
                and same_heartbeat
                and bool(state.get("last_seen_at"))
                and _sent_later(req.issued_at, answered)
            )
            if not resend and last_interval is not None and req.interval_index <= last_interval:
                if (
                    req.interval_index == last_interval
                    and isinstance(accepted_chain, str)
                    and not same_heartbeat
                ):
                    # A second heartbeat with other content for the interval
                    # accepted last (a resend has the same content, at most
                    # without its audience): two canary chains are being
                    # sent in this session. A copy of the accepted heartbeat
                    # never gets here.
                    return self._break_chain(key, state, request)
                if req.interval_index < last_interval and _sent_later(
                    req.issued_at, state.get("last_issued_at")
                ):
                    # A heartbeat for an older interval, dated after the
                    # newest one accepted. The agent never dates a heartbeat
                    # before one it sent, and only a holder of its key can
                    # date one, so a second copy of the key is sending
                    # heartbeats in this session (one that is behind, such
                    # as a restored snapshot). A replay of a genuine older
                    # heartbeat is dated earlier and never gets here.
                    return self._break_chain(key, state, request)
                # An older heartbeat, or a copy of one: refused as out of
                # order, and that is all it is told. Its canary is not
                # checked, so its refusal never names a broken chain.
                reasons.append(f"stale_interval_index:{req.interval_index}<= last={last_interval}")
                return HeartbeatValidationResult(ok=False, reasons=reasons)

            missed = self._missed_intervals(state, req.interval_index, now)
            if not reasons and missed > self.max_missed_intervals:
                if keeps and not self._overdue(state.get("last_seen_at"), now):
                    # A lapse holds until a reset, so it rests on the clock
                    # alone: a heartbeat numbered past intervals that have
                    # not passed yet is refused, and the session goes on.
                    return HeartbeatValidationResult(
                        ok=False, reasons=[f"interval_index_ahead_of_clock:{req.interval_index}"]
                    )
                state["lapsed"] = True
                self.store.put(key, state)
                return HeartbeatValidationResult(
                    ok=False,
                    reasons=[f"missed_heartbeats:{missed}>{self.max_missed_intervals}"],
                )

            accepted_issued_at = req.issued_at
            live_pass_digest = content
            if resend:
                # The agent resent the heartbeat accepted last (its answer was
                # lost), perhaps signed again without its audience. Answer
                # again, with a live pass dated from the first acceptance (and,
                # in quorum mode, the same live pass id), so a resend never
                # stretches the session, and remember this copy so it is
                # answered only once.
                live_pass_time = _parse_iso(state["last_seen_at"])
                if isinstance(state.get("last_issued_at"), str):
                    accepted_issued_at = _parse_iso(state["last_issued_at"])
                if isinstance(state.get("last_request_digest"), str):
                    live_pass_digest = state["last_request_digest"]
                state["answered_issued_at"] = _iso(req.issued_at)
                self.store.put(key, state)
            else:
                verifier = CanaryVerifier()
                verifier._last_commitment = state.get("last_commitment")  # noqa: SLF001
                verifier._expecting_reveal = bool(state.get("expecting_reveal"))  # noqa: SLF001
                opening = req.canary_reveal
                skipped = 0
                if last_interval is not None and state.get("expecting_reveal"):
                    skipped = req.interval_index - last_interval - 1
                if skipped > 0:
                    # This vitals service missed `skipped` heartbeats (counted as
                    # missed above, within max_missed_intervals). The secret
                    # it saw committed last was revealed by one of them, and
                    # the heartbeat carries it in canaryEarlierReveals, oldest
                    # first. A heartbeat with no reveal at all breaks the
                    # chain.
                    earlier = req.canary_earlier_reveals or []
                    opening = None
                    if req.canary_reveal is not None and len(earlier) < skipped:
                        # It carries fewer earlier reveals than the heartbeats
                        # missed here, so the chain cannot be checked: the
                        # session lapses, as for too many missed heartbeats
                        # (the agent sends fewer earlier reveals than this
                        # vitals service's max_missed_intervals).
                        reasons.append("missed_heartbeats_unverifiable")
                        if keeps:
                            # A lapse that holds until a reset rests on the
                            # clock alone: refuse this one, and keep the
                            # session as it was.
                            return HeartbeatValidationResult(ok=False, reasons=reasons)
                        state["lapsed"] = True
                        self.store.put(key, state)
                        return HeartbeatValidationResult(ok=False, reasons=reasons)
                    if req.canary_reveal is not None:
                        opening = earlier[len(earlier) - skipped]
                try:
                    chain_ok = verifier.observe(req.canary_commitment, opening)
                except CanaryChainError as exc:
                    reasons.append(f"canary_chain_error:{_shown(str(exc), 120)}")
                    chain_ok = False
                if not chain_ok:
                    reasons.append(CHAIN_BROKEN_REASON)
                    if state.get("expecting_reveal"):
                        # A signed heartbeat for a new interval that does not
                        # open the last commitment: the chain is broken for
                        # good. A replayed older heartbeat never gets here.
                        broken = self._break_chain(key, state, request)
                        return dataclasses.replace(broken, reasons=reasons)

                if reasons:
                    return HeartbeatValidationResult(ok=False, reasons=reasons)

                new_state = {
                    "last_commitment": verifier._last_commitment,  # noqa: SLF001
                    "expecting_reveal": verifier._expecting_reveal,  # noqa: SLF001
                    "last_interval": req.interval_index,
                    "last_seen_at": _seen_iso(now),
                    "lapsed": False,
                    "canary_broken": False,
                    "last_request_digest": content,
                    "last_chain_digest": chain_content,
                    "last_issued_at": _iso(req.issued_at),
                    "answered_issued_at": _iso(req.issued_at),
                    "last_heartbeat": _evidence_text(request),
                }
                if new_state["last_heartbeat"] is None:
                    # Too long to keep: its size is said if the chain breaks.
                    new_state["last_heartbeat_bytes"] = _long_bytes(request)
                new_state.update(
                    self._job_state(
                        req, state, loaded is None, mode == LINEAGE_OFF, warnings, request, now
                    )
                )
                self.store.put(key, new_state)
                if decision is not None:
                    self._apply_lineage(
                        req.subject_did, key_mk, decision, _seen_iso(now) if keeps else None
                    )
                    # Said last: a long opening is no reason to doubt the session.
                    size = long_opening(decision)
                    if size is not None:
                        warnings.append(f"opening_too_long:{size}")
                if keeps and self._touch_due(req.subject_did, req.session_id, now):
                    # Also the first heartbeat after a restart, which this
                    # vitals service takes up again with no change of head.
                    # Written once the vitals lock is let go.
                    touch = (req.subject_did, req.session_id, now)
            if authority is not None:
                self.lineage.put_authority(
                    authority["issuer"], req.subject_did, _stored_record(authority)
                )

            # An epoch the agent reports on its own (`authorityEpoch`) is
            # never recorded and never put in a live pass.

        if touch is not None:
            # Synced to disk before the answer, with no vitals lock held.
            self._touch_head(*touch)
        live_pass_authority = (
            {k: authority[k] for k in ("digest", "epoch", "status", "issuer", "valid_until")}
            if authority is not None
            else None
        )
        if self.quorum_members is not None:
            # Quorum mode: every member builds this same body on its own, so
            # nothing here may depend on this vitals service's clock or randomness.
            members = list(self.quorum_members)
            live_pass = build_live_pass(
                subject_did=req.subject_did,
                vitals_dids=members,
                decay_lambda=self.decay_lambda,
                initial_trust=self.initial_trust,
                max_ttl_seconds=self.max_ttl_seconds,
                scope=sorted(set(self.scope)),
                valid_seconds=self.live_pass_valid_seconds,
                issued_at=accepted_issued_at,
                live_pass_id=quorum_live_pass_id(live_pass_digest, members),
                authority=live_pass_authority,
                session_id=req.session_id,
            )
            return HeartbeatValidationResult(ok=True, live_pass=live_pass, warnings=warnings)

        live_pass = build_live_pass(
            subject_did=req.subject_did,
            vitals_dids=[self.vitals_did],
            decay_lambda=self.decay_lambda,
            initial_trust=self.initial_trust,
            max_ttl_seconds=self.max_ttl_seconds,
            scope=list(self.scope),
            valid_seconds=self.live_pass_valid_seconds,
            issued_at=live_pass_time,
            authority=live_pass_authority,
            session_id=req.session_id,
        )

        return HeartbeatValidationResult(ok=True, live_pass=live_pass, warnings=warnings)

    def _job_state(
        self,
        req: HeartbeatRequest,
        state: Dict[str, Any],
        opening: bool,
        lineage_off: bool,
        warnings: List[str],
        request: Dict[str, Any],
        now: datetime,
    ) -> Dict[str, Any]:
        """What a session keeps for its job passes (see `job_session`).

        Its session key comes from its signed opening alone. A session whose
        opening had a lineage warning never gets a job pass. A session that
        follows one still live gets them only once that one is gone, unless
        its opening shows the secret the one before it committed to last
        (an agent that stopped and started again holds it; a copy of the key
        does not). Called under the lock."""
        did = req.subject_did
        if not opening:
            kept = {k: state[k] for k in _JOB_STATE_KEYS if k in state}
            if kept.get("job_ended"):
                # It beats on after its signed last heartbeat: two holders.
                self._freeze_job_passes(did, {"kind": "beat_after_end", "beatAfter": req.to_dict()})
            if req.session_end:
                kept["job_ended"] = True
            handed = kept.get("job_succeeded")
            # Its signed last heartbeat after it handed over is the same
            # holder ending it: only that holder has the canary secret.
            if handed and not req.session_end:
                # It beats on after the session that followed it showed its
                # secret: two holders of the key.
                self._freeze_job_passes(
                    did,
                    {
                        "kind": "beat_after_handover",
                        "handedOverBy": _evidence_of(handed),
                        "beatAfter": req.to_dict(),
                    },
                )
            named = kept.get("job_named_by")
            if isinstance(named, str):
                # It beats on after another session named it as the one
                # before: that one never gets a job pass.
                other = self._load_state(did, named)
                if other is not None and not other.get("job_contested"):
                    other["job_contested"] = True
                    self.store.put(self._session_key(did, named), other)
            return kept
        if req.session_key is None:
            return {}
        before = req.predecessor.get("session") if isinstance(req.predecessor, dict) else None
        others_live = self._freeze_if_two_live(req, before, request, now)
        # A new session that names none while the agent's last one is gone
        # (ended, handed over or lapsed): an agent started again in a new
        # process. Nothing tells it from a copy then, as before the agent's
        # first session; a copy that runs beside it later freezes both.
        fresh_start = bool(warnings) and set(warnings) <= {
            REASON_LINEAGE_REQUIRED,
            REASON_PREDECESSOR_MISMATCH,
        }
        fresh_start = fresh_start and before is None and not others_live
        out: Dict[str, Any] = {}
        if self._job_frozen_locked(did):
            out["job_frozen"] = self._job_freezes().current(did) or True
        ended = self._recently_ended(did, now) if fresh_start else None
        if ended is not None:
            out["job_wait_for"] = ended
        out.update(
            {
                "session_key": req.session_key,
                "session_mldsa_key": req.session_mldsa_key,
                "job_restart_commitment": req.restart_commitment,
                "job_clean": (
                    not lineage_off
                    and (not warnings or fresh_start)
                    and isinstance(req.restart_commitment, str)
                ),
            }
        )
        if isinstance(before, str) and out["job_clean"]:
            prior = self._load_state(did, before)
            if prior is not None:
                # The restart secret its opening committed to: no heartbeat
                # ever reveals it, so no one on the path has seen it.
                commitment = prior.get("job_restart_commitment")
                shown = req.predecessor_reveal
                try:
                    proved = (
                        isinstance(shown, str)
                        and isinstance(commitment, str)
                        and verify_reveal(shown, commitment)
                    )
                except CanaryChainError:
                    proved = False
                if shown is not None and not proved:
                    # A secret that is not the one: not the holder.
                    out["job_clean"] = False
                elif proved:
                    out["job_proved"] = True
                    prior["job_succeeded"] = json.dumps(req.to_dict(), sort_keys=True)
                else:
                    out["job_wait_for"] = before
                    prior["job_named_by"] = req.session_id
                self.store.put(self._session_key(did, before), prior)
        return out

    def _job_sessions_of(self, did: str) -> List[str]:
        """The sessions of ``did`` that opened with a session key, newest
        last. Read from the store once after a start, then kept."""
        if self._job_sessions is None:
            found: Dict[str, List[str]] = {}
            for key in self.store.known_sessions():
                try:
                    agent, sid = json.loads(key)
                except (TypeError, ValueError):
                    continue
                held = self.store.get(key)
                if isinstance(held, dict) and isinstance(held.get("session_key"), str):
                    found.setdefault(str(agent), []).append(str(sid))
            self._job_sessions = found
        return self._job_sessions.setdefault(did, [])

    def _is_live(self, did: str, session_id: str, now: datetime) -> bool:
        """Whether a session still beats, for telling two holders apart: a
        session that handed over (its successor showed its restart secret)
        or that ended with a signed last heartbeat is not live."""
        state = self._load_state(did, session_id)
        if not state or state.get("job_succeeded") or state.get("job_ended"):
            return False
        if state.get("canary_broken"):
            # Broken by a second chain: evidence of two holders, never gone.
            return True
        return self._session_condition(did, session_id) is None and not self._overdue(
            state.get("last_seen_at"), now
        )

    def _recently_ended(self, did: str, now: datetime) -> Optional[str]:
        """A session of ``did`` that sent its last heartbeat so recently its
        live pass may still be good, or None. A new session that names none
        waits for it: a copy that relayed the agent's own secret into a last
        heartbeat is shown up when the agent's next heartbeat comes."""
        for sid in reversed(self._job_sessions_of(did)):
            state = self._load_state(did, sid)
            seen = state.get("last_seen_at") if state else None
            if not state or not state.get("job_ended") or not isinstance(seen, str):
                continue
            try:
                quiet = (now - _parse_iso(seen)).total_seconds()
            except (TypeError, ValueError):
                return sid
            if quiet < float(self.live_pass_valid_seconds):
                return sid
        return None

    def _freeze_if_two_live(
        self, req: HeartbeatRequest, before: Optional[str], request: Dict[str, Any], now: datetime
    ) -> bool:
        """A session that opens with a session key while another session of
        the agent that opened with one is live, and is not the one it names as
        before it: two holders of the key, or one cannot tell which is which.
        Job passes stop for the agent, on both sides, until the owner lifts
        it. Called under the lock."""
        did = req.subject_did
        mine = self._job_sessions_of(did)
        live = [
            sid
            for sid in mine
            if sid not in (req.session_id, before) and self._is_live(did, sid, now)
        ]
        if live:
            self._freeze_job_passes(
                did, {"kind": "two_live_sessions", "liveSession": live[-1], "opening": request}
            )
        if req.session_id not in mine:
            mine.append(req.session_id)
            del mine[:-MAX_JOB_SESSIONS_KEPT]
        return bool(live)

    def _freeze_if_another_is_live(
        self, req: HeartbeatRequest, request: Dict[str, Any], decision: Any, now: datetime
    ) -> None:
        """An opening that does not follow the agent's line (a second root,
        or one naming another session) while the head of that line is live:
        two holders of the key, or one cannot tell. Job passes stop for the
        agent, on both sides, until the owner lifts it. Before the agent's
        first session there is nothing to tell a copy from the agent by, so
        this freeze is the defence once the agent opens. Called under the lock."""
        assert self.lineage is not None
        did = req.subject_did
        head = (self.lineage.head(did) or {}).get("session")
        if not isinstance(head, str) or head == req.session_id or not self._is_live(did, head, now):
            return
        self._freeze_job_passes(
            did,
            {
                "kind": "opening_off_the_line_while_live",
                "reason": str(decision.reason),
                "liveSession": head,
                "opening": request,
            },
        )

    def _freeze_job_passes(self, did: str, proof: Dict[str, Any]) -> None:
        """Stop job passes for ``did``: kept in ``job_freezes`` (a file, when
        given) and marked on each of its sessions in the store, so a start
        on the same store keeps it too. Called under the lock, so the freeze
        holds at once and its line is written after the lock is let go
        (`_validate_once`): a slow disk never holds up other heartbeats. Each
        mark names the freeze it came from (its ``proof_digest``), so lifting
        an older freeze leaves it."""
        mark = self._job_freezes().add(did, proof, write=False)
        for sid in self._job_sessions_of(did):
            state = self._load_state(did, sid)
            if state and state.get("job_frozen") != mark:
                state["job_frozen"] = mark
                self.store.put(self._session_key(did, sid), state)

    def _job_frozen_locked(self, did: str) -> bool:
        if did in self._job_freezes():
            return True
        for sid in self._job_sessions_of(did):
            state = self._load_state(did, sid)
            if state and state.get("job_frozen"):
                return True
        return False

    def job_frozen(self, did: str) -> bool:
        """Whether ``did`` gets no job pass, nor may use one it holds."""
        with self._lock:
            return self._job_frozen_locked(did)

    def unfreeze_job_passes(self, did: str, word: Dict[str, Any], card: str, proof: str) -> bool:
        """Lift the job pass freeze of ``did`` on the owner's checked word
        (``word``, kept with the unfreeze), under the card with digest
        ``card``. ``proof`` is the digest of the freeze the word names
        (``proof_digest``): another freeze is never lifted by it. True when it
        was frozen.

        Raises:
          FreezeChanged: the freeze is another one now; nothing is lifted.
          OSError: the unfreeze could not be written; it is not made.
        """
        with self._lock:
            was = self._job_frozen_locked(did)
        # Written with no lock of this vitals service held: heartbeats go on
        # while the line goes to disk.
        freezes = self._job_freezes()
        freezes.unfreeze(did, word, card, proof)
        with self._lock:
            # A mark goes only when its freeze does: one a heartbeat set
            # during the write, for a freeze that holds now, stays.
            for sid in self._job_sessions_of(did):
                state = self._load_state(did, sid)
                mark = state.get("job_frozen") if state else None
                if mark and mark != freezes.current(did):
                    del state["job_frozen"]
                    self.store.put(self._session_key(did, sid), state)
            return was

    def _job_freezes(self) -> JobFreezes:
        if self.job_freezes is None:
            self.job_freezes = JobFreezes()
        return self.job_freezes

    def job_session(
        self, subject_did: str, session_id: str
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        """What a job pass for this session may name: ``({sessionKey,
        sessionMldsaKey, waitFor}, "")``, or ``(None, reason)``. ``waitFor`` is a session that
        must be gone before this one gets a job pass (None when there is
        none)."""
        with self._lock:
            assert self.lineage is not None
            if self._job_frozen_locked(subject_did) or self.lineage.frozen_keys(subject_did):
                return None, "job_session_key_conflict"
            state = self._load_state(subject_did, session_id)
            if not state:
                return None, "no_live_pass_for_session"
            if not isinstance(state.get("session_key"), str):
                return None, "job_session_has_no_key"
            if (
                not state.get("job_clean")
                or state.get("job_contested")
                or state.get("job_succeeded")
            ):
                return None, "job_session_not_trusted"
            wait = None if state.get("job_proved") else state.get("job_wait_for")
            named = {"sessionKey": state["session_key"], "waitFor": wait}
            if isinstance(state.get("session_mldsa_key"), str):
                named["sessionMldsaKey"] = state["session_mldsa_key"]
            elif self.require_post_quantum:
                return None, JOB_KEY_WITHOUT_MLDSA
            return named, ""

    def _session_condition(self, subject_did: str, session_id: str) -> Optional[str]:
        """ "lapsed", "broken", "superseded", or None for a live session (or
        one this vitals service no longer keeps)."""
        state = self._load_state(subject_did, session_id)
        if not state:
            return None
        if state.get("lapsed"):
            return "lapsed"
        if state.get("canary_broken"):
            return "broken"
        if state.get("superseded"):
            return "superseded"
        return None

    def _head_state_by_clock(self, subject_did: str, session_id: str) -> Optional[str]:
        """`_head_condition` for the session `decide` asks about (the chain
        head's)."""
        assert self.lineage is not None
        head = self.lineage.head(subject_did) or {}
        if head.get("session") != session_id:
            head = {"session": session_id}
        return self._head_condition(subject_did, head)

    def _apply_lineage(
        self, subject_did: str, key_mk: Optional[str], decision: Any, at: Optional[str] = None
    ) -> None:
        """Record an accepted new session in the lineage (written before the
        answer), and latch the session it superseded. `at` is kept with a new
        head as the time its session started."""
        assert self.lineage is not None
        self.lineage.apply(subject_did, key_mk, decision, at=at)
        if decision.superseded is not None:
            old_key = self._session_key(subject_did, decision.superseded)
            old = self.store.get(old_key)
            if old is not None and not is_latched(old):
                old = dict(old)
                old["superseded"] = True
                self.store.put(old_key, old)

    def _break_chain(
        self, key: str, state: Dict[str, Any], request: Dict[str, Any]
    ) -> HeartbeatValidationResult:
        """Hold the session's canary chain broken for good (call with the
        lock held), and answer with the heartbeats that broke it: the one
        accepted last and `request`, each as it arrived, when small enough."""
        kept = [state.get("last_heartbeat"), _evidence_text(request)]
        latched = dict(state)
        did = request.get("subject_did")
        whole = _canonical_text(request) if kept[1] is None else None
        warnings: List[str] = []
        before = state.get("last_heartbeat_bytes")
        if isinstance(before, int):
            warnings.append(f"evidence_too_long:{before}")
        if whole is not None:
            listed = isinstance(did, str) and self._listed(did)
            size = len(whole.encode("utf-8"))
            warnings.append(f"evidence_too_long:{size}")
            if listed:
                latched["long_evidence"] = whole
            logger.warning(
                "the heartbeat that broke the chain of a session of %s is %d bytes, over the %d "
                "an answer carries: %s",
                _shown(str(did), 256),
                size,
                MAX_EVIDENCE_BYTES,
                "kept with the session" if listed else "not kept, since the agent is not listed",
            )
        if isinstance(before, int):
            logger.warning(
                "the heartbeat of %s accepted before its chain broke was %d bytes, over the %d "
                "kept, so it is not in the evidence",
                _shown(str(did), 256),
                before,
                MAX_EVIDENCE_BYTES,
            )
        latched["canary_broken"] = True
        latched["evidence"] = [text for text in kept if isinstance(text, str)][:MAX_EVIDENCE_ITEMS]
        latched.pop("last_heartbeat", None)  # it is in the evidence now
        self.store.put(key, latched)
        if isinstance(state.get("session_key"), str) and isinstance(did, str):
            # A signed heartbeat that breaks the chain of a session with a
            # session key: two holders of the key (a last heartbeat with a
            # secret that does not match included).
            self._freeze_job_passes(
                did, {"kind": "canary_chain_broken", "evidence": latched["evidence"]}
            )
        return HeartbeatValidationResult(
            ok=False,
            reasons=[CHAIN_BROKEN_REASON],
            warnings=warnings,
            evidence=_read_evidence(latched),
        )

    def _forget_epochs(self) -> None:
        """Drop the authority epochs of agents that no longer hold a session."""
        take = getattr(self.store, "take_orphans", None)
        count = getattr(self.store, "sessions_of", None)
        if take is None or count is None:
            return
        for agent in take():
            with self._lock:
                if count(agent) == 0:
                    self._highest_epoch.pop(agent, None)

    # -- checks ---------------------------------------------------------------

    def _check_signature(self, request: Dict[str, Any], subject_did: str) -> Optional[str]:
        reason, _ = self._signature_key(request, subject_did)
        return reason

    def _is_own(self, subject_did: str, agent_key: Any) -> bool:
        """Whether a heartbeat comes from this vitals service's own identity: its
        DID, or (when the proof was checked) its key under another DID."""
        if subject_did == self.vitals_did:
            return True
        if agent_key is None or self._own_key is None:
            return False
        from cryptography.hazmat.primitives import serialization

        try:
            raw = agent_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        except (AttributeError, ValueError, TypeError):
            return False
        return raw == self._own_key

    def _signature_key(
        self, request: Dict[str, Any], subject_did: str
    ) -> Tuple[Optional[str], Any]:
        """(refusal reason or None, the Ed25519 key a proof verified under).
        Both of the agent's signatures are checked. The sidecars
        (`authorityState`, `lineage`) are not part of what is signed."""
        from vouch.crypto.record_proofs import POST_QUANTUM_REASONS, proofs_of, record_problem

        request = strip_sidecars(request)
        proofs = proofs_of(request)
        if not proofs or not all(isinstance(p, dict) for p in proofs):
            return "signature_missing", None
        # The keys' published names, and only those: the same rule everyone
        # who checks an equivocation proof follows.
        if not all(data_integrity._proof_bound_to_issuer(p, subject_did) for p in proofs):
            return "signature_invalid", None
        key, mldsa = self.keys_of(subject_did)
        if key is None:
            return "signature_key_unresolved", None
        problem = record_problem(
            request,
            subject_did,
            key,
            mldsa_public_key=mldsa,
            require_post_quantum=self.require_post_quantum,
        )
        if problem is None:
            return None, key
        return (problem if problem in POST_QUANTUM_REASONS else "signature_invalid"), None

    def trust_agent(self, agent: Any, keys: Any = None) -> None:
        """Take `agent` (an identity, or its DID with `keys`, a pin as in
        `agent_keys`) as an agent whose signatures this service can check."""
        self._agent_keys.update(_known_agent_keys([agent] if keys is None else {agent: keys}))

    def keys_of(self, subject_did: str) -> Tuple[Any, Optional[str]]:
        """The keys this vitals service checks `subject_did`'s signatures with:
        its Ed25519 key (or None) and its ML-DSA key as a "u" Multikey (or
        None). They come from `agent_keys`, then from `key_resolver`; a did:key
        carries its Ed25519 key. Never from what the agent sends."""
        from vouch.crypto.record_proofs import signer_keys
        from vouch.verifier import _coerce_any_public_key, _resolve_did_key

        key, mldsa = self._agent_keys.get(subject_did, (None, None))
        if (key is None or mldsa is None) and self.key_resolver is not None:
            found, second = signer_keys(self.key_resolver(subject_did), None, subject_did)
            if key is None and found is not None:
                key = _coerce_any_public_key(found)
            mldsa = mldsa or second
        if key is None and subject_did.startswith("did:key:"):
            key = _resolve_did_key(subject_did)
        return key, mldsa

    def _check_action_root(self, req: HeartbeatRequest) -> Optional[str]:
        if req.action_leaf_hashes is None:
            return "action_leaf_hashes_missing" if self.require_action_leaf_hashes else None
        try:
            hashes = [_decode_multibase(h) for h in req.action_leaf_hashes]
            if hashes:
                expected = _encode_multibase(root_from_leaf_hashes(hashes))
            else:
                expected = compute_action_merkle_root([])
        except MerkleError:
            return "action_leaf_hashes_invalid"
        if expected != req.action_merkle_root:
            return "action_merkle_root_mismatch"
        return None

    def _missed_intervals(self, state: Dict[str, Any], interval_index: int, now: datetime) -> int:
        """Intervals missed since the last accepted beat, by index and by clock."""
        last_interval = state.get("last_interval")
        last_seen = state.get("last_seen_at")
        missed = 0
        if last_interval is not None:
            missed = max(missed, interval_index - last_interval - 1)
        if last_seen:
            elapsed = (now - _parse_iso(last_seen)).total_seconds()
            if self.interval_seconds > 0:
                # floor(elapsed / interval), as the Rust core counts: Python's
                # `//` on floats gives 9 for 1.0 // 0.1, where the core gives 10.
                missed = max(missed, math.floor(elapsed / self.interval_seconds) - 1)
        return max(missed, 0)

    def known_sessions(self) -> List[str]:
        """Return session keys currently tracked by this vitals service."""
        return self.store.known_sessions()

    def session_state(self, subject_did: str, session_id: str) -> Optional[Dict[str, Any]]:
        """The state kept for one session, or None when there is none."""
        state = self.store.get(self._session_key(subject_did, session_id))
        legacy = self._legacy_key(subject_did, session_id)
        if state is None and legacy is not None:
            state = self.store.get(legacy)
        return state

    def reset_session(self, subject_did: str, session_id: str) -> bool:
        """Drop all state for one session: the operator's reset. It clears a
        lapse or a broken chain (the store lets go of an unlisted agent's
        latch on its own after a while; a listed agent's latch waits for
        this). The agent's next heartbeat for it starts a fresh chain.
        With `lapse_requires_reset` in enforce mode it also clears the agent's
        chain head when that is this session, so its next session (or this
        one, once more) is taken as a first use. That is how a session this
        vitals service no longer holds (after a restart, say) is cleared.

        Returns True when the session was latched (or, then, had lapsed)."""
        with self._lock:
            latched = self._reset_locked(subject_did, session_id)
        self._forget_epochs()
        return latched

    def _reset_locked(self, subject_did: str, session_id: str) -> bool:
        key = self._session_key(subject_did, session_id)
        legacy = self._legacy_key(subject_did, session_id)
        latched = is_latched(self.store.get(key))
        if self._keeps_lapses() and self.lineage is not None:
            head = self.lineage.head(subject_did)
            if head is not None and head.get("session") == session_id:
                latched = self._head_condition(subject_did, head) == "lapsed" or latched
                self.lineage.drop_head(subject_did, session_id)
        self.store.delete(key)
        if legacy is not None:
            latched = is_latched(self.store.get(legacy)) or latched
            self.store.delete(legacy)
        return latched

    def reset_unlisted_lapsed(self) -> List[Tuple[str, str]]:
        """The operator's reset of every lapsed session of an agent that is
        not listed (`POST /reset {"unlisted_lapsed": true}`), with
        `lapse_requires_reset` in enforce mode: each agent's next session is
        taken as a first use. Listed agents are left alone. Returns the
        (did, session id) pairs reset."""
        done: List[Tuple[str, str]] = []
        if self.lineage is None or not self._keeps_lapses():
            return done
        with self._lock:
            for did, head in self.lineage.unlisted_heads():
                session_id = head.get("session")
                if (
                    isinstance(session_id, str)
                    and not self._listed(did)
                    and self._head_condition(did, head) == "lapsed"
                ):
                    self._reset_locked(did, session_id)
                    done.append((did, session_id))
        self._forget_epochs()
        if done:
            _log().warning(
                "lapsed sessions of unlisted agents reset by the operator: %d", len(done)
            )
        return done


def _seen_iso(dt: datetime) -> str:
    """When a heartbeat came, to the microsecond, for the lapse clock.

    A beat every 250 ms lapses after about a second, so whole seconds would
    make a session look up to a second older than it is. A time on a whole
    second is written as before, with no fraction. The Rust core writes the
    same text (`seen_iso` in heartbeat_vitals.rs).
    """
    u = timefmt.require_aware(dt, "datetime").astimezone(timezone.utc)
    text = timefmt.format_protocol_time(u)
    if u.microsecond:
        text = text[:-1] + "." + f"{u.microsecond:06d}".rstrip("0") + "Z"
    return text


def _held_valid_from(held: Dict[str, Any]) -> Optional[datetime]:
    """The validFrom of the AuthorityState a held record keeps, or None when
    it cannot be read."""
    try:
        state = json.loads(held.get("state") or "")
        value = state.get("validFrom") if isinstance(state, dict) else None
        return _parse_iso(value) if isinstance(value, str) else None
    except (TypeError, ValueError):
        return None


def _stored_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """An authority record as the lineage registry keeps it (JSON only)."""
    return {
        "digest": record["digest"],
        "epoch": record["epoch"],
        "status": record["status"],
        "valid_until": _iso(record["valid_until"]),
        "state": record.get("state"),
    }


def _evidence_text(request: Any) -> Optional[str]:
    """A heartbeat as it arrived (its sidecars left out), as JCS text, when
    that is at most MAX_EVIDENCE_BYTES long (else None)."""
    if not isinstance(request, dict):
        return None
    request = strip_sidecars(request)
    if not _fits(request, 2 * MAX_EVIDENCE_BYTES):
        return None
    text = _canonical_text(request)
    return text if text is None or len(text.encode("utf-8")) <= MAX_EVIDENCE_BYTES else None


def _long_bytes(request: Dict[str, Any]) -> int:
    return len((_canonical_text(request) or "").encode("utf-8"))


def _canonical_text(request: Dict[str, Any]) -> Optional[str]:
    """A heartbeat without its sidecars as JCS text, or None when it has none."""
    try:
        return jcs.canonicalize(strip_sidecars(request)).decode("utf-8")
    except (ValueError, TypeError, RecursionError):
        return None


def _read_evidence(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The heartbeats a broken session keeps as evidence, read back."""
    texts = state.get("evidence")
    out: List[Dict[str, Any]] = []
    if not isinstance(texts, list):
        return out
    for text in texts[:MAX_EVIDENCE_ITEMS]:
        if not isinstance(text, str) or len(text) > MAX_EVIDENCE_BYTES:
            continue
        try:
            value = json.loads(text)
        except ValueError:
            continue
        if isinstance(value, dict):
            out.append(value)
    return out


def _sent_later(issued_at: datetime, accepted: Any) -> bool:
    """True when a resend is dated after the accepted copy (whole seconds)."""
    if not isinstance(accepted, str):
        return False
    try:
        return _parse_iso(_iso(issued_at)) > _parse_iso(accepted)
    except (TypeError, ValueError):
        return False


# What each refusal means, in plain words. The key is the reason's code
# (the part before any ":").
_LAPSED = (
    "Too many heartbeats were missed, so the session lapsed. Start a new session: "
    "agent.start_heartbeats() does this on its own."
)
_SECOND_COPY = (
    "A second copy of the agent's key may be sending heartbeats. Someone should look at it."
)
_REASON_WORDS: Dict[str, str] = {
    SUBJECT_IS_VITALS: (
        "This heartbeat comes from the vitals service's own key. A vitals service never gives a live pass "
        "to itself."
    ),
    "signature_missing": "The heartbeat is not signed. agent.heartbeat() makes signed ones.",
    "signature_invalid": "The heartbeat's signature does not check out under the agent's key.",
    "post_quantum_required": (
        "The heartbeat has one signature and needs two. Update the agent, or take one: "
        "require_post_quantum=False (vouch vitals --no-require-post-quantum)."
    ),
    "mldsa_key_missing": (
        "The vitals service has no ML-DSA key for this agent, so it cannot check the "
        "heartbeat's second signature. Give it the key the agent prints with "
        'vouch whoami --mldsa-key: agent_keys={agent.did: {"mldsa": "u..."}} (vouch vitals '
        "--mldsa-key DID=KEY). Or check one signature: require_post_quantum=False "
        "(vouch vitals --no-require-post-quantum)."
    ),
    "signature_key_unresolved": (
        "The vitals service cannot find the agent's key. A did:key agent works offline; for any "
        "other DID, give the vitals service a key_resolver."
    ),
    "audience_missing": (
        "The heartbeat does not name this vitals service. Make it with agent.heartbeat(to=vitals.did)."
    ),
    "audience_mismatch": "The heartbeat is meant for another vitals service.",
    "issued_at_too_old": "The heartbeat is too old. Send a fresh one.",
    "issued_at_in_future": "The heartbeat is dated in the future. Check the agent's clock.",
    "stale_interval_index": (
        "The vitals service already has a later heartbeat of this session. This one is old, or "
        "another copy of the agent's key is ahead of it."
    ),
    "canary_chain_broken": (
        "The heartbeats of this session do not follow each other. "
        + _SECOND_COPY
        + " The session stays refused until an operator resets it."
    ),
    "session_lapsed": _LAPSED,
    "missed_heartbeats": _LAPSED,
    "missed_heartbeats_unverifiable": _LAPSED,
    "schema_invalid": "The heartbeat is not in the right shape.",
    "action_leaf_hashes_missing": "The heartbeat does not list its actions.",
    "action_leaf_hashes_invalid": "The heartbeat's list of actions cannot be read.",
    "action_merkle_root_mismatch": "The heartbeat's list of actions does not match its summary.",
    "behavioral_digest_invalid": "The heartbeat's activity summary cannot be read.",
    "lineage_required": (
        "The vitals service needs to know which session this one follows. agent.start_heartbeats() "
        "handles this on its own."
    ),
    "predecessor_mismatch": (
        "This session names another session before it than the one the vitals service has on "
        "record for this agent. " + _SECOND_COPY
    ),
    "predecessor_lapsed": (
        "The session this one follows lapsed, and an operator must reset it first."
    ),
    "session_superseded": "A newer session of this agent is running. " + _SECOND_COPY,
    "agent_frozen": (
        "This agent is frozen: its key signed two different sessions, so it may be held "
        "twice. Replace the key."
    ),
    "revoked": "This agent was revoked.",
    "revocation_unavailable": (
        "The vitals service cannot tell right now whether the agent was revoked, so it refuses."
    ),
    "too_many_sessions": "The vitals service holds too many sessions right now. Try again later.",
    "too_many_sessions_for_agent": (
        "The vitals service holds too many sessions of this agent right now. Try again later."
    ),
}


def refusal_words(reasons: List[str]) -> str:
    """The first refusal reason in plain words, with its code, for a person.

    Example:
      ```python
      from vouch.heartbeat.vitals import refusal_words

      print(refusal_words(["audience_mismatch"]))
      # The heartbeat is meant for another vitals service. (audience_mismatch)
      ```
    """
    if not reasons:
        return "The vitals service refused this heartbeat."
    first = _plain(reasons[0], 200)
    code = first.split(":", 1)[0]
    words = _REASON_WORDS.get(code)
    if words is None and code.startswith("authority_"):
        words = "The agent's authority statement cannot be used."
    if words is None:
        words = "The vitals service refused this heartbeat."
    return f"{words} ({first})"


class HeartbeatRefused(HeartbeatError):
    """A vitals service refused a heartbeat. `str(e)` says why in plain words.

    Attributes:
      reasons: the refusal codes, such as "canary_chain_broken".
      answer: the whole answer, as the `vouch vitals` service sends it
        ({"ok": false, "reasons": [...], and "evidence", "equivocation" or
        "lineageHead" when there are any}).

    Example:
      ```python
      from vouch import AgentIdentity, HeartbeatRefused, Vitals

      agent = AgentIdentity(persist=False)
      vitals = Vitals(AgentIdentity(persist=False), agent_keys=[agent])
      first = agent.heartbeat(to=vitals.did)
      vitals.check(first)
      vitals.check(agent.heartbeat())
      try:
          vitals.check(first)  # an old heartbeat, sent again
      except HeartbeatRefused as e:
          print(e.reasons[0].split(":")[0])  # stale_interval_index
      ```
    """

    def __init__(self, message: str, *, reasons: List[str], answer: Dict[str, Any]) -> None:
        super().__init__(message)
        self.reasons = list(reasons)
        self.answer = answer

    @property
    def evidence(self) -> List[Dict[str, Any]]:
        """With canary_chain_broken: the signed heartbeats that broke the chain."""
        return list(self.answer.get("evidence") or [])


def _identity_parts(identity: Any) -> Tuple[str, Any]:
    """The DID and the signer of a vitals service's identity (an AgentIdentity or a Signer)."""
    signer = getattr(identity, "signer", None)
    if signer is None or isinstance(signer, str):
        signer = identity
    did = getattr(signer, "did", None)
    can_sign = getattr(signer, "_raw_priv", None) or getattr(signer, "_sign_func", None)
    if not isinstance(did, str) or not did or not can_sign:
        raise HeartbeatError(
            "A vitals service needs an identity of its own that can sign: Vitals(AgentIdentity()), or a Signer"
        )
    return did, signer


def _known_agent_keys(given: Any) -> Dict[str, Tuple[Any, Optional[str]]]:
    """`agent_keys` as {DID: (Ed25519 key or None, ML-DSA Multikey or None)}.

    Raises:
      ValueError: a key cannot be read, or a did:key is given another key than
        its own.
    """
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.crypto.record_proofs import signer_keys
    from vouch.verifier import _coerce_any_public_key, _resolve_did_key

    if given is None:
        return {}
    if isinstance(given, Mapping):
        items = list(given.items())
    else:
        items = [(getattr(agent, "did", None), agent) for agent in given]
    out: Dict[str, Tuple[Any, Optional[str]]] = {}
    for did, keys in items:
        if not isinstance(did, str) or not did.startswith("did:"):
            raise ValueError("agent_keys maps each agent's DID to its keys, or lists identities")
        found, mldsa = signer_keys(keys, None, did, name=f"agent_keys for {did}")
        key = None if found is None else _coerce_any_public_key(found)
        if found is not None and key is None:
            raise ValueError(f"agent_keys for {did}: this is not a usable Ed25519 key")
        if key is None and mldsa is None:
            raise ValueError(f'agent_keys for {did}: give {{"mldsa": "u..."}}')
        own = _resolve_did_key(did) if did.startswith("did:key:") else None
        if own is not None and key is not None and raw_public_key(own) != raw_public_key(key):
            raise ValueError(f"agent_keys for {did}: that is not the key the DID carries")
        out[did] = (key, mldsa)
    return out


def _raw_public_key(signer: Any) -> Optional[bytes]:
    """The raw Ed25519 public key of `signer`, or None when it cannot be read."""
    from cryptography.hazmat.primitives import serialization

    from vouch.verifier import _coerce_any_public_key

    try:
        key = _coerce_any_public_key(json.loads(signer.get_public_key_jwk()))
    except (AttributeError, ValueError, TypeError):
        return None
    if key is None:
        return None
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _as_dict(heartbeat: Any) -> Any:
    """A heartbeat given as a dict, its JSON text, or a HeartbeatRequest."""
    if isinstance(heartbeat, HeartbeatRequest):
        return heartbeat.to_dict()
    if isinstance(heartbeat, (str, bytes)):
        try:
            return json.loads(heartbeat)
        except (ValueError, RecursionError):
            return None
    return heartbeat


class Vitals:
    """Checks an agent's heartbeats and gives back signed live passes.

    Build it from its own identity: the vitals service signs every live pass with
    it, and the guards that trust this vitals service name its DID in their policy
    (`heartbeat.vitals`). A vitals service never gives a live pass to a
    heartbeat from its own DID or its own key, so an agent cannot vouch for
    itself.

    Args:
      identity: the vitals service's own identity, an `AgentIdentity` (or a `Signer`).
      every: the heartbeat interval in seconds (60 by default). The agents
        that send to this vitals service beat at the same pace.
      **settings: any other `HeartbeatVitals` setting, such as
        `live_pass_valid_seconds`, `max_missed_intervals`, `agent_keys`,
        `key_resolver`, `session_lineage` or `store`. `require_audience` is on
        by default.
      post_quantum: sign each live pass with both keys, Ed25519 and ML-DSA
        (the default). False signs with the Ed25519 key alone, for guards on
        an older version. `require_post_quantum` says what a heartbeat needs.

    Raises:
      HeartbeatError: the identity cannot sign, or a setting cannot be used
        (a vitals service always checks signatures, and takes its DID from its
        identity).

    Example:
      ```python
      from vouch import AgentIdentity, Vitals

      agent = AgentIdentity(persist=False)
      vitals = Vitals(AgentIdentity(persist=False), agent_keys=[agent])
      live_pass = vitals.check(agent.heartbeat(to=vitals.did))
      print(live_pass["type"][-1])  # LivePass
      ```
    """

    def __init__(
        self,
        identity: Any,
        *,
        every: Optional[float] = None,
        post_quantum: bool = True,
        **settings: Any,
    ) -> None:
        did, signer = _identity_parts(identity)
        from vouch.crypto.record_proofs import check_signer

        check_signer(signer, post_quantum, HeartbeatError)
        self._post_quantum = post_quantum
        if "vitals_did" in settings:
            raise HeartbeatError(
                "a vitals service's DID is its identity's DID: leave out vitals_did"
            )
        if settings.get("require_signature", True) is not True:
            raise HeartbeatError("a vitals service checks the signature of every heartbeat")
        older = settings.pop("interval_seconds", None)
        if every is not None and older is not None and older != every:
            raise HeartbeatError("give the interval once: every=...")
        interval = every if every is not None else (older if older is not None else 60.0)
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval <= 0:
            raise HeartbeatError("every must be a number of seconds above 0")
        settings.setdefault("require_audience", True)
        self._signer = signer
        self._vitals = HeartbeatVitals(vitals_did=did, interval_seconds=float(interval), **settings)
        self._vitals._refuse_own = True
        self._vitals._own_key = _raw_public_key(signer)

    def trust_agent(self, agent: Any, keys: Any = None) -> None:
        """Know one more agent: its identity, or its DID and its keys
        (``{"mldsa": "u..."}``, printed by ``vouch whoami --mldsa-key``)."""
        self._vitals.trust_agent(agent, keys)

    @property
    def did(self) -> str:
        """The vitals service's DID: what agents name in `agent.heartbeat(to=...)`."""
        return self._vitals.vitals_did

    @property
    def heartbeat_vitals(self) -> HeartbeatVitals:
        """The `HeartbeatVitals` underneath, for its settings and its store."""
        return self._vitals

    def _answer(self, heartbeat: Any) -> Dict[str, Any]:
        """The answer to one heartbeat, as the `vouch vitals` service sends
        it: {"ok": true, "livePass": <signed live pass>, "reasons": []}
        or {"ok": false, "reasons": [...], ...}."""
        from vouch.credential import sign_live_pass

        body = _as_dict(heartbeat)
        if not isinstance(body, dict):
            return {
                "ok": False,
                "livePass": None,
                "reasons": ["schema_invalid:not a JSON object"],
            }
        result = self._vitals.validate(body)
        answer: Dict[str, Any] = {
            "ok": bool(result.ok),
            "livePass": None,
            "reasons": list(result.reasons),
        }
        for name in ("evidence", "warnings"):
            value = getattr(result, name, None)
            if value:
                answer[name] = list(value)
        for name, key in (("equivocation", "equivocation"), ("lineage_head", "lineageHead")):
            value = getattr(result, name, None)
            if isinstance(value, dict):
                answer[key] = value
        if result.ok and result.live_pass is not None:
            answer["livePass"] = sign_live_pass(
                result.live_pass, self._signer, post_quantum=self._post_quantum
            )
        return answer

    def check(self, heartbeat: Any) -> Dict[str, Any]:
        """Check one heartbeat and give back the signed live pass.

        `heartbeat` is what `agent.heartbeat()` returns (a dict), its JSON
        text, or a `HeartbeatRequest`. The live pass is a LivePass:
        send it with each call the agent makes (`Call(live_pass=...)`, the
        `Vouch-Live-Pass` header, or the MCP `_meta` key).

        Raises:
          HeartbeatRefused: the vitals service refused the heartbeat. `str(e)` says
            why in plain words, `e.reasons` holds the codes.
        """
        answer = self._answer(heartbeat)
        if not answer["ok"]:
            reasons = [str(r) for r in answer.get("reasons") or []]
            raise HeartbeatRefused(refusal_words(reasons), reasons=reasons, answer=answer)
        return answer["livePass"]

    def __repr__(self) -> str:
        return f"Vitals({self.did!r})"


__all__ = [
    "DEFAULT_MAX_SESSIONS",
    "DEFAULT_MAX_SESSIONS_PER_AGENT",
    "HeartbeatRefused",
    "HeartbeatVitals",
    "HeartbeatValidationResult",
    "HeartbeatStoreInterface",
    "MemoryHeartbeatStore",
    "SUBJECT_IS_VITALS",
    "Vitals",
    "is_latched",
    "refusal_words",
    "session_key",
]
