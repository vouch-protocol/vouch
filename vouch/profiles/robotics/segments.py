"""
Segmented verification of long robotics logs and embodiment histories.

A black-box, safety or perception log, or an embodiment history, can be
longer than one call should hold in memory. These helpers hand it to the
Rust core one segment at a time. After each segment the core returns a
small state (for a log: the next entry number and the hash the next entry
must link to; for a fork check: the open windows on one body and the first
fork), and the next segment carries it. Memory stays bounded by one segment,
and the verdict after the last segment is the one the whole-log check gives.

The state can be saved (it is plain JSON) and resumed later. Pass a 32-byte
``state_key`` when it is kept outside this process: the core then refuses a
state that was changed while it was stored. Without one the state is sealed
with a random key made once per process, so it resumes only in this process.
``history_id`` names the history (for example the robot's DID and a run id):
it is sealed into the first state, and a state of another history is refused.

Example::

    ok, reason = verify_log_stream("blackbox.jsonl", head=head, count=count)
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import IO, Any, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple, Union

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.blackbox import GENESIS_PREV_HASH

#: How many items each segment holds by default.
DEFAULT_SEGMENT_SIZE = 10_000

Source = Union[str, "os.PathLike[str]", IO[Any], Iterable[Dict[str, Any]]]


def _message(exc: BaseException) -> str:
    from vouch._corecall import message

    return message(exc)


class LogSegmentVerifier:
    """Checks a hash-linked log (black box, safety ledger, perception log)
    one segment at a time. Feed the entries in order, then finish against
    the signed head.

    Args:
        genesis_prev_hash: the prevHash of entry 0 (for a new log).
        state: a state from an earlier run, to resume.
        state_key: 32 bytes that seal the state, for a state kept outside
            this process.
        limits: the largest segment (a :class:`vouch.policy.Policy` or its
            ``robotics`` section).
        history_id: names the log this state belongs to; a state of another
            history is refused.
    """

    def __init__(
        self,
        *,
        genesis_prev_hash: str = GENESIS_PREV_HASH,
        state: Optional[Dict[str, Any]] = None,
        state_key: Optional[bytes] = None,
        limits: Any = None,
        history_id: Optional[str] = None,
    ) -> None:
        self._state = state
        self._genesis = genesis_prev_hash
        self._history = history_id
        self._key = _core.b64(state_key) if state_key is not None else None
        self._limits = limits
        self._verdict: Tuple[bool, Optional[str]] = (True, None)

    @property
    def state(self) -> Optional[Dict[str, Any]]:
        """The state to save and pass to a later run."""
        return self._state

    @property
    def verdict(self) -> Tuple[bool, Optional[str]]:
        """``(ok, reason)`` over every entry fed so far."""
        return self._verdict

    def feed(self, entries: List[Dict[str, Any]]) -> Tuple[bool, Optional[str]]:
        """Check the next entries. Returns ``(ok, reason)`` over everything so far."""
        if not self._verdict[0]:
            return self._verdict
        if not isinstance(entries, list):
            self._verdict = (False, "entries is not a list")
            return self._verdict
        request: Dict[str, Any] = {"entries": entries}
        if self._state is not None:
            request["state"] = self._state
        else:
            request["genesisPrevHash"] = self._genesis
        if self._key is not None:
            request["stateKey"] = self._key
        if self._history is not None:
            request["historyId"] = self._history
        try:
            res = _core.call("verify_log_segment", request, self._limits)
        except (_core.CoreError, TypeError, ValueError, RecursionError) as exc:
            self._verdict = (False, _message(exc))
            return self._verdict
        self._state = res["state"]
        self._verdict = (bool(res["ok"]), res.get("reason"))
        return self._verdict

    def _start_state(self) -> Optional[Dict[str, Any]]:
        if self._state is None:
            self.feed([])
        return self._state

    def _finish(self, name: str, request: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        if not self._verdict[0]:
            return self._verdict
        request["state"] = self._start_state()
        if self._key is not None:
            request["stateKey"] = self._key
        if self._history is not None:
            request["historyId"] = self._history
        try:
            res = _core.call(name, request)
        except (_core.CoreError, TypeError, ValueError, RecursionError) as exc:
            return False, _message(exc)
        return bool(res["ok"]), res.get("reason")

    def finish(self, *, head: Any, count: Any) -> Tuple[bool, Optional[str]]:
        """The end of the log against a signed ``head`` and ``count`` (from a
        head credential, a safety-record summary, a perception attestation)."""
        return self._finish("finish_log_segments", {"head": head, "count": count})

    def finish_head(
        self,
        credential: Dict[str, Any],
        robot_public_key: Any,
        *,
        now: Optional[Union[datetime, str]] = None,
        robot_did: Optional[str] = None,
        mldsa_keys: Optional[Mapping[str, Any]] = None,
        require_post_quantum: bool = True,
    ) -> Tuple[bool, Optional[str]]:
        """The end of a black-box log against the robot's signed head credential.

        The head credential must carry two proofs, Ed25519 and ML-DSA, by
        default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the
        robot's ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519
        proof alone, unless the robot's ML-DSA key is in ``mldsa_keys``.
        """
        rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
        key = _core.issuer_key(credential, robot_public_key, issuer_did=robot_did)
        if key is None:
            return False, "no usable key for the robot"
        try:
            now_req = _core.now_field(now)
        except ValueError:
            return False, "now or clock skew is not acceptable"
        return self._finish(
            "finish_log_segments_head",
            {"head": credential, "robotPub": key[0], "issuerDid": key[1], **now_req, **rule},
        )


class ForkSegmentChecker:
    """Checks an embodiment history for forks one segment at a time. The
    history must be in ``validFrom`` order (the order it is recorded in); a
    segment that starts earlier than the one before it is refused.

    Args:
        state: a state from an earlier run, to resume.
        state_key: 32 bytes that seal the state.
        limits: the largest segment (a Policy or its ``robotics`` section).
        history_id: names the history this state belongs to; a state of
            another history is refused.
    """

    def __init__(
        self,
        *,
        state: Optional[Dict[str, Any]] = None,
        state_key: Optional[bytes] = None,
        limits: Any = None,
        history_id: Optional[str] = None,
    ) -> None:
        self._state = state
        self._history = history_id
        self._key = _core.b64(state_key) if state_key is not None else None
        self._limits = limits
        self._ok = True
        self._conflict: Optional[Dict[str, str]] = None
        self._reason: Optional[str] = None
        self._stopped = False

    @property
    def state(self) -> Optional[Dict[str, Any]]:
        return self._state

    @property
    def verdict(self) -> Tuple[bool, Optional[Dict[str, str]]]:
        """``(ok, conflict)`` over everything so far, as :func:`check_no_fork` answers."""
        return self._ok, self._conflict

    @property
    def reason(self) -> Optional[str]:
        return self._reason

    @property
    def count(self) -> int:
        """How many embodiments were checked."""
        return int(self._state["count"]) if self._state else 0

    @property
    def digest(self) -> Optional[str]:
        """A running hash of every embodiment checked, the same wherever the
        history was cut."""
        return self._state["digest"] if self._state else None

    def feed(self, embodiments: List[Dict[str, Any]]) -> Tuple[bool, Optional[Dict[str, str]]]:
        """Check the next embodiments. Returns ``(ok, conflict)`` over everything so far."""
        if self._stopped:
            return self.verdict
        if not isinstance(embodiments, list):
            self._stop("embodiments is not a list")
            return self.verdict
        request: Dict[str, Any] = {"embodiments": embodiments}
        if self._state is not None:
            request["state"] = self._state
        if self._key is not None:
            request["stateKey"] = self._key
        if self._history is not None:
            request["historyId"] = self._history
        try:
            res = _core.call("check_no_fork_segment", request, self._limits)
        except (_core.CoreError, TypeError, ValueError, RecursionError) as exc:
            self._stop(_message(exc))
            return self.verdict
        self._state = res["state"]
        self._ok = bool(res["ok"])
        self._conflict = res.get("conflict")
        self._reason = res.get("reason")
        if self._state is None:
            self._stopped = True
        return self.verdict

    def _stop(self, reason: str) -> None:
        self._ok, self._conflict, self._reason, self._stopped = False, None, reason, True


def read_items(source: Source) -> Iterator[Dict[str, Any]]:
    """The items of a source: a path or an open file is read as JSON Lines
    (one JSON object per line, blank lines skipped) without loading it
    whole; anything else is iterated as it is.

    Raises:
        ValueError: a line is not JSON.
    """
    if isinstance(source, (str, os.PathLike)):
        with open(source, "r", encoding="utf-8") as handle:
            yield from _lines(handle)
        return
    if hasattr(source, "readline"):
        yield from _lines(source)  # type: ignore[arg-type]
        return
    yield from source  # type: ignore[misc]


def _lines(handle: IO[Any]) -> Iterator[Dict[str, Any]]:
    for n, line in enumerate(handle, start=1):
        if isinstance(line, bytes):
            line = line.decode("utf-8")
        if not line.strip():
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            raise ValueError(f"line {n} is not JSON") from None


def _chunks(source: Source, size: int) -> Iterator[List[Dict[str, Any]]]:
    if isinstance(size, bool) or not isinstance(size, int) or size < 1:
        raise ValueError("segment_size must be a whole number from 1")
    batch: List[Dict[str, Any]] = []
    for item in read_items(source):
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def verify_log_stream(
    source: Source,
    *,
    segment_size: int = DEFAULT_SEGMENT_SIZE,
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    head: Any = None,
    count: Any = None,
    head_credential: Optional[Dict[str, Any]] = None,
    robot_public_key: Any = None,
    robot_did: Optional[str] = None,
    now: Optional[Union[datetime, str]] = None,
    state_key: Optional[bytes] = None,
    limits: Any = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> Tuple[bool, Optional[str]]:
    """Verify a long log from a JSON Lines file or an iterator, one segment
    at a time. With ``head`` and ``count`` (or ``head_credential`` and
    ``robot_public_key`` for a black-box head) the log must also end there.

    A ``head_credential`` must carry two proofs, Ed25519 and ML-DSA, by
    default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, reason), the verdict the whole-log check gives.
    """
    v = LogSegmentVerifier(genesis_prev_hash=genesis_prev_hash, state_key=state_key, limits=limits)
    try:
        for segment in _chunks(source, segment_size):
            if not v.feed(segment)[0]:
                return v.verdict
    except (OSError, ValueError) as exc:
        return False, str(exc)
    if head_credential is not None:
        return v.finish_head(
            head_credential,
            robot_public_key,
            now=now,
            robot_did=robot_did,
            mldsa_keys=mldsa_keys,
            require_post_quantum=require_post_quantum,
        )
    if head is not None or count is not None:
        return v.finish(head=head, count=count)
    return v.verdict


def check_no_fork_stream(
    source: Source,
    *,
    segment_size: int = DEFAULT_SEGMENT_SIZE,
    state_key: Optional[bytes] = None,
    limits: Any = None,
) -> Tuple[bool, Optional[Dict[str, str]]]:
    """Check a long embodiment history (in ``validFrom`` order) for forks
    from a JSON Lines file or an iterator, one segment at a time.

    Returns:
        (ok, conflict), as :func:`check_no_fork` answers for the whole list.
    """
    c = ForkSegmentChecker(state_key=state_key, limits=limits)
    try:
        for segment in _chunks(source, segment_size):
            c.feed(segment)
    except (OSError, ValueError):
        return False, None
    if c.state is None and c.count == 0 and c.verdict[0]:
        c.feed([])
    return c.verdict


__all__ = [
    "DEFAULT_SEGMENT_SIZE",
    "LogSegmentVerifier",
    "ForkSegmentChecker",
    "read_items",
    "verify_log_stream",
    "check_no_fork_stream",
]
