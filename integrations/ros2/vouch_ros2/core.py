# Copyright 2026 Vouch Protocol Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
The Vouch accountability core for a ROS 2 action gate -- plain Python, no ROS.

This module holds every decision the gate makes, so the logic can be unit
tested with pytest alone: no rclpy, no DDS, no physical robot. The ROS node in
``vouch_ros2.node`` is a thin shell that moves messages in and out of this
class and owns nothing else.

The loop mirrors ``examples/robotics_vla_accountability_loop.py``:

  1. Provenance on load: :class:`ActionGateCore` signs a
     ModelProvenanceAttestation for the planner/model in use before it will
     gate anything, and re-verifies it against its own public key.
  2. Pre-actuation scope gate: every proposed action is checked with
     ``check_physical_action`` against a signed PhysicalCapabilityScope. Only
     allowed actions are handed back for republication to the actuators.
  3. Tamper-evident black box: every decision, allowed or denied, is appended
     to a hash-linked, encrypted :class:`BlackBoxLog`.

Before the scope gate, a :class:`RequestVerifier` can check that each proposed
action arrives as a signed action request: a Vouch credential from a trusted
planner, signed for this robot, still in its validity window, short-lived, and
never seen before. Anything that fails is denied and recorded like any other
denial.
"""

from __future__ import annotations

import base64
import binascii
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
import time
from typing import Any, Callable, Deque, Dict, Iterator, List, Optional, Sequence, Tuple

from vouch import generate_identity, Signer, timefmt
from vouch.crypto.jcs import canonicalize as _canonicalize
from vouch.profiles.robotics import (
    BlackBoxLog,
    build_physical_scope_credential,
    build_provenance_attestation,
    check_physical_action,
    PhysicalAction,
    verify_blackbox_chain,
    verify_provenance_attestation,
)
from vouch.profiles.robotics.blackbox import GENESIS_PREV_HASH as _BLACKBOX_GENESIS
from vouch.profiles.robotics.capability import scope_problems
from vouch.replay import MemoryReplayStore, ReplayStoreError
from vouch.verifier import DEFAULT_MAX_REPLAY_WINDOW_SECONDS, MissingMLDSAKeyError
from vouch.verifier import verify as verify_credential

from .grants import (
    check_grant_status,
    DEFAULT_MAX_GRANT_SECONDS,
    GRANT_CHAIN_INVALID,
    GRANT_CHAIN_MALFORMED,
    GRANT_EXPIRED,
    GRANT_LIFETIME_TOO_LONG,
    GRANT_NOT_FOR_THIS_ROBOT,
    GRANT_OPERATOR_NOT_TRUSTED,
    GRANT_SCOPE_FIELD,
    GRANT_STATUS_INVALID,
    GRANT_TASKS_FIELD,
    OUTSIDE_GRANT,
    scope_narrowing_problem,
    STATUS_CHECKED,
    STATUS_NOT_LISTED,
    StatusListSource,
    tasks_narrowing_problem,
)
from .replaystore import FileReplayStore


def _earliest_end_ns(held: Any, need_valid_until: bool) -> Optional[int]:
    """
    Return the earliest end time of a document, in nanoseconds since the epoch.

    That is the earliest of its ``validUntil`` and every proof's ``expires``.
    None when it has neither, which only a document that may leave
    ``validUntil`` out can have. Raises when a time cannot be read, or when
    ``validUntil`` is needed and missing. The same rule as the verifier's, kept
    here so this package runs with every vouch-protocol it supports.
    """
    proof = held.get('proof')
    proofs = proof if isinstance(proof, list) else [proof]
    times = [held['validUntil']] if need_valid_until or 'validUntil' in held else []
    times += [p['expires'] for p in proofs if isinstance(p, dict) and 'expires' in p]
    return min(timefmt.parse_protocol_time_ns(t) for t in times) if times else None


def _has_ended(credential: Dict[str, Any], now: datetime, clock_skew_seconds: int) -> bool:
    """
    Return whether a verified request has ended by ``now``.

    It has ended when its own ``validUntil``, that of any grant in its
    delegation chain, or the ``expires`` of a proof on one of them, plus the
    clock skew, is past. One that cannot be read counts as ended. The same rule
    as the verifier's.
    """
    latest = timefmt.datetime_to_ns(now) - timefmt.check_clock_skew(clock_skew_seconds) * 10**9
    try:
        subject = credential.get('credentialSubject')
        chain = subject.get('delegationChain') if isinstance(subject, dict) else None
        links = chain if isinstance(chain, list) else []
        for held in (credential, *(link['parentCredential'] for link in links)):
            end = _earliest_end_ns(held, need_valid_until=True)
            if end is None or end < latest:
                return True
    except (timefmt.ProtocolTimeError, AttributeError, KeyError, TypeError, ValueError):
        return True
    return False


def _list_end_ns(held: Any, clock_skew_seconds: int) -> Optional[int]:
    """
    Return the last moment a status list still counts, in nanoseconds.

    That is its ``validUntil`` or the ``expires`` of a proof on it, the
    earliest, plus the clock skew. None for a list with neither. One whose time
    cannot be read counts as ended already (0). The verifier's rule.
    """
    skew = int(timefmt.check_clock_skew(clock_skew_seconds) * 10**9)
    try:
        end = _earliest_end_ns(held, need_valid_until=False)
    except (timefmt.ProtocolTimeError, AttributeError, KeyError, TypeError, ValueError):
        return 0
    return None if end is None else end + skew


class _ReadLists:
    """A status list source that keeps every list it hands on."""

    def __init__(self, source: Any) -> None:
        self._source = source
        self.read: List[Any] = []

    def get(self, url: str) -> Any:
        found = self._source.get(url)
        self.read.append(found)
        return found


def _blackbox_entry_hash(entry: Dict[str, Any]) -> str:
    """
    Return a black-box entry's hash, as the robotics profile links entries.

    It is the multibase (base64url) SHA-256 of the JCS form of the entry without
    its ``entryHash``. Used to check a log one line at a time.
    """
    clean = {k: v for k, v in entry.items() if k != 'entryHash'}
    digest = hashlib.sha256(_canonicalize(clean)).digest()
    return 'u' + base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


ALLOWED_EVENT = 'actuation_allowed'
DENIED_EVENT = 'actuation_denied'
PROVENANCE_EVENT = 'provenance_recorded'

#: Fields a proposed-action payload may carry. Anything else is ignored.
ACTION_FIELDS = ('action_id', 'task', 'force_n', 'speed_mps', 'near_humans', 'zone', 'time_hm')

#: The intent action a signed action request carries.
REQUEST_ACTION = 'actuate'
#: The intent resource a signed action request names unless configured otherwise.
DEFAULT_REQUEST_RESOURCE = 'ros2:actuator/action'
#: The intent field that holds the physical action itself.
REQUEST_ACTION_FIELD = 'physicalAction'
#: The longest validity window the gate accepts on a signed request, in seconds.
DEFAULT_MAX_REQUEST_SECONDS = 60

#: Why a request carrying an ML-DSA-44 proof is refused when no ML-DSA-44 key
#: is configured for its signer (``post_quantum_keys``).
#: How vouch.verifier.verify refuses a credential with an ML-DSA proof and
#: no ML-DSA key for its signer (it used to raise MissingMLDSAKeyError).
_VERIFY_NO_MLDSA_KEY = 'no ML-DSA key to check the post-quantum proof with'

REQUEST_NO_PQ_KEY = (
    'request carries a post-quantum proof, and no ML-DSA-44 key is configured for its signer'
)
#: How long a planner's signed request stays valid unless it says otherwise.
DEFAULT_REQUEST_VALID_SECONDS = 30
#: Refusal for a request signed before the gate started, when the gate keeps
#: its replay memory in memory only and so cannot tell a replay from a first use.
REQUEST_PREDATES_GATE = 'request_predates_gate_start'


#: Black-box event for unauthenticated denials past the rate, by count.
SUPPRESSED_EVENT = 'denials_suppressed'
#: Black-box entries and decisions kept in memory by default.
DEFAULT_MEMORY_ENTRIES = 1000
#: Unauthenticated denials recorded one by one per second (burst: twice that).
DEFAULT_UNAUTHENTICATED_DENIALS_PER_SECOND = 50.0


class _LogTail:
    """
    Keep only the newest ``maxlen`` entries of the black box's entry list.

    ``len()`` is the number of entries ever appended, so the black box keeps
    numbering them from zero; ``dropped_head`` is the hash of the last entry
    that left memory, which the first entry kept links to.
    """

    def __init__(self, maxlen: int) -> None:
        self.items: Deque[Dict[str, Any]] = deque()
        self.maxlen = maxlen
        self.total = 0
        self.dropped_head = ''

    def append(self, entry: Dict[str, Any]) -> None:
        self.items.append(entry)
        self.total += 1
        while len(self.items) > self.maxlen:
            self.dropped_head = self.items.popleft()['entryHash']

    def __len__(self) -> int:
        return self.total

    def __iter__(self) -> Iterator[Dict[str, Any]]:
        return iter(self.items)

    def __getitem__(self, index: int) -> Dict[str, Any]:
        return self.items[index]


class _TokenBucket:
    """``rate`` tokens a second, up to twice that saved up."""

    def __init__(self, rate: float, clock: Callable[[], float]) -> None:
        self.rate = rate
        self.capacity = 2.0 * rate
        self.tokens = self.capacity
        self.clock = clock
        self.last = clock()

    def take(self) -> bool:
        now = self.clock()
        self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


def _last_log_line(path: str) -> Optional[str]:
    """
    Return the last whole line of a JSONL file, reading from the end.

    A trailing piece with no newline (a write cut off by a crash) is truncated
    away.
    """
    try:
        handle = open(path, 'r+b')
    except FileNotFoundError:
        return None
    with handle:
        handle.seek(0, os.SEEK_END)
        end = handle.tell()
        data = b''
        position = end
        while position > 0:
            step = min(65536, position)
            position -= step
            handle.seek(position)
            data = handle.read(step) + data
            if data.count(b'\n') >= 2 or position == 0:
                break
        if not data:
            return None
        if not data.endswith(b'\n'):
            cut = data.rfind(b'\n')
            keep = position + cut + 1 if cut >= 0 else 0
            handle.truncate(keep)
            data = data[: cut + 1] if cut >= 0 else b''
        lines = [line for line in data.split(b'\n') if line.strip()]
        return lines[-1].decode('utf-8', errors='replace') if lines else None


def _no_duplicate_members(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'member {key!r} named twice')
        out[key] = value
    return out


def verify_blackbox_file(path: str) -> Tuple[bool, Optional[str], int, str]:
    """
    Check a black-box log file line by line, in constant memory.

    There is no size cap. Returns ``(ok, problem, entries, head)``.

    Every entry must take the next sequence number, link to the entry before
    it and hash to what it says. A file written over several runs of the gate
    is one chain: each run continues from the last entry the run before it
    wrote, and each run starts with its own ``provenance_recorded`` entry.
    Needs no key.
    """
    try:
        handle = open(path, 'r', encoding='utf-8')
    except OSError as exc:
        return False, f'cannot read {path}: {exc}', 0, ''
    with handle:
        try:
            return _check_blackbox_lines(handle)
        except UnicodeDecodeError:
            return False, 'the file is not UTF-8 text', 0, ''


def _check_blackbox_lines(handle: Any) -> Tuple[bool, Optional[str], int, str]:
    prev = _BLACKBOX_GENESIS
    seq = 0
    count = 0
    for number, line in enumerate(handle, start=1):
        if not line.strip():
            continue
        try:
            # A member named twice is no entry: JSON readers differ on it.
            entry = json.loads(line, object_pairs_hook=_no_duplicate_members)
        except (ValueError, RecursionError):
            return False, f'line {number} is not an entry', count, prev
        # The sequence number is a whole number, compared exactly: true or
        # 1.0 is not 1.
        number_seq = entry.get('seq') if isinstance(entry, dict) else None
        if type(number_seq) is not int or number_seq != seq:
            return False, f'line {number}: sequence is not {seq}', count, prev
        if entry.get('prevHash') != prev:
            return False, f'line {number}: does not link to the entry before it', count, prev
        try:
            expected = _blackbox_entry_hash(entry)
        except Exception:  # noqa: BLE001 - an entry that cannot be hashed is not valid
            return False, f'line {number}: cannot be hashed', count, prev
        if entry.get('entryHash') != expected:
            return False, f'line {number}: entryHash mismatch (tampered)', count, prev
        prev = expected
        seq += 1
        count += 1
    return True, None, count, prev


class ActionGateError(Exception):
    """Raised on malformed gate configuration or an unparsable action payload."""


def multibase_sha256(data: bytes) -> str:
    """Multibase (base64url) SHA-256, the hash form Vouch credentials carry."""
    digest = hashlib.sha256(data).digest()
    return 'u' + base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


@dataclass
class ProposedAction:
    """One action a planner proposes, before the gate has ruled on it."""

    action_id: str = ''
    task: str = ''
    force_n: Optional[float] = None
    speed_mps: Optional[float] = None
    #: True or False when the planner said; None when it did not, which is
    #: checked as if a person were near.
    near_humans: Optional[bool] = None
    zone: Optional[str] = None
    time_hm: Optional[str] = None
    #: The payload as it arrived. Keys the gate does not read pass through to
    #: the actuators; the fields it checks are republished in their checked form.
    raw: Dict[str, Any] = field(default_factory=dict)
    #: Whether the planner said ``near_humans``, so a scope with a near-humans
    #: speed cap can tell "said no" from "said nothing". Left as None, it is
    #: worked out from ``near_humans``: given when that is True or False.
    near_humans_given: Optional[bool] = None

    def __post_init__(self) -> None:
        if self.near_humans is None:
            self.near_humans_given = False
        elif self.near_humans_given is None:
            self.near_humans_given = True

    def checked_near_humans(self) -> Optional[bool]:
        """
        Return the ``near_humans`` value the gate checked.

        That is the planner's value, or None when it did not say (checked as near).
        """
        return self.near_humans if self.near_humans_given else None

    def normalised(self) -> Dict[str, Any]:
        """
        Return the payload to republish.

        It holds every field the gate checked, at the top level, under its
        camelCase name (``speedMps``) and with the value it checked. Every other key the planner
        sent goes, unchanged, under one ``extra`` object.

        So the top level holds only checked values. A key that looks like a
        checked field (``SPEEDMPS``, ``speed``, ``limits.speedMps``, a
        look-alike Unicode spelling) can only ever appear inside ``extra``,
        which actuators must not read limits from. Keys starting with
        ``vouch`` (any case) are dropped: only the gate sets those.
        """
        out: Dict[str, Any] = {}
        for name in ACTION_FIELDS:
            value = getattr(self, name)
            if name == 'near_humans' and not self.near_humans_given:
                continue
            if value is not None and not (name in ('action_id', 'task') and value == ''):
                out[_camel(name)] = value
        extra = {
            key: value
            for key, value in self.raw.items()
            if key not in ACTION_FIELDS and key not in _CAMEL_FIELDS and not _is_gate_key(key)
        }
        if extra:
            out[EXTRA_FIELD] = extra
        return out

    def to_physical_action(self) -> PhysicalAction:
        """
        Return the ``PhysicalAction`` the scope gate checks.

        A payload that left ``near_humans`` out is checked as if a person were near.
        """
        return PhysicalAction(
            force_n=self.force_n,
            speed_mps=self.speed_mps,
            near_humans=self.checked_near_humans(),
            zone=self.zone,
            time_hm=self.time_hm,
        )


@dataclass
class Decision:
    """The gate's ruling on one proposed action, plus its black-box entry."""

    action: ProposedAction
    allowed: bool
    reasons: List[str]
    entry: Dict[str, Any]
    #: For a signed request: the planner DID that signed it, when it was trusted.
    planner: Optional[str] = None
    #: For a signed request: the request credential's id, as it arrived.
    request_id: Optional[str] = None
    #: For a request under a grant: the operator the verified chain starts at.
    operator: Optional[str] = None

    @property
    def event(self) -> str:
        return ALLOWED_EVENT if self.allowed else DENIED_EVENT

    def actuator_payload(self) -> Dict[str, Any]:
        """Return what to republish on the actuator topic. Allowed actions only."""
        if not self.allowed:
            raise ActionGateError('denied actions are never republished to actuators')
        payload = self.action.normalised()
        payload['vouchEntryHash'] = self.entry['entryHash']
        if self.planner:
            payload['vouchPlanner'] = self.planner
        if self.request_id:
            payload['vouchRequestId'] = self.request_id
        if self.operator:
            payload['vouchOperator'] = self.operator
        return payload

    def denial_payload(self) -> Dict[str, Any]:
        """Return what to publish on the denial topic. Denied actions only."""
        if self.allowed:
            raise ActionGateError('allowed actions carry no denial payload')
        # A denied action's text was never vouched for: show it bounded.
        payload = {
            'actionId': shown(self.action.action_id),
            'task': shown(self.action.task),
            'zone': shown(self.action.zone),
            'speedMps': self.action.speed_mps,
            'forceN': self.action.force_n,
            'nearHumans': self.action.checked_near_humans(),
            'reasons': list(self.reasons),
            'vouchEntryHash': self.entry['entryHash'],
        }
        if self.request_id:
            payload['requestId'] = self.request_id
        return payload


def parse_action(payload: Any) -> ProposedAction:
    """
    Parse a proposed-action payload into a :class:`ProposedAction`.

    Accepts a JSON string (what the node receives on a ``std_msgs/String``
    topic) or an already-decoded mapping. Each field has one name, in
    camelCase: ``actionId``, ``task``, ``forceN``, ``speedMps``,
    ``nearHumans``, ``zone`` and ``timeHm``. A field sent under its old
    snake_case name (``speed_mps``) is refused with the name to use, so the
    value the gate checks is the only one an actuator can see. An empty string
    is refused too, and so is a number that is not finite (NaN, infinity) or a
    ``nearHumans`` that is not a JSON boolean. Keys the gate does not read are
    kept in ``raw`` and pass through to the actuators.
    """
    if isinstance(payload, (bytes, bytearray)):
        payload = bytes(payload).decode('utf-8', errors='replace')
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (ValueError, RecursionError) as exc:
            # JSONDecodeError, an integer past Python's digit limit, or nesting
            # too deep to parse: all refused, never raised past the gate.
            raise ActionGateError(
                f'proposed action is not valid JSON: {type(exc).__name__}'
            ) from exc
    if not isinstance(payload, dict):
        raise ActionGateError(
            f'proposed action must be a JSON object, got {type(payload).__name__}'
        )

    refuse_old_field_names(payload)

    def _value(key: str) -> Tuple[bool, Any]:
        name = _camel(key)
        if name not in payload:
            return False, None
        value = payload[name]
        if isinstance(value, str) and value.strip() == '':
            raise ActionGateError(f'field {name!r} is an empty string')
        return value is not None, value

    def _num(key: str) -> Optional[float]:
        given, value = _value(key)
        if not given:
            return None
        name = _camel(key)
        if isinstance(value, bool):
            raise ActionGateError(f'field {name!r} is not a number: {value!r}')
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ActionGateError(f'field {name!r} is not a number: {value!r}') from exc
        if not math.isfinite(number):
            raise ActionGateError(f'field {name!r} is not a finite number: {value!r}')
        return number

    def _str(key: str) -> Optional[str]:
        given, value = _value(key)
        return str(value) if given else None

    given_near, near = _value('near_humans')
    if given_near and type(near) is not bool:
        raise ActionGateError(f"field 'nearHumans' is not true or false: {near!r}")

    return ProposedAction(
        action_id=_str('action_id') or '',
        task=_str('task') or '',
        force_n=_num('force_n'),
        speed_mps=_num('speed_mps'),
        near_humans=bool(near) if given_near else None,
        zone=_str('zone'),
        time_hm=_str('time_hm'),
        raw=dict(payload),
        near_humans_given=given_near,
    )


#: The one object the planner's unchecked keys are republished under.
EXTRA_FIELD = 'extra'

#: Longest caller-supplied text (an issuer, a request id) the gate writes into
#: a reason, a log line or the black box as it is.
SHOWN_LIMIT = 160


def shown(value: Any, limit: int = SHOWN_LIMIT) -> Optional[str]:
    """
    Return ``value`` if it is short, plain printable text.

    Anything else, or text over ``limit`` characters, becomes a fixed-size
    stand-in that still identifies it (``<unprintable sha256:...>``), so a
    caller cannot write extra log lines or megabytes through a field. None stays
    None.
    """
    if value is None:
        return None
    text = value if isinstance(value, str) else repr(value)
    if len(text) <= limit and all(' ' <= ch <= '~' for ch in text):
        return text
    digest = hashlib.sha256(text.encode('utf-8', errors='replace')).hexdigest()[:16]
    return f'<unprintable sha256:{digest}>'


def _is_gate_key(key: Any) -> bool:
    """Check for a key only the gate may set (``vouch...``, any case or width)."""
    import unicodedata

    if not isinstance(key, str):
        return False
    folded = unicodedata.normalize('NFKC', key).casefold()
    folded = ''.join(ch for ch in folded if unicodedata.category(ch) != 'Cf')
    return folded.startswith('vouch')


def _camel(snake: str) -> str:
    head, *rest = snake.split('_')
    return head + ''.join(part.title() for part in rest)


_CAMEL_FIELDS = frozenset(_camel(name) for name in ACTION_FIELDS)


def refuse_old_field_names(action: Dict[str, Any]) -> None:
    """
    Refuse an action field sent under its old snake_case name.

    Each field has one name, in camelCase. ``speed_mps`` is refused with
    ``speed_mps was renamed: use speedMps``, never read and never passed on.
    """
    for name in ACTION_FIELDS:
        camel = _camel(name)
        if camel != name and name in action:
            raise ActionGateError(f'{name} was renamed: use {camel}')


#: The action field each scope dimension reads. An action that leaves out a
#: field a scope limits is refused (``field_missing``), never let through.
#: The scope check gives that reason for every field but ``near_humans``;
#: the gate adds that one (see :func:`missing_fields`).
SCOPE_FIELDS = (
    ('maxForceN', 'force_n'),
    ('maxSpeedMps', 'speed_mps'),
    ('maxSpeedNearHumansMps', 'speed_mps'),
    ('maxSpeedNearHumansMps', 'near_humans'),
    ('allowedZones', 'zone'),
    ('shiftWindows', 'time_hm'),
)

#: Reason prefix for an action that leaves out a field a scope limits.
FIELD_MISSING = 'field_missing'


def missing_fields(scopes: Sequence[Dict[str, Any]], action: ProposedAction) -> List[str]:
    """
    Return the ``field_missing`` reason the gate adds to the scope check.

    The scope check already refuses an action that leaves out a force, speed,
    zone or time a scope limits. The gate is stricter about one more field: a
    payload that leaves ``near_humans`` out, under a scope with a near-humans
    speed cap, is refused here, where the plain check would treat it as near.
    """
    if action.near_humans_given:
        return []
    if any('maxSpeedNearHumansMps' in scope for scope in scopes if isinstance(scope, dict)):
        return [f'{FIELD_MISSING}: near_humans']
    return []


def build_scope(
    *,
    max_force_n: Optional[float] = None,
    max_speed_mps: Optional[float] = None,
    max_speed_near_humans_mps: Optional[float] = None,
    allowed_zones: Optional[Sequence[str]] = None,
    shift_windows: Optional[Sequence[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """
    Build a bare physicalScope object from flat parameters.

    A negative cap means "unset": ROS 2 parameters have no null, so a launch
    file signals "do not bound this dimension" with a negative number.
    """
    scope: Dict[str, Any] = {}
    if max_force_n is not None and max_force_n >= 0:
        scope['maxForceN'] = float(max_force_n)
    if max_speed_mps is not None and max_speed_mps >= 0:
        scope['maxSpeedMps'] = float(max_speed_mps)
    if max_speed_near_humans_mps is not None and max_speed_near_humans_mps >= 0:
        scope['maxSpeedNearHumansMps'] = float(max_speed_near_humans_mps)
    if allowed_zones:
        scope['allowedZones'] = [str(zone) for zone in allowed_zones]
    if shift_windows:
        scope['shiftWindows'] = [dict(window) for window in shift_windows]
    if not scope:
        raise ActionGateError(
            'physical scope is empty: an unbounded gate would allow every action; '
            'set at least one of max_force_n / max_speed_mps / '
            'max_speed_near_humans_mps / allowed_zones / shift_windows'
        )
    return scope


def load_signer(
    private_key_jwk: str = '', did: str = '', *, key_file: str = ''
) -> Tuple[Signer, str, str]:
    """
    Build the robot's signer. Returns ``(signer, did, public_key_jwk)``.

    The private key comes from ``private_key_jwk`` or from ``key_file``,
    never both. A file keeps the key out of launch arguments, process
    listings and parameter dumps. Either one is a Vouch Protocol key file,
    which holds both of the robot's keys (Ed25519 and ML-DSA): the robot
    signs what it publishes with two proofs. ``vouch keys convert
    --from-keystore <DID> --out robot.key`` writes one. A bare Ed25519 JWK
    holds no ML-DSA key: :class:`ActionGateCore` then refuses to start, with
    a message that says so.

    With no key material an ephemeral identity with both keys is generated
    so a bench run works out of the box; the caller is expected to say so
    loudly, since an ephemeral key makes the attestation unverifiable after
    the process exits.
    """
    if private_key_jwk and key_file:
        raise ActionGateError(
            'set identity.private_key_jwk or identity.private_key_file, not both'
        )
    if key_file:
        try:
            with open(key_file, 'r', encoding='utf-8') as handle:
                private_key_jwk = handle.read().strip()
        except OSError as exc:
            raise ActionGateError(f'cannot read the robot key file {key_file}: {exc}') from exc
        if not private_key_jwk:
            raise ActionGateError(f'the robot key file {key_file} is empty')
    if private_key_jwk and did:
        signer = _robot_signer(private_key_jwk, did)
        try:
            public_key_jwk = signer.get_public_key_jwk()
        except Exception:  # noqa: BLE001 - a backend may not expose the public JWK
            public_key_jwk = ''
        if not isinstance(public_key_jwk, str):
            public_key_jwk = json.dumps(public_key_jwk)
        return signer, did, public_key_jwk
    if private_key_jwk or did:
        raise ActionGateError('identity.private_key_jwk and identity.did must be set together')
    keypair = generate_identity(domain='robot.local')
    return Signer.from_keypair(keypair), keypair.did, keypair.public_key_jwk


def _robot_signer(text: str, did: str) -> Signer:
    """Return the robot's signer from its key text: a key file with both keys."""
    from vouch.keys.source import KeySourceError, KeySpec, load_keys

    try:
        private_jwk, named, mldsa, _slhdsa = load_keys(KeySpec('inline', text))
    except KeySourceError as exc:
        raise ActionGateError(f'the robot key is not readable: {exc}') from None
    if named is not None and named != did:
        raise ActionGateError(f'the robot key file is for {named}, and identity.did is {did}')
    return Signer(private_key=private_jwk, did=did, mldsa_keypair=mldsa)


#: Why the gate does not start with a robot key that holds no ML-DSA key.
ROBOT_NO_MLDSA_KEY = (
    'the robot key holds no ML-DSA key: the robot signs what it publishes with two '
    'signatures, Ed25519 and ML-DSA. Give a Vouch Protocol key file that holds both '
    '(vouch keys convert --from-keystore <DID> --out robot.key writes one)'
)


def load_blackbox_key(key_hex: str = '', key_file: str = '') -> bytes:
    """
    Resolve the 32-byte AES-256 black-box key from a hex parameter or a file.

    With neither set an ephemeral key is generated: the chain is still
    tamper-evident to anyone, but nobody can decrypt the payloads afterwards.
    """
    if key_hex and key_file:
        raise ActionGateError('set blackbox.key_hex or blackbox.key_file, not both')
    if key_file:
        with open(key_file, 'rb') as handle:
            raw = handle.read().strip()
        key_hex = raw.decode('ascii')
    if not key_hex:
        return os.urandom(32)
    try:
        key = binascii.unhexlify(key_hex)
    except (binascii.Error, ValueError) as exc:
        raise ActionGateError(f'black-box key is not valid hex: {exc}') from exc
    if len(key) != 32:
        raise ActionGateError(f'black-box key must be 32 bytes (64 hex chars), got {len(key)}')
    return key


def sign_action_request(
    signer: Signer,
    *,
    robot_did: str,
    action: Dict[str, Any],
    resource: str = DEFAULT_REQUEST_RESOURCE,
    valid_seconds: int = DEFAULT_REQUEST_VALID_SECONDS,
    valid_from: Optional[datetime] = None,
    parent_credential: Any = None,
) -> Dict[str, Any]:
    """
    Sign one proposed action as a planner, for the gate in front of ``robot_did``.

    The result is a Vouch credential whose intent is ``actuate`` on
    ``robot_did``, naming ``resource``, with the physical action under
    ``physicalAction``. Publish it as JSON on the gate's proposed-action topic.
    Keep ``valid_seconds`` short: the gate refuses a request whose window is
    longer than its ``request.max_valid_seconds``.

    A planner the gate does not list passes the operator's grant (or grant
    chain, root first) as ``parent_credential``; see :func:`sign_operator_grant`.
    """
    if not isinstance(action, dict):
        raise ActionGateError('the action to sign must be a JSON object')
    refuse_old_field_names(action)
    intent = {
        'action': REQUEST_ACTION,
        'target': robot_did,
        'resource': resource,
        REQUEST_ACTION_FIELD: dict(action),
    }
    return signer.sign(
        intent=intent,
        valid_seconds=valid_seconds,
        valid_from=valid_from,
        parent_credential=parent_credential,
    )


def _parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + '+00:00' if value.endswith('Z') else value
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment


def trusted_key_for(did: str, key: Any) -> Any:
    """
    Return the public key to check a planner's signature with.

    A did:key planner carries its own key, so its entry may leave the key
    empty. Any other DID needs its key listed (a Multikey or a public JWK).
    """
    if key:
        return key
    prefix = len('did:key:')
    if did.startswith('did:key:') and len(did) > prefix:
        return did[prefix:]
    raise ActionGateError(f'trusted planner {did} needs a public key (only a did:key may omit it)')


def sign_operator_grant(
    operator: Signer,
    *,
    planner_did: str,
    robot_did: str,
    physical_scope: Optional[Dict[str, Any]] = None,
    allowed_tasks: Optional[Sequence[str]] = None,
    resource: str = DEFAULT_REQUEST_RESOURCE,
    valid_seconds: int = 8 * 60 * 60,
    valid_from: Optional[datetime] = None,
    credential_status: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Sign a grant, as an operator, that lets ``planner_did`` drive ``robot_did``.

    The planner passes the grant as ``parent_credential=`` to :func:`sign_action_request`.
    ``physical_scope`` (same shape as the gate's scope) and ``allowed_tasks``
    narrow what the planner may ask for; they can only narrow the robot's own
    limits. Keep ``valid_seconds`` short: an offline robot cannot see a
    revocation, so the grant's lifetime is the longest a revoked planner can
    keep driving it. ``credential_status`` (from
    ``vouch.status.list.build_status_list_entry``) makes the grant revocable
    for robots that can reach the list.
    """
    intent: Dict[str, Any] = {
        'action': REQUEST_ACTION,
        'target': robot_did,
        'resource': resource,
        'delegatee': planner_did,
    }
    if physical_scope is not None:
        intent[GRANT_SCOPE_FIELD] = dict(physical_scope)
    if allowed_tasks is not None:
        intent[GRANT_TASKS_FIELD] = [str(task) for task in allowed_tasks]
    return operator.sign(
        intent=intent,
        valid_seconds=valid_seconds,
        valid_from=valid_from,
        credential_status=credential_status,
    )


def _is_did_key(did: str) -> bool:
    return did.startswith('did:key:') and len(did) > len('did:key:')


class RequestVerifier:
    """
    Checks that a proposed action is a signed action request the gate should honour.

    A request is honoured in one of two ways.

    **From a listed planner.** Its issuer is on ``trusted_planners`` and its
    signature verifies under that planner's listed key.

    **Under an operator's grant.** It carries a delegation grant chain whose
    first grant was signed by an operator on ``trusted_operators``. The SDK's
    grant chain check verifies the chain from that operator down (every
    grant signed, bound to the one above it, and no broader than it) before
    the request's own issuer is looked at. Then the gate adds its own rules:
    no grant may be valid for longer than ``max_grant_valid_seconds``; a
    grant's ``physicalScope`` and ``allowedTasks`` may only narrow the robot's
    scope and each earlier grant; a grant with a ``credentialStatus`` is
    checked against its status list when the list can be reached (an offline
    robot relies on the short lifetime instead).

    Either way, the request must also be inside its validity window, valid for
    no longer than ``max_valid_seconds``, never seen before (``replay_store_path``
    keeps that memory in a file, so it survives a restart; with no store and no
    path, a request signed before the gate started is refused), and its intent
    must be ``actuate`` on this robot and the configured resource, with a
    ``physicalAction`` object.

    The robot's scope check stays in :class:`ActionGateCore`; the grant scopes
    found here are handed back so the core checks the action against them too.
    """

    def __init__(
        self,
        *,
        trusted_planners: Optional[Dict[str, Any]] = None,
        robot_did: str,
        resource: str = DEFAULT_REQUEST_RESOURCE,
        max_valid_seconds: int = DEFAULT_MAX_REQUEST_SECONDS,
        clock_skew_seconds: int = 30,
        replay_store: Any = None,
        now: Optional[Callable[[], datetime]] = None,
        trusted_operators: Optional[Dict[str, Any]] = None,
        max_grant_valid_seconds: int = DEFAULT_MAX_GRANT_SECONDS,
        robot_scope: Optional[Dict[str, Any]] = None,
        status_source: Optional[StatusListSource] = None,
        fail_closed_on_unreachable_status: bool = False,
        replay_store_path: str = '',
        post_quantum_keys: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not trusted_planners and not trusted_operators:
            raise ActionGateError(
                'a request verifier needs at least one trusted planner or operator'
            )
        if not robot_did:
            raise ActionGateError('a request verifier needs the robot DID requests must name')
        if int(max_valid_seconds) <= 0:
            raise ActionGateError('max_valid_seconds must be above zero')
        # The replay store remembers a request for its whole validity window
        # only up to the replay window: a longer-lived request could be
        # accepted twice.
        if int(max_valid_seconds) > DEFAULT_MAX_REPLAY_WINDOW_SECONDS:
            raise ActionGateError(
                'max_valid_seconds must be at most '
                f'{int(DEFAULT_MAX_REPLAY_WINDOW_SECONDS)} (12 hours), so every request '
                'the gate accepts is accepted once'
            )
        if int(max_grant_valid_seconds) <= 0:
            raise ActionGateError('max_grant_valid_seconds must be above zero')
        self.trusted = {
            did: trusted_key_for(did, key) for did, key in (trusted_planners or {}).items()
        }
        self.operators = {
            did: trusted_key_for(did, key) for did, key in (trusted_operators or {}).items()
        }
        #: ML-DSA-44 public keys by DID (planners and operators). A DID listed
        #: here must sign with the post-quantum proof set as well.
        self.post_quantum_keys = dict(post_quantum_keys or {})
        self.robot_did = robot_did
        self.resource = resource
        self.max_valid_seconds = int(max_valid_seconds)
        self.max_grant_valid_seconds = int(max_grant_valid_seconds)
        self.clock_skew_seconds = int(clock_skew_seconds)
        if replay_store is not None and replay_store_path:
            raise ActionGateError('pass replay_store or replay_store_path, not both')
        #: With only an in-memory store, requests signed before this gate
        #: started are refused (see :meth:`_restart_problem`).
        self.not_before: Optional[datetime] = None
        if replay_store is not None:
            self.replay_store = replay_store
        elif replay_store_path:
            try:
                self.replay_store = FileReplayStore(replay_store_path)
            except ReplayStoreError as exc:
                raise ActionGateError(str(exc)) from exc
        else:
            self.replay_store = MemoryReplayStore()
            started = now() if now is not None else datetime.now(timezone.utc)
            self.not_before = started.replace(microsecond=0)
        self.robot_scope = dict(robot_scope) if robot_scope else None
        self.status_source = status_source if status_source is not None else StatusListSource()
        self.fail_closed_on_unreachable_status = bool(fail_closed_on_unreachable_status)
        self._now = now

    def _moment(self) -> datetime:
        return self._now() if self._now is not None else datetime.now(timezone.utc)

    def close(self) -> None:
        """Release the replay store (its file lock, for a persistent one)."""
        close = getattr(self.replay_store, 'close', None)
        if callable(close):
            close()

    def _pq_key(self, did: str) -> Any:
        return self.post_quantum_keys.get(did)

    def _key_for(self, did: str) -> Any:
        if did in self.operators:
            return self.operators[did]
        if did in self.trusted:
            return self.trusted[did]
        if _is_did_key(did):
            prefix = len('did:key:')
            return did[prefix:]
        return None

    def check(self, payload: Any) -> Tuple[Optional[ProposedAction], List[str], Dict[str, Any]]:
        """
        Check one request. Returns ``(action, reasons, info)``.

        ``action`` is the verified physical action when ``reasons`` is empty.
        ``info`` carries the planner DID and request id when they could be read,
        for the black box and the denial message, and for a request under a
        grant: the operator, the grant scopes and tasks, and the status outcome.
        """
        info: Dict[str, Any] = {}
        credential = payload
        if isinstance(credential, (bytes, bytearray)):
            try:
                credential = bytes(credential).decode('utf-8')
            except UnicodeDecodeError:
                return None, ['request is not valid JSON'], info
        # The SDK hands the core the text as received, and the action is read
        # from the verified passport, so a member named twice is refused.
        received = credential if isinstance(credential, str) else None
        if isinstance(credential, str):
            try:
                credential = json.loads(credential)
            except (ValueError, RecursionError):
                return None, ['request is not valid JSON'], info
        if not isinstance(credential, dict):
            return None, ['request is not a signed Vouch credential'], info

        request_id = credential.get('id')
        if isinstance(request_id, str):
            info['requestId'] = shown(request_id)
        issuer = credential.get('issuer')
        if isinstance(issuer, dict):
            issuer = issuer.get('id')
        if not isinstance(issuer, str) or not issuer:
            return None, ['request names no issuer'], info
        info['issuer'] = shown(issuer)

        subject = credential.get('credentialSubject')
        chain = subject.get('delegationChain') if isinstance(subject, dict) else None
        if chain is not None and chain != []:
            return self._check_granted(credential, issuer, chain, info, received)
        if issuer not in self.trusted:
            return None, [f'planner not trusted: {shown(issuer)}'], info

        refusal = self._window_problem(credential)
        if refusal:
            return None, [refusal], info
        try:
            outcome = verify_credential(
                received if received is not None else credential,
                public_key=self.trusted[issuer],
                mldsa_key_resolver=self._pq_key,
                allow_did_resolution=False,
                check_status=False,
                replay_store=self.replay_store,
                expected_resource=self.resource,
                clock_skew_seconds=self.clock_skew_seconds,
                now=self._now() if self._now is not None else None,
            )
        except MissingMLDSAKeyError:
            return None, [REQUEST_NO_PQ_KEY], info
        if not outcome.valid and outcome.reason == _VERIFY_NO_MLDSA_KEY:
            return None, [REQUEST_NO_PQ_KEY], info
        if not outcome.valid:
            return None, [f'request refused: {shown(outcome.reason, 512)}'], info
        refusal = self._restart_problem(credential)
        if refusal:
            return None, [refusal], info
        info['planner'] = issuer
        info['via'] = 'planner'
        return self._read_intent(outcome, info)

    # -- shared steps --------------------------------------------------------

    def _restart_problem(self, credential: Dict[str, Any]) -> Optional[str]:
        """
        With an in-memory replay store, refuse a request older than this gate.

        The store forgets every request when the gate restarts, so a request
        accepted before the restart could otherwise be accepted again. A
        persistent store (``replay_store_path``) remembers across restarts
        and needs no such rule.
        """
        if self.not_before is None:
            return None
        valid_from = _parse_time(credential.get('validFrom'))
        if valid_from is None or valid_from < self.not_before:
            return REQUEST_PREDATES_GATE
        return None

    def _window_problem(self, credential: Dict[str, Any]) -> Optional[str]:
        valid_from = _parse_time(credential.get('validFrom'))
        valid_until = _parse_time(credential.get('validUntil'))
        if valid_from is None or valid_until is None:
            return 'request has no readable validity window'
        if valid_until - valid_from > timedelta(seconds=self.max_valid_seconds):
            return (
                'request is valid for too long: '
                f'{int((valid_until - valid_from).total_seconds())} s > '
                f'{self.max_valid_seconds} s'
            )
        return None

    def _read_intent(
        self, outcome: Any, info: Dict[str, Any]
    ) -> Tuple[Optional[ProposedAction], List[str], Dict[str, Any]]:
        intent = outcome.passport.intent if outcome.passport is not None else {}
        if intent.get('action') != REQUEST_ACTION:
            return None, [f'request intent is not {REQUEST_ACTION!r}'], info
        if intent.get('target') != self.robot_did:
            return None, ['request is signed for a different robot'], info
        physical = intent.get(REQUEST_ACTION_FIELD)
        if not isinstance(physical, dict):
            return None, [f'request carries no {REQUEST_ACTION_FIELD} object'], info
        try:
            action = parse_action(physical)
        except ActionGateError as exc:
            return None, [str(exc)], info
        return action, [], info

    # -- requests under an operator grant -------------------------------------

    def _check_granted(
        self,
        credential: Dict[str, Any],
        issuer: str,
        chain: Any,
        info: Dict[str, Any],
        received: Optional[str] = None,
    ) -> Tuple[Optional[ProposedAction], List[str], Dict[str, Any]]:
        info['via'] = 'grant'
        if not isinstance(chain, list) or not all(isinstance(link, dict) for link in chain):
            return None, [GRANT_CHAIN_MALFORMED], info
        root = chain[0].get('issuer')
        if isinstance(root, dict):
            root = root.get('id')
        if not isinstance(root, str) or not root:
            return None, [GRANT_CHAIN_MALFORMED], info
        info['operator'] = shown(root)
        if root not in self.operators:
            return None, [GRANT_OPERATOR_NOT_TRUSTED], info

        # Quick refusals read from the chain as presented. They only ever
        # refuse; nothing is accepted until the SDK has verified the chain.
        moment = self._moment()
        skew = timedelta(seconds=self.clock_skew_seconds)
        for link in chain:
            valid_from = _parse_time(link.get('validFrom'))
            valid_until = _parse_time(link.get('validUntil'))
            if valid_from is None or valid_until is None:
                return None, [GRANT_CHAIN_MALFORMED], info
            if valid_until - valid_from > timedelta(seconds=self.max_grant_valid_seconds):
                return None, [GRANT_LIFETIME_TOO_LONG], info
            if moment > valid_until + skew:
                return None, [GRANT_EXPIRED], info
            intent = link.get('intent')
            if not isinstance(intent, dict):
                return None, [GRANT_CHAIN_MALFORMED], info
            target = intent.get('target')
            if target is not None and target != self.robot_did:
                return None, [GRANT_NOT_FOR_THIS_ROBOT], info

        refusal = self._window_problem(credential)
        if refusal:
            return None, [refusal], info

        try:
            outcome = verify_credential(
                received if received is not None else credential,
                allow_did_resolution=False,
                trusted_root=dict(self.operators),
                key_resolver=self._key_for,
                mldsa_key_resolver=self._pq_key,
                check_status=False,
                replay_store=self.replay_store,
                expected_resource=self.resource,
                clock_skew_seconds=self.clock_skew_seconds,
                now=self._now() if self._now is not None else None,
            )
        except MissingMLDSAKeyError:
            return None, [REQUEST_NO_PQ_KEY], info
        if not outcome.valid and outcome.reason == _VERIFY_NO_MLDSA_KEY:
            return None, [REQUEST_NO_PQ_KEY], info
        if not outcome.valid:
            reason = str(outcome.reason or '')
            info['refusalDetail'] = shown(reason, 512)
            lowered = reason.lower()
            if 'delegation' in lowered or 'chain' in lowered or 'grant' in lowered:
                return None, [GRANT_CHAIN_INVALID], info
            return None, [f'request refused: {shown(reason, 512)}'], info
        info['planner'] = issuer

        # The verified chain, root first. Every field of a verified link comes
        # from the signed grant it embeds, so the gate's own rules are checked
        # again here: the link fields read above were only a quick refusal,
        # and the delegate signs those, not the operator.
        links = list(outcome.passport.delegation_chain) if outcome.passport else []
        if len(links) != len(chain):
            return None, [GRANT_CHAIN_MALFORMED], info
        for link in links:
            valid_from = _parse_time(link.valid_from)
            valid_until = _parse_time(link.valid_until)
            if valid_from is None or valid_until is None:
                return None, [GRANT_CHAIN_MALFORMED], info
            if valid_until - valid_from > timedelta(seconds=self.max_grant_valid_seconds):
                return None, [GRANT_LIFETIME_TOO_LONG], info
            if moment > valid_until + skew:
                return None, [GRANT_EXPIRED], info
            target = (link.intent or {}).get('target')
            if target is not None and target != self.robot_did:
                return None, [GRANT_NOT_FOR_THIS_ROBOT], info
        refusal = self._restart_problem(credential)
        if refusal:
            return None, [refusal], info

        # Narrow, never widen.
        scopes: List[Dict[str, Any]] = []
        task_lists: List[List[str]] = []
        above_scope = self.robot_scope
        above_tasks: Optional[List[str]] = None
        for link in links:
            intent = link.intent or {}
            if GRANT_SCOPE_FIELD in intent:
                problem = scope_narrowing_problem(above_scope, intent[GRANT_SCOPE_FIELD])
                if problem:
                    return None, [problem], info
                scope = dict(intent[GRANT_SCOPE_FIELD])
                scopes.append(scope)
                above_scope = dict(above_scope or {}, **scope)
            if GRANT_TASKS_FIELD in intent:
                problem = tasks_narrowing_problem(above_tasks, intent[GRANT_TASKS_FIELD])
                if problem:
                    return None, [problem], info
                above_tasks = list(intent[GRANT_TASKS_FIELD])
                task_lists.append(above_tasks)
        info['grantScopes'] = scopes
        info['grantTasks'] = task_lists

        # Revocation: each grant that names a status list, when the list is reachable.
        outcomes: List[str] = []
        list_ends: List[int] = []
        for link in chain:
            grant = link.get('parentCredential')
            if not isinstance(grant, dict):
                outcomes.append(STATUS_NOT_LISTED)
                continue
            lists = _ReadLists(self.status_source)
            refusal, status = check_grant_status(
                grant,
                lists,  # type: ignore[arg-type]
                self._key_for,
                clock_skew_seconds=self.clock_skew_seconds,
                fail_closed_on_unreachable=self.fail_closed_on_unreachable_status,
                mldsa_key_for=self._pq_key,
            )
            outcomes.append(status)
            if refusal:
                info['grantStatus'] = outcomes
                return None, [refusal], info
            if status == STATUS_CHECKED:
                # Every list this grant was checked with counted: each one
                # counts only up to its own end.
                for held in lists.read:
                    end = _list_end_ns(held, self.clock_skew_seconds)
                    if end is not None:
                        list_ends.append(end)
        info['grantStatus'] = outcomes
        # Reading the lists takes time, and a request ends soon: the same end
        # rule the verifier uses (the request, its grants and their proofs).
        # A list read first may also stop counting while a later one is read.
        moment = self._moment()
        if _has_ended(credential, moment, self.clock_skew_seconds):
            return None, ['request refused: the credential expired'], info
        if any(timefmt.datetime_to_ns(moment) > end for end in list_ends):
            return None, [GRANT_STATUS_INVALID], info

        return self._read_intent(outcome, info)


class ActionGateCore:
    """
    The accountability loop, with no ROS in it.

    On construction it signs (and re-verifies) a ModelProvenanceAttestation for
    the planner in use and opens a black box. :meth:`evaluate` then gates one
    proposed action, records the decision, and reports whether the action may
    reach the actuators.
    """

    def __init__(
        self,
        *,
        signer: Signer,
        robot_did: str,
        scope: Dict[str, Any],
        model_name: str,
        weights_hash: str,
        safety_policy: str,
        model_config: Optional[Dict[str, Any]] = None,
        model_version: Optional[str] = None,
        public_key_jwk: Any = None,
        blackbox_key: Optional[bytes] = None,
        blackbox_path: str = '',
        clock: Optional[Callable[[], str]] = None,
        request_verifier: Optional[RequestVerifier] = None,
        memory_entries: int = DEFAULT_MEMORY_ENTRIES,
        unauthenticated_denials_per_second: float = DEFAULT_UNAUTHENTICATED_DENIALS_PER_SECOND,
        rate_clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if not scope:
            raise ActionGateError('refusing to gate against an empty physical scope')
        if 'shiftWindows' in scope and clock is None and request_verifier is not None:
            raise ActionGateError(
                'the scope has shift windows but the gate has no clock: signed requests '
                'never choose their own time, so set stamp_time_from_clock to true'
            )
        self.signer = signer
        self.robot_did = robot_did
        self.scope = dict(scope)
        self.model_config = dict(model_config) if model_config is not None else None
        self._clock = clock
        self._blackbox_path = blackbox_path
        self.request_verifier = request_verifier

        held = getattr(signer, 'has_saved_mldsa_key', None)
        holds_mldsa = bool(callable(held) and held())
        try:
            self.provenance = build_provenance_attestation(
                signer,
                robot_did=robot_did,
                model_name=model_name,
                weights_hash=weights_hash,
                safety_policy=safety_policy,
                config=self.model_config,
                version=model_version,
            )
        except ValueError:
            if not holds_mldsa:
                raise ActionGateError(ROBOT_NO_MLDSA_KEY) from None
            raise
        self.provenance_verified = False
        if public_key_jwk:
            # The keys are accepted only for this robot's DID, the attestation's issuer.
            mldsa_key = signer.public_key_mldsa_multikey() if holds_mldsa else None
            self.provenance_verified, _subject = verify_provenance_attestation(
                self.provenance,
                {signer.get_did(): public_key_jwk},
                config=self.model_config,
                mldsa_keys={signer.get_did(): mldsa_key} if mldsa_key else None,
            )

        if int(memory_entries) < 1:
            raise ActionGateError('blackbox.memory_entries must be at least 1')
        if not float(unauthenticated_denials_per_second) > 0:
            raise ActionGateError('request.max_unauthenticated_denials_per_second must be above 0')
        self.blackbox = BlackBoxLog(key=blackbox_key or os.urandom(32))
        # Only the newest entries stay in memory; the full log is on disk
        # (blackbox_path). The chain head and the count are kept for all.
        tail = _LogTail(int(memory_entries))
        self.blackbox._entries = tail  # type: ignore[assignment]
        self._tail = tail
        if blackbox_path:
            self._resume_from(blackbox_path)
        self._decisions: Deque[Decision] = deque(maxlen=int(memory_entries))
        self._allowed = 0
        self._denied = 0
        self._bucket = _TokenBucket(
            float(unauthenticated_denials_per_second), rate_clock or time.monotonic
        )
        self._suppressed = 0
        self._append(
            PROVENANCE_EVENT,
            {
                'robotDid': robot_did,
                'modelName': model_name,
                'weightsHash': weights_hash,
                'safetyPolicy': safety_policy,
                'provenanceVerified': self.provenance_verified,
                'scope': self.scope,
                'signedRequestsRequired': request_verifier is not None,
            },
        )

    # -- gating ------------------------------------------------------------

    def evaluate(self, payload: Any) -> Decision:
        """
        Gate one proposed action and record the decision in the black box.

        With a :class:`RequestVerifier`, ``payload`` must be a signed action
        request (a JSON string or a credential dict); a request that fails any
        of its checks is denied without reaching the scope check. Without one,
        ``payload`` is a bare action: a JSON string, a mapping, or a
        :class:`ProposedAction`.
        """
        info: Dict[str, Any] = {}
        if self.request_verifier is not None:
            try:
                verified, refusals, info = self.request_verifier.check(payload)
            except Exception as exc:  # noqa: BLE001 - anything unexpected is a recorded denial
                verified, refusals = None, [f'unparsable_action: {type(exc).__name__}']
            if verified is None:
                return self._record(ProposedAction(), False, refusals, info)
            action = verified
            # A signed request never chooses its own time: the robot's clock
            # does. Without a clock the time stays unset, and a scope with
            # shift windows then refuses the action as field_missing.
            action.time_hm = None
        elif isinstance(payload, ProposedAction):
            action = payload
        else:
            try:
                action = parse_action(payload)
            except ActionGateError as exc:
                return self._record(ProposedAction(), False, [f'unparsable_action: {exc}'], info)
            except Exception as exc:  # noqa: BLE001 - anything unexpected is a recorded denial
                reason = f'unparsable_action: {type(exc).__name__}'
                return self._record(ProposedAction(), False, [reason], info)
        if self._clock is not None:
            action.time_hm = self._clock()

        physical = action.to_physical_action()
        grant_scopes = list(info.get('grantScopes') or [])
        reasons = missing_fields([self.scope] + grant_scopes, action)
        reasons.extend(check_physical_action(self.scope, physical).reasons)
        # Under an operator grant, the action must also fit every grant's limits.
        grant_reasons: List[str] = []
        for scope in grant_scopes:
            grant_reasons.extend(check_physical_action(scope, physical).reasons)
        for tasks in info.get('grantTasks') or []:
            if action.task not in tasks:
                grant_reasons.append(f'task_not_allowed: {action.task}')
        if grant_reasons:
            reasons.append(OUTSIDE_GRANT)
            reasons.extend(reason for reason in grant_reasons if reason not in reasons)
        return self._record(action, not reasons, reasons, info)

    def _record(
        self,
        action: ProposedAction,
        allowed: bool,
        reasons: List[str],
        info: Dict[str, Any],
    ) -> Decision:
        planner = info.get('planner')
        request_id = info.get('requestId')
        # Text no trusted signer vouched for goes in the black box bounded.
        text = (lambda value: value) if planner is not None else shown
        body: Dict[str, Any] = {
            'actionId': text(action.action_id),
            'task': text(action.task),
            'zone': text(action.zone),
            'forceN': action.force_n,
            'speedMps': action.speed_mps,
            'nearHumans': action.checked_near_humans(),
            'timeHm': text(action.time_hm),
            'reasons': list(reasons),
        }
        if self.request_verifier is not None:
            body['requestId'] = request_id
            body['requestIssuer'] = info.get('issuer')
            body['requestVerified'] = planner is not None
            for key in ('via', 'operator', 'grantStatus', 'refusalDetail'):
                if key in info:
                    body[key] = info[key]
        if allowed:
            self._allowed += 1
        else:
            self._denied += 1
        if not allowed and planner is None and not self._bucket.take():
            # A flood of messages nobody signed (or nobody we trust signed):
            # each is still denied and counted, but past the rate only their
            # number goes in the black box, so recording cannot stall the gate.
            self._suppressed += 1
            decision = Decision(
                action=action,
                allowed=False,
                reasons=list(reasons),
                entry={'entryHash': None, 'suppressed': True},
                planner=None,
                request_id=request_id,
            )
            self._decisions.append(decision)
            return decision
        entry = self._append(ALLOWED_EVENT if allowed else DENIED_EVENT, body)
        decision = Decision(
            action=action,
            allowed=allowed,
            reasons=list(reasons),
            entry=entry,
            planner=planner,
            request_id=request_id,
            operator=info.get('operator') if planner is not None else None,
        )
        self._decisions.append(decision)
        return decision

    # -- black box ---------------------------------------------------------

    def _append(self, event: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self._suppressed and event != SUPPRESSED_EVENT:
            count, self._suppressed = self._suppressed, 0
            self._append(SUPPRESSED_EVENT, {'count': count})
        entry = self.blackbox.append(event, payload)
        if self._blackbox_path:
            with open(self._blackbox_path, 'a', encoding='utf-8') as handle:
                handle.write(json.dumps(entry, sort_keys=True) + '\n')
        return entry

    def flush(self) -> None:
        """
        Record any denials still counted but not yet written.

        They go in as one ``denials_suppressed`` entry, so the black box holds every
        denial.
        """
        if self._suppressed:
            count, self._suppressed = self._suppressed, 0
            self._append(SUPPRESSED_EVENT, {'count': count})

    def close(self) -> None:
        """
        Flush pending denials and release what the gate holds open.

        That is the replay store's lock.
        """
        self.flush()
        if self.request_verifier is not None:
            self.request_verifier.close()

    def _resume_from(self, path: str) -> None:
        """
        Continue the chain an earlier run left in ``path``.

        The next entry takes the next sequence number and links to the last entry on
        disk, so the file stays one chain across restarts. A last line cut off by a
        crash is removed first; any other unreadable last line stops the gate rather
        than start a second chain in the same file.
        """
        last = _last_log_line(path)
        if last is None:
            return
        try:
            entry = json.loads(last)
            seq = entry['seq']
            head = entry['entryHash']
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            raise ActionGateError(
                f'the black-box log {path} ends in a line that is not an entry; '
                'move it aside or check it with verify_blackbox_file'
            ) from exc
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
            raise ActionGateError(f'the black-box log {path} ends in an entry with no sequence')
        if not isinstance(head, str) or not head:
            raise ActionGateError(f'the black-box log {path} ends in an entry with no hash')
        self._tail.total = seq + 1
        self._tail.dropped_head = head
        self.blackbox._head = head

    def entries(self) -> List[Dict[str, Any]]:
        """
        Return the newest black-box entries held in memory.

        The full log is on disk at ``blackbox.log_path``.
        """
        return self.blackbox.entries()

    def entry_count(self) -> int:
        """How many entries the black box holds in all, in memory or not."""
        return len(self._tail)

    def head(self) -> str:
        return self.blackbox.head()

    def verify_chain(self) -> Tuple[bool, Optional[str]]:
        """
        Verify the black-box hash chain over the entries in memory.

        Needs no key: tamper-evidence is public. When older entries have left
        memory, the first one kept must link to the last one dropped.
        """
        if len(self._tail) == len(self._tail.items):
            return verify_blackbox_chain(self.blackbox.entries())
        prev = self._tail.dropped_head
        seq = len(self._tail) - len(self._tail.items)
        for entry in self._tail.items:
            if entry.get('seq') != seq or entry.get('prevHash') != prev:
                return False, f'entry {seq} does not link'
            if entry.get('entryHash') != _blackbox_entry_hash(entry):
                return False, f'entry {seq} entryHash mismatch (tampered)'
            prev = entry['entryHash']
            seq += 1
        return True, None

    def decisions(self) -> List[Decision]:
        """Return the newest ones, as many as ``memory_entries``."""
        return list(self._decisions)

    def counts(self) -> Dict[str, int]:
        return {'allowed': self._allowed, 'denied': self._denied}


def build_scope_credential(
    signer: Signer, *, subject_did: str, scope: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Self-issue a signed PhysicalCapabilityScope credential from a scope object.

    A fleet deployment loads a scope credential issued by the fleet authority
    instead; this exists so a bench or launch-file run still has a signed,
    publishable scope rather than a bare dict. A scope the check cannot read
    in full (a misspelt limit, an unknown member, no limit at all) raises
    ActionGateError with the reasons, so a limit is never dropped quietly.
    """
    problems = scope_problems(scope)
    if problems:
        raise ActionGateError('; '.join(problems))
    return build_physical_scope_credential(
        signer,
        subject_did=subject_did,
        max_force_n=scope.get('maxForceN'),
        max_speed_mps=scope.get('maxSpeedMps'),
        max_speed_near_humans_mps=scope.get('maxSpeedNearHumansMps'),
        allowed_zones=scope.get('allowedZones'),
        shift_windows=scope.get('shiftWindows'),
    )


def scope_from_credential(credential: Dict[str, Any]) -> Dict[str, Any]:
    """Pull the physicalScope object out of a PhysicalCapabilityScope credential."""
    try:
        return dict(credential['credentialSubject']['physicalScope'])
    except (KeyError, TypeError) as exc:
        raise ActionGateError('credential has no credentialSubject.physicalScope') from exc


__all__ = [
    'ALLOWED_EVENT',
    'DEFAULT_MAX_REQUEST_SECONDS',
    'DEFAULT_REQUEST_RESOURCE',
    'DEFAULT_REQUEST_VALID_SECONDS',
    'DENIED_EVENT',
    'FIELD_MISSING',
    'PROVENANCE_EVENT',
    'REQUEST_ACTION',
    'REQUEST_ACTION_FIELD',
    'REQUEST_PREDATES_GATE',
    'ROBOT_NO_MLDSA_KEY',
    'SCOPE_FIELDS',
    'ActionGateCore',
    'ActionGateError',
    'Decision',
    'ProposedAction',
    'RequestVerifier',
    'build_scope',
    'verify_blackbox_file',
    'sign_operator_grant',
    'build_scope_credential',
    'load_blackbox_key',
    'load_signer',
    'missing_fields',
    'multibase_sha256',
    'parse_action',
    'scope_from_credential',
    'sign_action_request',
    'trusted_key_for',
]
