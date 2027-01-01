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
Standing state a robot gate keeps from open ROS 2 topics.

Anything on the ROS graph can publish to an open topic, so a gate must not
trust what it hears there just because it arrived. These helpers keep only
what is safe to act on:

  * ``PoseTracker`` holds the robot's latest pose, in the work area's frame,
    and says where it is only while the pose is fresh by its own stamp. With
    no pose, or a stale one, every motion is refused.
  * ``StopBook`` keeps verified emergency stops for this robot, once each,
    while they are in date, up to a cap. Any one kept stop stops the robot.
  * ``StatusListBook`` keeps the newest signed status list for each list,
    from the issuer that list belongs to. An older list never replaces a
    newer one, so replaying an old list cannot hide a revocation.

None of them import ``rclpy``, so they can be tested without ROS 2.
"""

from __future__ import annotations

import json
import math
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from vouch import timefmt
from vouch.profiles.robotics.blackbox import EMERGENCY_STOP, verify_killswitch_credential
from vouch.status.list import verify_status_list_signature

DEFAULT_POSE_TYPE = 'odometry'
POSE_TYPES = ('odometry', 'pose_stamped', 'pose_with_covariance_stamped')
DEFAULT_MAX_POSE_AGE_SECONDS = 0.5
# How far ahead of this computer's clock a pose's stamp may be.
DEFAULT_POSE_CLOCK_SKEW_SECONDS = 0.25
# How far ahead of this computer's clock a status list's validFrom may be.
DEFAULT_LIST_CLOCK_SKEW_SECONDS = 30.0
DEFAULT_MAX_STOPS = 64


def _positive_number(value: Any, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) <= 0.0
    ):
        raise ValueError(f'{name} must be a finite number > 0')
    return float(value)


def _non_negative_number(value: Any, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) < 0.0
    ):
        raise ValueError(f'{name} must be a finite number >= 0')
    return float(value)


def _split_keys(keys: Mapping[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Split ``{did: key}`` into Ed25519 keys and pinned ML-DSA keys.

    A key is the DID's Ed25519 key, or a pin ``{"ed25519": key, "mldsa": key}``.
    """
    ed: Dict[str, Any] = {}
    mldsa: Dict[str, Any] = {}
    for did, key in keys.items():
        if isinstance(key, Mapping) and 'ed25519' in key:
            ed[did] = key['ed25519']
            if key.get('mldsa') is not None:
                mldsa[did] = key['mldsa']
        else:
            ed[did] = key
    return ed, mldsa


def _time_ns(value: Any) -> Optional[int]:
    if not isinstance(value, str):
        return None
    try:
        return timefmt.parse_protocol_time_ns(value)
    except Exception:  # noqa: BLE001 - an unreadable time is no time
        return None


class PoseTracker:
    """
    Hold the robot's latest pose and say where it is only while it is fresh.

    A pose counts by the time it was measured (its ``header.stamp``), never
    by when it arrived, so a pose that was delayed or sent again counts as
    old. It must also be in ``frame``, the frame the signed work area is
    drawn in.

    ``current`` raises until a pose has arrived, and again once the last pose
    is older than ``max_age_seconds``. A pose stamped more than
    ``clock_skew_seconds`` ahead of ``clock`` is refused too. The guard reads
    a raise as "no position", so every motion command is refused.

    ``clock`` gives the time now in seconds, on the clock the stamps use (a
    ROS node passes its own clock, so simulated time works too).
    """

    def __init__(
        self,
        max_age_seconds: float = DEFAULT_MAX_POSE_AGE_SECONDS,
        *,
        frame: str,
        clock: Callable[[], float] = time.time,
        clock_skew_seconds: float = DEFAULT_POSE_CLOCK_SKEW_SECONDS,
    ) -> None:
        self._max_age = _positive_number(max_age_seconds, 'max_age_seconds')
        self._skew = _non_negative_number(clock_skew_seconds, 'clock_skew_seconds')
        if not isinstance(frame, str) or not frame:
            raise ValueError('frame must name the frame the work area is drawn in')
        self.frame = frame
        self._clock = clock
        self._lock = threading.Lock()
        self._position: Optional[List[float]] = None
        self._stamp = 0.0

    def _problem(self, stamp: float, now: float) -> Optional[str]:
        if stamp > now + self._skew:
            return f'the pose is stamped {stamp - now:.3f} s in the future'
        if now - stamp > self._max_age:
            return f'the pose is stale ({now - stamp:.3f} s old)'
        return None

    def update(self, x: Any, y: Any, z: Any, *, stamp: Any, frame: Any) -> bool:
        """
        Record a pose measured at ``stamp`` (seconds) in ``frame``.

        Returns False, and keeps nothing, for a pose that is not three finite
        numbers, is in another frame, is stale or stamped in the future, or
        is not newer than the pose already held.
        """
        point = []
        for value in (x, y, z, stamp):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return False
            if not math.isfinite(float(value)):
                return False
            point.append(float(value))
        when = point.pop()
        if frame != self.frame:
            return False
        with self._lock:
            if self._problem(when, self._clock()) is not None:
                return False
            if self._position is not None and when <= self._stamp:
                return False
            self._position = point
            self._stamp = when
        return True

    def current(self) -> List[float]:
        """Return the latest position, or raise when there is none or it is stale."""
        with self._lock:
            if self._position is None:
                raise LookupError('no pose has arrived yet')
            problem = self._problem(self._stamp, self._clock())
            if problem is not None:
                raise LookupError(problem)
            return list(self._position)


def position_of(msg: Any, pose_type: str = DEFAULT_POSE_TYPE) -> Dict[str, Any]:
    """
    Read a pose message: ``{"x", "y", "z", "stamp", "frame"}``.

    Takes an Odometry, PoseStamped or PoseWithCovarianceStamped. ``stamp`` is
    the header's time in seconds and ``frame`` its ``frame_id``, ready for
    :meth:`PoseTracker.update`.
    """
    if pose_type not in POSE_TYPES:
        raise ValueError(f'pose_type must be one of {", ".join(POSE_TYPES)}')
    pose = msg.pose if pose_type == 'pose_stamped' else msg.pose.pose
    stamp = msg.header.stamp
    return {
        'x': pose.position.x,
        'y': pose.position.y,
        'z': pose.position.z,
        'stamp': stamp.sec + stamp.nanosec / 1e9,
        'frame': msg.header.frame_id,
    }


def update_from(tracker: PoseTracker, msg: Any, pose_type: str = DEFAULT_POSE_TYPE) -> bool:
    """Read ``msg`` and hand it to ``tracker``. False for a message it cannot read."""
    try:
        read = position_of(msg, pose_type)
    except (AttributeError, TypeError):
        return False
    stamp, frame = read.pop('stamp'), read.pop('frame')
    return tracker.update(read['x'], read['y'], read['z'], stamp=stamp, frame=frame)


class StopBook:
    """
    Keep the verified emergency stops that apply to this robot.

    Each stop is kept once, only while it is in date, and only when a trusted
    stop authority signed it and it names this robot or one of its fleets. At
    most ``max_stops`` are kept. When a new stop would go past that, the kept
    stop that runs out soonest is dropped, so a stop that still lasts the
    longest always stays, and any one kept stop stops the robot.
    """

    def __init__(
        self,
        *,
        authorities: Mapping[str, Any],
        targets: Sequence[str],
        max_stops: int = DEFAULT_MAX_STOPS,
        clock: Optional[Callable[[], Any]] = None,
    ) -> None:
        if isinstance(max_stops, bool) or not isinstance(max_stops, int) or max_stops < 1:
            raise ValueError('max_stops must be a whole number >= 1')
        self._authorities, _ = _split_keys(authorities)
        self._targets: Set[str] = {t for t in targets if isinstance(t, str) and t}
        self._max = max_stops
        self._clock = clock
        self._lock = threading.Lock()
        # key -> (stop, validUntil in ns or None for never)
        self._stops: Dict[str, Tuple[Dict[str, Any], Optional[int]]] = {}

    def _now(self) -> Any:
        return self._clock() if self._clock is not None else None

    def _prune(self) -> None:
        now = timefmt.datetime_to_ns(timefmt.resolve_now(self._now()))
        for key in [
            k for k, (_, until) in self._stops.items() if until is not None and until < now
        ]:
            del self._stops[key]

    def add(self, stop: Any) -> bool:
        """Verify ``stop`` and keep it. Returns True when it is in force for this robot."""
        if not isinstance(stop, dict):
            return False
        try:
            ok, subject = verify_killswitch_credential(
                stop,
                dict(self._authorities),
                trusted_authorities=set(self._authorities),
                now=self._now(),
                require_post_quantum=False,
            )
        except Exception:  # noqa: BLE001 - a stop nobody trusted signed is ignored
            return False
        if not (
            ok
            and isinstance(subject, dict)
            and subject.get('command') == EMERGENCY_STOP
            and subject.get('id') in self._targets
        ):
            return False
        until: Optional[int] = None
        if stop.get('validUntil') is not None:
            until = _time_ns(stop.get('validUntil'))
            if until is None:
                return False
        key = stop['id'] if isinstance(stop.get('id'), str) else json.dumps(stop, sort_keys=True)
        with self._lock:
            self._prune()
            held = self._stops.get(key)
            # A stop under the same id never ends an earlier one sooner: the
            # one that lasts longer is kept (no validUntil lasts longest).
            if held is None or (held[1] is not None and (until is None or until > held[1])):
                self._stops[key] = (stop, until)
            while len(self._stops) > self._max:
                soonest = min(
                    self._stops,
                    key=lambda k: (self._stops[k][1] is None, self._stops[k][1] or 0),
                )
                del self._stops[soonest]
        return True

    def active(self) -> List[Dict[str, Any]]:
        """Return the stops still in date."""
        with self._lock:
            self._prune()
            return [stop for stop, _ in self._stops.values()]

    def __len__(self) -> int:
        with self._lock:
            return len(self._stops)


def status_list_owners(*credentials: Any) -> Dict[str, Set[str]]:
    """
    Map each status list id named in ``credentials`` to the issuers it belongs to.

    Every object found in ``credentials`` (a grant and everything inside it)
    that has an ``issuer`` and a ``credentialStatus`` adds its issuer for each
    ``statusListCredential`` it names. A list is that issuer's: a status list
    that says another issuer is never the one checked.
    """
    owners: Dict[str, Set[str]] = {}

    def walk(value: Any, depth: int) -> None:
        if depth > 32:
            return
        if isinstance(value, list):
            for item in value:
                walk(item, depth + 1)
            return
        if not isinstance(value, dict):
            return
        issuer = _issuer_of(value)
        entries = value.get('credentialStatus')
        if issuer is not None and entries is not None:
            for entry in entries if isinstance(entries, list) else [entries]:
                url = entry.get('statusListCredential') if isinstance(entry, dict) else None
                if isinstance(url, str) and url:
                    owners.setdefault(url, set()).add(issuer)
        for item in value.values():
            walk(item, depth + 1)

    for credential in credentials:
        walk(credential, 0)
    return owners


def _issuer_of(value: Dict[str, Any]) -> Optional[str]:
    issuer = value.get('issuer')
    issuer = issuer.get('id') if isinstance(issuer, dict) else issuer
    return issuer if isinstance(issuer, str) and issuer else None


class StatusListBook:
    """
    Keep the newest signed status list for each list, by issuer and list id.

    A list is kept only when:

      * its id is one ``owners`` names, and its issuer is that list's owner
        (the issuer of the credential that points at it). A trusted issuer
        can never publish under another issuer's list id;
      * that issuer is in ``trust`` and signed it;
      * its ``validFrom`` is no later than now plus ``clock_skew_seconds``, so
        a list dated ahead cannot hold the place of the real one;
      * its ``validFrom`` is later than the list already held for that issuer
        and id. An older or same-age list never replaces a newer one, so
        replaying an old list cannot hide a revocation.
    """

    def __init__(
        self,
        *,
        trust: Mapping[str, Any],
        owners: Mapping[str, Any],
        clock: Optional[Callable[[], Any]] = None,
        clock_skew_seconds: float = DEFAULT_LIST_CLOCK_SKEW_SECONDS,
    ) -> None:
        self._trust, self._trust_mldsa = _split_keys(trust)
        self._owners: Dict[str, Set[str]] = {
            url: ({who} if isinstance(who, str) else set(who)) for url, who in owners.items()
        }
        self._skew_ns = int(
            _non_negative_number(clock_skew_seconds, 'clock_skew_seconds') * 1_000_000_000
        )
        self._clock = clock
        self._lock = threading.Lock()
        self._lists: Dict[Tuple[str, str], Tuple[int, Dict[str, Any]]] = {}

    def _now(self) -> Any:
        return self._clock() if self._clock is not None else None

    def _key_of(self, did: str, _vm: Any = None) -> Any:
        key = self._trust.get(did)
        if isinstance(key, str) and key.startswith('{'):
            try:
                return json.loads(key)  # a JWK kept as JSON text
            except ValueError:
                return None
        return key

    def offer(self, status_list: Any) -> bool:
        """Keep ``status_list`` when its owner signed it, it is in date, and it is newer."""
        if not isinstance(status_list, dict):
            return False
        list_id = status_list.get('id')
        if not isinstance(list_id, str) or not list_id:
            return False
        issued = _time_ns(status_list.get('validFrom'))
        if issued is None:
            return False
        issuer = _issuer_of(status_list)
        if issuer is None or issuer not in self._owners.get(list_id, ()):
            return False
        if issuer not in self._trust:
            return False
        now = self._now()
        if issued > timefmt.datetime_to_ns(timefmt.resolve_now(now)) + self._skew_ns:
            return False
        try:
            signed = verify_status_list_signature(
                status_list,
                key_resolver=self._key_of,
                now=now,
                mldsa_keys=self._trust_mldsa,
            )
        except Exception:  # noqa: BLE001 - a list that cannot be checked is dropped
            signed = False
        if not signed:
            return False
        with self._lock:
            held = self._lists.get((issuer, list_id))
            if held is not None and issued <= held[0]:
                return False
            self._lists[(issuer, list_id)] = (issued, status_list)
        return True

    def get(self, url: str) -> Dict[str, Any]:
        """Return the newest held list for ``url`` from its owner, or raise KeyError."""
        owners = self._owners.get(url, set())
        with self._lock:
            held = [self._lists[(who, url)] for who in owners if (who, url) in self._lists]
        if len(owners) != 1 or not held:
            # No list yet, or a list id two issuers point at: no answer, so
            # the check fails closed.
            raise KeyError(url)
        return held[0][1]


__all__ = [
    'DEFAULT_LIST_CLOCK_SKEW_SECONDS',
    'DEFAULT_MAX_POSE_AGE_SECONDS',
    'DEFAULT_POSE_CLOCK_SKEW_SECONDS',
    'DEFAULT_MAX_STOPS',
    'DEFAULT_POSE_TYPE',
    'POSE_TYPES',
    'PoseTracker',
    'StatusListBook',
    'StopBook',
    'position_of',
    'status_list_owners',
    'update_from',
]
