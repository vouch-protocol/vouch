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

  * ``PoseTracker`` holds the robot's latest pose and says where it is only
    while the pose is fresh. With no pose, or a stale one, every motion is
    refused.
  * ``StopBook`` keeps verified emergency stops for this robot, once each,
    while they are in date, up to a cap. Any one kept stop stops the robot.
  * ``StatusListBook`` keeps the newest signed status list for each list id.
    An older list never replaces a newer one, so replaying an old list
    cannot hide a revocation.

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


def _split_keys(keys: Mapping[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Split ``{did: key}`` into Ed25519 keys and pinned ML-DSA keys.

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

    ``current`` raises until a pose has arrived, and again once the last pose
    is older than ``max_age_seconds``. The guard reads a raise as "no
    position", so every motion command is refused. Age is measured on this
    computer's monotonic clock from when the pose was received.
    """

    def __init__(
        self,
        max_age_seconds: float = DEFAULT_MAX_POSE_AGE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_age = _positive_number(max_age_seconds, 'max_age_seconds')
        self._clock = clock
        self._lock = threading.Lock()
        self._position: Optional[List[float]] = None
        self._received = 0.0

    def update(self, x: Any, y: Any, z: Any) -> bool:
        """Record a new position. Returns False (and keeps nothing) for a bad one."""
        point = []
        for value in (x, y, z):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return False
            if not math.isfinite(float(value)):
                return False
            point.append(float(value))
        with self._lock:
            self._position = point
            self._received = self._clock()
        return True

    def current(self) -> List[float]:
        """Return the latest position, or raise when there is none or it is stale."""
        with self._lock:
            if self._position is None:
                raise LookupError('no pose has arrived yet')
            age = self._clock() - self._received
            if age < 0.0 or age > self._max_age:
                raise LookupError(f'the last pose is stale ({age:.3f} s old)')
            return list(self._position)


def position_of(msg: Any, pose_type: str = DEFAULT_POSE_TYPE) -> Tuple[Any, Any, Any]:
    """Read ``(x, y, z)`` from an Odometry, PoseStamped or PoseWithCovarianceStamped."""
    if pose_type not in POSE_TYPES:
        raise ValueError(f'pose_type must be one of {", ".join(POSE_TYPES)}')
    pose = msg.pose if pose_type == 'pose_stamped' else msg.pose.pose
    return pose.position.x, pose.position.y, pose.position.z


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


class StatusListBook:
    """
    Keep the newest signed status list for each list id.

    A list is kept only when it is signed by a DID in ``trust`` (the grant
    issuers), and only when its ``validFrom`` is later than the list already
    held for that id. An older or same-age list never replaces a newer one,
    so replaying an old list cannot hide a revocation.
    """

    def __init__(
        self, *, trust: Mapping[str, Any], clock: Optional[Callable[[], Any]] = None
    ) -> None:
        self._trust, self._trust_mldsa = _split_keys(trust)
        self._clock = clock
        self._lock = threading.Lock()
        self._lists: Dict[str, Tuple[int, Dict[str, Any]]] = {}

    def _key_of(self, did: str, _vm: Any = None) -> Any:
        key = self._trust.get(did)
        if isinstance(key, str) and key.startswith('{'):
            try:
                return json.loads(key)  # a JWK kept as JSON text
            except ValueError:
                return None
        return key

    def offer(self, status_list: Any) -> bool:
        """Keep ``status_list`` when it is signed by a trusted issuer and newer."""
        if not isinstance(status_list, dict):
            return False
        list_id = status_list.get('id')
        if not isinstance(list_id, str) or not list_id:
            return False
        issued = _time_ns(status_list.get('validFrom'))
        if issued is None:
            return False
        issuer = status_list.get('issuer')
        issuer = issuer.get('id') if isinstance(issuer, dict) else issuer
        if not isinstance(issuer, str) or issuer not in self._trust:
            return False
        try:
            signed = verify_status_list_signature(
                status_list,
                key_resolver=self._key_of,
                now=self._clock() if self._clock is not None else None,
                mldsa_keys=self._trust_mldsa,
            )
        except Exception:  # noqa: BLE001 - a list that cannot be checked is dropped
            signed = False
        if not signed:
            return False
        with self._lock:
            held = self._lists.get(list_id)
            if held is not None and issued <= held[0]:
                return False
            self._lists[list_id] = (issued, status_list)
        return True

    def get(self, url: str) -> Dict[str, Any]:
        """Return the held status list for ``url`` or raise KeyError."""
        with self._lock:
            return self._lists[url][1]


__all__ = [
    'DEFAULT_MAX_POSE_AGE_SECONDS',
    'DEFAULT_MAX_STOPS',
    'DEFAULT_POSE_TYPE',
    'POSE_TYPES',
    'PoseTracker',
    'StatusListBook',
    'StopBook',
    'position_of',
]
