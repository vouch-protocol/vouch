"""
Robot liveness heartbeat with safety-envelope conformance attestation.

A robot's identity and capability credentials, once minted, are otherwise valid
until something revokes them. This module makes robot trust living: the robot
periodically re-attests that it is alive and that its actual motion over the last
interval stayed inside the physical envelope its capability credential permits. A
verifier then treats the robot as trusted only while a fresh, conformant
heartbeat exists, inverting the model from "trusted until revoked" to "untrusted
until renewed", the same inversion the agent Heartbeat Protocol applies, adapted
to physical telemetry.

The per-interval "motion digest" is the physical analogue of the agent
behavioral digest. It carries aggregates of what the robot actually did over the
interval (peak force, peak speed, peak speed while a human was near, count of
zone breaches) and asserts whether those stayed inside the declared envelope:

  {
    "samples": <int>,                  # telemetry samples observed this interval
    "maxForceN": <number>,             # peak force observed, newtons
    "maxSpeedMps": <number>,           # peak speed observed, m/s
    "maxSpeedNearHumansMps": <number>, # peak speed observed while a human was near
    "zoneBreaches": <int>,             # samples observed outside an allowed zone
    "breachCount": <int>,              # total samples that violated the envelope
    "withinEnvelope": <bool>,          # breachCount == 0
    "scopeChecked": <bool>             # the samples were checked against a scope
  }

A RobotHeartbeatCredential is an eddsa-jcs-2022 VC carrying the robot DID, a
session id, the interval index, the declared interval length, and the motion
digest, signed by the robot's own key. Trust freshness is evaluated by
`is_live`, which requires a recent heartbeat and a digest that was checked
against a scope (scopeChecked true) and stayed in its envelope.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Mapping, Optional

from vouch.profiles.robotics.capability import finite_number
from vouch.profiles.robotics.identity import RoboticsError
from vouch._corecall import message
from vouch.profiles.robotics import _core

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
ROBOT_HEARTBEAT_TYPE = "RobotHeartbeatCredential"

# Default number of missed intervals tolerated before trust is considered stale.
DEFAULT_GRACE_INTERVALS = 2
# Longest heartbeat cadence a verifier accepts from the robot's own declaration.
MAX_INTERVAL_SECONDS = 3600


@dataclass
class MotionSample:
    """One observed motion sample, used for testing and audit."""

    force_n: Optional[float]
    speed_mps: Optional[float]
    near_humans: Optional[bool]
    zone: Optional[str]
    timestamp_ns: int


@dataclass
class MotionCollector:
    """
    Thread-safe collector for per-interval motion telemetry.

    The collector accumulates aggregates of what the robot physically did over a
    heartbeat interval and, when given the robot's physical scope, counts how
    many samples fell outside the declared envelope.

    Typical lifecycle:

      collector = MotionCollector(scope=physical_scope_subject["physicalScope"])
      # ... during the interval, the controller records each commanded motion ...
      collector.record(force_n=12.0, speed_mps=0.4, near_humans=True, zone="cell-3")
      # ... heartbeat time ...
      digest = collector.digest()
      collector.reset()

    Attributes:
      scope: Optional physicalScope object (the credentialSubject.physicalScope
        from a PhysicalCapabilityScope credential). When supplied, each recorded
        sample is checked against it and breaches are counted. When omitted, the
        digest still reports observed maxima but cannot judge conformance: it
        reports a zero breach count and scopeChecked false. A scope the check
        cannot read in full also gives scopeChecked false (and every sample
        counts as a breach). Only a digest with scopeChecked true and at
        least one sample counts as monitoring evidence in a conformance check.
    """

    scope: Optional[Dict[str, Any]] = None
    _lock: Lock = field(default_factory=Lock, init=False, repr=False)
    _samples: int = field(default=0, init=False)
    _max_force: float = field(default=0.0, init=False)
    _max_speed: float = field(default=0.0, init=False)
    _max_speed_near: float = field(default=0.0, init=False)
    _zone_breaches: int = field(default=0, init=False)
    _breaches: int = field(default=0, init=False)
    _all_checked: bool = field(default=True, init=False)
    _audit: List[MotionSample] = field(default_factory=list, init=False, repr=False)

    def _core_digest(self, samples: List[Dict[str, Any]]) -> Dict[str, Any]:
        """The core's digest of `samples` against the scope. A scope with no
        JSON form can never be read in full: every sample then counts as a
        breach and the digest says it was not checked."""
        try:
            return dict(
                _core.call("motion_digest", {"params": {"scope": self.scope, "samples": samples}})
            )
        except (TypeError, ValueError, RecursionError):
            return dict(
                _core.call("motion_digest", {"params": {"scope": "unreadable", "samples": samples}})
            )

    def record(
        self,
        *,
        force_n: Optional[float] = None,
        speed_mps: Optional[float] = None,
        near_humans: Optional[bool] = None,
        zone: Optional[str] = None,
        time_hm: Optional[str] = None,
    ) -> None:
        """
        Record a single observed motion sample.

        Args:
          force_n: Force exerted in this sample, newtons.
          speed_mps: Speed in this sample, m/s.
          near_humans: Whether a human was within the safety distance. None
            means the sample does not say, and it is checked as if a human
            were near. Pass False to say no human was near.
          zone: Zone id the robot was operating in.
          time_hm: Local "HH:MM" the sample occurred, for shift-window checks.

        Raises:
          RoboticsError: a force or speed that is not a finite non-negative
            number, a ``near_humans`` that is not True, False or None, or a
            zone or time that is not a string.
        """
        if force_n is not None and (not finite_number(force_n) or force_n < 0):
            raise RoboticsError(f"force_n must be a finite non-negative number, got {force_n}")
        if speed_mps is not None and (not finite_number(speed_mps) or speed_mps < 0):
            raise RoboticsError(f"speed_mps must be a finite non-negative number, got {speed_mps}")
        if near_humans is not None and not isinstance(near_humans, bool):
            raise RoboticsError(f"near_humans must be True, False or None, got {near_humans!r}")
        for name, text in (("zone", zone), ("time_hm", time_hm)):
            if text is not None and not isinstance(text, str):
                raise RoboticsError(f"{name} must be a string, got {text!r}")

        sample: Dict[str, Any] = {}
        if force_n is not None:
            sample["forceN"] = float(force_n)
        if speed_mps is not None:
            sample["speedMps"] = float(speed_mps)
        if near_humans is not None:
            sample["nearHumans"] = near_humans
        if zone is not None:
            sample["zone"] = zone
        if time_hm is not None:
            sample["timeHm"] = time_hm
        # The core judges the sample (its maxima, whether it is a breach, and
        # whether the scope could be read); the collector only adds them up.
        one = self._core_digest([sample])

        with self._lock:
            self._samples += 1
            self._max_force = max(self._max_force, float(one["maxForceN"]))
            self._max_speed = max(self._max_speed, float(one["maxSpeedMps"]))
            self._max_speed_near = max(self._max_speed_near, float(one["maxSpeedNearHumansMps"]))
            self._zone_breaches += int(one["zoneBreaches"])
            self._breaches += int(one["breachCount"])
            self._all_checked = self._all_checked and one["scopeChecked"] is True
            if len(self._audit) < 4096:
                self._audit.append(
                    MotionSample(
                        force_n=float(force_n) if force_n is not None else None,
                        speed_mps=float(speed_mps) if speed_mps is not None else None,
                        near_humans=near_humans,
                        zone=zone,
                        timestamp_ns=_now_ns(),
                    )
                )

    def snapshot_samples(self) -> List[MotionSample]:
        """Return a copy of the per-sample audit trail (not part of the digest)."""
        with self._lock:
            return list(self._audit)

    def digest(self) -> Dict[str, Any]:
        """Return the motionDigest object for embedding in a heartbeat credential.

        It equals the core's digest of the recorded samples: the core judged
        each sample as it was recorded.
        """
        base = self._core_digest([])
        with self._lock:
            return {
                "samples": self._samples,
                "maxForceN": self._max_force,
                "maxSpeedMps": self._max_speed,
                "maxSpeedNearHumansMps": self._max_speed_near,
                "zoneBreaches": self._zone_breaches,
                "breachCount": self._breaches,
                "withinEnvelope": self._breaches == 0,
                "scopeChecked": base["scopeChecked"] is True and self._all_checked,
            }

    def reset(self) -> None:
        """Clear all state. Call after submitting a heartbeat to start fresh."""
        with self._lock:
            self._samples = 0
            self._max_force = 0.0
            self._max_speed = 0.0
            self._max_speed_near = 0.0
            self._zone_breaches = 0
            self._breaches = 0
            self._all_checked = True
            self._audit.clear()


def validate_motion_digest(digest: Dict[str, Any]) -> None:
    """
    Structural validation of a motionDigest object. Raises RoboticsError on
    malformed input. Does not judge whether the values are acceptable; that is
    policy, expressed through `is_live` and the verifier's thresholds.
    """
    if not isinstance(digest, dict):
        raise RoboticsError("motionDigest must be a dict")
    try:
        res = _core.call("motion_digest_problem", {"params": {"digest": digest}})
    except (_core.CoreError, TypeError, ValueError) as exc:
        raise RoboticsError(message(exc)) from None
    if not res["ok"]:
        raise RoboticsError(message(ValueError(res["reason"])))


def build_robot_heartbeat(
    signer: Any,
    *,
    session_id: str,
    interval_index: int,
    motion_digest: Dict[str, Any],
    interval_seconds: int,
    issued_at: Optional[datetime] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed RobotHeartbeatCredential.

    The robot self-issues the credential with its own Vouch key. `motion_digest`
    is produced by a MotionCollector over the interval; `interval_seconds` is the
    declared heartbeat cadence, which a verifier uses to judge freshness.

    ``post_quantum`` (True by default) signs the heartbeat with two proofs,
    the Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA
    key. ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    if interval_index < 0:
        raise RoboticsError("interval_index must be non-negative")
    if interval_seconds <= 0:
        raise RoboticsError("interval_seconds must be positive")
    validate_motion_digest(motion_digest)
    issued = (issued_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params = {
        "robotDid": signer.get_did(),
        "sessionId": session_id,
        "intervalIndex": interval_index,
        "intervalSeconds": interval_seconds,
        "motionDigest": motion_digest,
        "validFrom": _iso(issued),
    }
    return _core.call(
        "build_robot_heartbeat", {"robotSeed": _core.seed_of(signer), "params": {**params, **how}}
    )


def verify_robot_heartbeat(
    credential: Dict[str, Any],
    robot_public_key: Any,
    *,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a RobotHeartbeatCredential: the credential proof, bound to the
    robot as issuer (it must also be ``credentialSubject.id``), a validFrom no
    later than ``now``, and the structural validity of the motion digest.

    `robot_public_key` is a ``{robot_did: key}`` map, a resolver, or (for a
    did:key robot) the bare key. This checks authenticity and shape only.
    Whether the robot is currently trusted is a separate, time-dependent
    question answered by `is_live`.

    The heartbeat must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(credential, robot_public_key, issuer_did=robot_did)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_robot_heartbeat",
        {"credential": credential, "robotPublicKey": key[0], "issuerDid": key[1], **rule},
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def is_live(
    credential: Dict[str, Any],
    *,
    now: Optional[datetime] = None,
    interval_seconds: Optional[int] = None,
    grace_intervals: int = DEFAULT_GRACE_INTERVALS,
    max_interval_seconds: int = MAX_INTERVAL_SECONDS,
) -> bool:
    """
    Decide whether a robot is currently trusted, given its most recent heartbeat.

    Call :func:`verify_robot_heartbeat` first; this checks timing and the
    digest only. A robot is live only if all of these hold:

      1. Freshness: the heartbeat was issued within `grace_intervals` cadence
         periods of `now`. The cadence is the verifier's: `interval_seconds`
         when given, otherwise the heartbeat's declared interval but never
         more than `max_interval_seconds` (default one hour), so a robot cannot
         declare a cadence of years and stay live.
      2. Activity: the motion digest covers at least one sample.
      3. Conformance: the digest is well-formed, reports withinEnvelope true,
         and that flag agrees with a breach count of zero.
      4. Checked: the digest reports scopeChecked true, so its samples were
         checked against a scope the check could read in full. A digest built
         with no scope, or one that leaves scopeChecked out, is not live.
    """
    if type(grace_intervals) is not int or grace_intervals < 1:
        raise RoboticsError("grace_intervals must be an integer of at least 1")
    if type(max_interval_seconds) is not int or max_interval_seconds <= 0:
        raise RoboticsError("max_interval_seconds must be a positive integer")
    if not isinstance(credential, dict):
        return False
    return (
        _core.check(
            "is_live_params",
            {
                "params": {
                    "credential": credential,
                    "intervalSeconds": interval_seconds,
                    "graceIntervals": grace_intervals,
                    "maxIntervalSeconds": max_interval_seconds,
                }
            },
            now,
        )
        is True
    )


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _now_ns() -> int:
    import time as _time

    return _time.time_ns()


__all__ = [
    "ROBOT_HEARTBEAT_TYPE",
    "DEFAULT_GRACE_INTERVALS",
    "MAX_INTERVAL_SECONDS",
    "MotionSample",
    "MotionCollector",
    "validate_motion_digest",
    "build_robot_heartbeat",
    "verify_robot_heartbeat",
    "is_live",
]
