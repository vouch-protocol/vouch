"""
Robot perception provenance: signed, tamper-evident provenance for what a robot's
sensors captured.

A robot's cameras, lidar, radar, and microphones produce the evidence it acts on,
and that evidence is exactly what an attacker wants to spoof or an operator wants
to dispute after the fact. This module lets a robot sign the provenance of each
captured frame at capture time: a record binding the frame's hash, the sensor
that produced it, the modality, the capture time, and the robot's DID. The
records are hash-linked into an append-only chain, and a signed attestation
anchors a frame (or a segment of frames, via the chain head and entry count) to
the robot's key. The links alone show that no record was edited in place; only a
log checked against a signed head and count (:func:`verify_perception_segment`)
also shows that nothing was cut off the end or rebuilt.

The frames themselves are not carried here, only their hashes, so the log stays
small and the raw sensor data can live wherever the deployment keeps it. A
verifier with the frame recomputes its hash and checks it against the record.

This is the open layer: the robot signs frame hashes in software, reusing the
black-box chain semantics. Hosted signed-sensor storage and a perception
verification network are out of scope for the open layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional

from vouch._corecall import message
from vouch.profiles.robotics import _core
from vouch.profiles.robotics.blackbox import GENESIS_PREV_HASH, _mb64
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
PERCEPTION_TYPE = "PerceptionProvenanceCredential"
PERCEPTION_LOG_VERSION = "1.0"

# Standard sensor modalities. Implementers MAY use additional values, but these
# are the interoperable set a verifier can rely on.
MODALITIES = frozenset(
    {
        "camera",
        "lidar",
        "radar",
        "depth",
        "audio",
        "thermal",
    }
)


def hash_frame(frame: bytes) -> str:
    """Return the multibase (base64url) SHA-256 of a raw sensor frame."""
    if not isinstance(frame, (bytes, bytearray)):
        raise RoboticsError("frame must be bytes")
    return _core.call("hash_frame", {"frame": _core.b64(bytes(frame))})


@dataclass
class PerceptionLog:
    """
    Append-only, hash-linked log of sensor-frame provenance records.

    Each entry carries a sequence number, a timestamp, the sensor id, the
    modality, the frame hash, and the hash of the previous entry, so the
    sequence of perceived frames is tamper-evident. The frames are not stored;
    only their hashes are.
    """

    genesis_prev_hash: str = GENESIS_PREV_HASH
    _entries: List[Dict[str, Any]] = field(default_factory=list, init=False)
    _head: str = field(default="", init=False)

    def __post_init__(self) -> None:
        self._head = self.genesis_prev_hash

    def record(
        self,
        *,
        sensor_id: str,
        modality: str,
        frame: Optional[bytes] = None,
        frame_hash: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Append one frame-provenance record and return it. Provide either the raw
        `frame` (it is hashed) or a precomputed `frame_hash`.
        """
        if modality not in MODALITIES:
            raise RoboticsError(f"modality must be one of {sorted(MODALITIES)}, got {modality!r}")
        if not sensor_id:
            raise RoboticsError("sensor_id is required")
        if frame is not None and frame_hash is not None:
            raise RoboticsError("provide either frame or frame_hash, not both")
        if frame is not None:
            frame_hash = hash_frame(frame)
        if not frame_hash:
            raise RoboticsError("frame or frame_hash is required")

        out = _core.call(
            "perception_record_entry",
            {
                "params": {
                    "sensorId": sensor_id,
                    "modality": modality,
                    "frameHash": frame_hash,
                    "seq": len(self._entries),
                    "prevHash": self._head,
                    "timestamp": timestamp or _iso(datetime.now(timezone.utc)),
                }
            },
        )
        body = out["entry"]
        self._entries.append(body)
        self._head = body["entryHash"]
        return body

    def append(
        self,
        *,
        sensor_id: str,
        modality: str,
        frame: Optional[bytes] = None,
        frame_hash: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Append one frame-provenance record and return it.

        The same as :meth:`record`, by the name the black-box and safety
        logs use. It calls :meth:`record`, so both give the same entry.
        """
        return self.record(
            sensor_id=sensor_id,
            modality=modality,
            frame=frame,
            frame_hash=frame_hash,
            timestamp=timestamp,
        )

    def head(self) -> str:
        return self._head

    def count(self) -> int:
        return len(self._entries)

    def entries(self) -> List[Dict[str, Any]]:
        return [dict(e) for e in self._entries]


def verify_perception_log(
    entries: List[Dict[str, Any]],
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    *,
    limits: Any = None,
) -> "tuple[bool, Optional[str]]":
    """Verify the hash links over the perception log entries.

    This catches records edited in place. Use :func:`verify_perception_segment`
    to also catch a log cut short or rebuilt.
    ``limits`` (a :class:`vouch.policy.Policy` or its ``robotics`` section)
    raises or lowers the input limit (64 MiB and 1,000,000 entries by
    default); for a longer log use :mod:`vouch.profiles.robotics.segments`.
    """
    if not isinstance(entries, list):
        return False, "entries is not a list"
    try:
        res = _core.call(
            "verify_perception_log",
            {"entries": entries, "genesisPrevHash": genesis_prev_hash},
            limits,
        )
    except (_core.CoreError, TypeError, ValueError, RecursionError) as exc:
        return False, message(exc)
    return bool(res["ok"]), res.get("reason")


def build_perception_attestation(
    signer: Any,
    *,
    robot_did: str,
    sensor_id: str,
    modality: str,
    frame_hash: str,
    captured_at: Optional[datetime] = None,
    log_head: Optional[str] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
    log_count: Optional[int] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed PerceptionProvenanceCredential attesting that a robot's sensor
    captured a specific frame. When `log_head` (and `log_count`, the number of
    entries up to that head) is supplied, the attestation also anchors the
    segment of frames up to that chain head.

    ``post_quantum`` (True by default) signs it with two proofs, the Ed25519
    one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if modality not in MODALITIES:
        raise RoboticsError(f"modality must be one of {sorted(MODALITIES)}, got {modality!r}")
    if not frame_hash:
        raise RoboticsError("frame_hash is required")
    if log_count is not None and (type(log_count) is not int or log_count < 0):
        raise RoboticsError("log_count must be a non-negative integer")
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    captured = (captured_at or issued).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "sensorId": sensor_id,
        "modality": modality,
        "frameHash": frame_hash,
        "capturedAt": _iso(captured),
        "logHead": log_head,
        "logCount": log_count,
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_perception_attestation",
        {"robotSeed": _core.seed_of(signer), "params": {**params, **how}},
    )


def verify_perception_attestation(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    frame: Optional[bytes] = None,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a PerceptionProvenanceCredential.

    Checks the robot's proof, bound to the robot as issuer (it must also be
    ``credentialSubject.id``), the validity window at ``now`` and, when the
    raw `frame` is supplied, that its hash reproduces the attested frameHash.
    `public_key` is a ``{robot_did: key}`` map, a resolver, or the bare key of
    a did:key robot.

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, credentialSubject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if frame is not None and not isinstance(frame, (bytes, bytearray)):
        return False, None
    key = _core.issuer_key(credential, public_key, issuer_did=robot_did)
    if key is None:
        return False, None
    subject = _core.check(
        "verify_perception_attestation",
        {
            "credential": credential,
            "publicKey": key[0],
            "issuerDid": key[1],
            "frameMb": None if frame is None else _mb64(bytes(frame)),
            **rule,
        },
        now,
    )
    if not isinstance(subject, dict):
        return False, None
    return True, subject


def verify_perception_segment(
    entries: List[Dict[str, Any]],
    attestation: Dict[str, Any],
    public_key: Any,
    *,
    genesis_prev_hash: str = GENESIS_PREV_HASH,
    now: Optional[datetime] = None,
    robot_did: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[str]]":
    """Verify a perception log against the robot's signed head.

    The attestation must verify (see :func:`verify_perception_attestation`)
    and carry ``logHead`` and ``logCount``; the log must link correctly and
    end at that head with exactly that many entries.

    The attestation must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the robot's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the robot's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, reason).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(attestation, public_key, issuer_did=robot_did)
    if key is None:
        return False, "attestation does not verify"
    if not isinstance(entries, list):
        return False, "entries is not a list"
    try:
        res = _core.call(
            "verify_perception_segment",
            {
                "params": {
                    "entries": entries,
                    "attestation": attestation,
                    "genesisPrevHash": genesis_prev_hash,
                },
                "publicKey": key[0],
                "issuerDid": key[1],
                **_core.now_field(now),
                **rule,
            },
        )
    except (_core.CoreError, TypeError, ValueError, RecursionError) as exc:
        return False, message(exc)
    return bool(res["ok"]), res.get("reason")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "PERCEPTION_TYPE",
    "MODALITIES",
    "hash_frame",
    "PerceptionLog",
    "verify_perception_log",
    "verify_perception_segment",
    "build_perception_attestation",
    "verify_perception_attestation",
]
