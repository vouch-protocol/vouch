"""
Accountable teleoperation handoff: who or what was in control of a robot.

Control of a robot passes back and forth between an autonomous policy and one or
more human teleoperators: the autonomy drives, a remote operator takes over for a
hard case, control returns to autonomy. When something goes wrong, the first
question is who or what was in control at that moment. This module makes each
transfer of control a signed record, so the answer is verifiable rather than
asserted by a log.

A control handoff credential records that a receiving controller took control of a
robot from a releasing controller, tagged with the control mode (autonomous,
teleoperated, or shared), signed by the receiver, the party taking responsibility.
Linking each handoff forms a chain a verifier walks to establish who held control,
and a controller-at-time lookup returns who held it at any moment, so an incident
traces to the controller in charge then.

This is the open layer: signed handoff credentials, chain verification, a
controller-at-time helper, and software continuity checking. Latency-bound
safe-takeover enforcement and biometric operator binding are out of scope for the
open layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from vouch.profiles.robotics._signing import attach_proof
from vouch.profiles.robotics._verify import (
    WINDOW_FROM_REQUIRED,
    time_ns,
    verify_robotics_credential,
)
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

Now = Optional[Union[datetime, str]]

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
CONTROL_HANDOFF_TYPE = "ControlHandoffCredential"

# Control modes a verifier can rely on. Implementers MAY use additional values.
CONTROL_MODES = frozenset({"autonomous", "teleoperated", "shared"})


def build_control_handoff(
    receiver_signer: Any,
    *,
    robot_did: str,
    from_controller: str,
    to_controller: str,
    mode: str,
    handoff_at: Optional[datetime] = None,
    valid_seconds: Optional[int] = None,
    prev_handoff_id: Optional[str] = None,
    credential_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build a signed control handoff: the receiving controller `to_controller` takes
    control of `robot_did` from `from_controller` under `mode`, signed by the
    receiver (the party taking responsibility). A controller is a Vouch identity
    that may be an autonomous policy or a human operator. `prev_handoff_id` is
    the ``id`` of the previous handoff in the chain. `credential_id` sets this
    handoff's ``id`` (a fresh urn:uuid by default).
    """
    check_valid_seconds(valid_seconds)
    if not robot_did or not from_controller or not to_controller:
        raise RoboticsError("robot_did, from_controller, and to_controller are required")
    if mode not in CONTROL_MODES:
        raise RoboticsError(f"mode must be one of {sorted(CONTROL_MODES)}, got {mode!r}")
    issued = (handoff_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    subject: Dict[str, Any] = {
        "id": robot_did,
        "fromController": from_controller,
        "toController": to_controller,
        "mode": mode,
    }
    if prev_handoff_id is not None:
        subject["prevHandoffId"] = prev_handoff_id
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "id": credential_id or f"urn:uuid:{uuid.uuid4()}",
        "type": ["VerifiableCredential", CONTROL_HANDOFF_TYPE],
        "issuer": to_controller,
        "validFrom": _iso(issued),
        "credentialSubject": subject,
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, receiver_signer)


def verify_control_handoff(
    credential: Dict[str, Any],
    receiver_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
    to_controller: Optional[str] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """
    Verify a control handoff.

    Checks the receiver's proof, bound to the issuer (``receiver_public_key``
    is a ``{did: key}`` map, a resolver, or the bare key of a did:key
    receiver), that the issuer is the receiving controller, the validity
    window at ``now``, that the mode is one an interoperable verifier
    accepts, and (when given) that the handoff is for ``robot_did``. With
    ``receiver_public_key`` None, a did:key receiver verifies under its own
    key only when ``to_controller`` names it.

    Returns:
        (ok, subject).
    """
    res = verify_robotics_credential(
        credential,
        receiver_public_key,
        CONTROL_HANDOFF_TYPE,
        now=now,
        window=WINDOW_FROM_REQUIRED,
        issuer_did=to_controller,
    )
    if not res.ok:
        return False, None
    subject = res.subject
    for field_name in ("id", "fromController", "toController"):
        if not isinstance(subject.get(field_name), str) or not subject.get(field_name):
            return False, None
    if res.issuer != subject.get("toController"):
        return False, None
    if not isinstance(subject.get("mode"), str) or subject.get("mode") not in CONTROL_MODES:
        return False, None
    if robot_did is not None and subject.get("id") != robot_did:
        return False, None
    return True, subject


def verify_control_chain(
    handoffs: List[Dict[str, Any]],
    public_keys: Dict[str, Any],
    *,
    robot_did: str,
    origin_controller: Optional[str] = None,
    now: Now = None,
) -> "tuple[bool, Optional[str]]":
    """
    Verify an ordered list of control handoffs forms a valid chain.

    Every handoff must be for ``robot_did`` and verify under its receiver's
    key (from ``public_keys``, a map keyed by controller DID, or a resolver).
    Each toController must match the next link's fromController, each link
    after the first must name the previous link's ``id`` as
    ``prevHandoffId``, links must be in time order, and the first
    fromController must be `origin_controller`. Each earlier link must still
    have been valid when the next began, and the last at ``now``.

    ``origin_controller`` is required: with no known first controller,
    anyone could sign a first link taking control from themselves. Without
    it the result is (False, None).

    Returns:
        (ok, current_controller).
    """
    if not isinstance(robot_did, str) or not robot_did or not isinstance(handoffs, list):
        return False, None
    if not isinstance(origin_controller, str) or not origin_controller:
        return False, None
    expected_from = origin_controller
    current: Optional[str] = origin_controller
    prev_id: Optional[str] = None
    prev_time: Optional[int] = None
    for i, handoff in enumerate(handoffs):
        if not isinstance(handoff, dict):
            return False, None
        at: Now = now
        if i + 1 < len(handoffs):
            nxt = handoffs[i + 1]
            at = nxt.get("validFrom") if isinstance(nxt, dict) else None
            if time_ns(at) is None:
                return False, None
        ok, subject = verify_control_handoff(handoff, public_keys, robot_did=robot_did, now=at)
        if not ok or subject is None:
            return False, None
        if subject.get("fromController") != expected_from:
            return False, None
        this_time = time_ns(handoff.get("validFrom"))
        if this_time is None or (prev_time is not None and this_time < prev_time):
            return False, None
        if i > 0 and (prev_id is None or subject.get("prevHandoffId") != prev_id):
            return False, None
        this_id = handoff.get("id")
        prev_id = this_id if isinstance(this_id, str) and this_id else None
        prev_time = this_time
        current = subject.get("toController")
        expected_from = current
    return True, current


def controller_at(
    handoffs: List[Dict[str, Any]],
    at: str,
) -> Optional[str]:
    """
    Return the controller in charge at ISO time `at`: the receiver (toController) of
    the most recent handoff at or before `at`. Returns None if no handoff had
    occurred yet. `handoffs` is assumed in chain order.
    """
    when = _parse_iso(at) if isinstance(at, str) else None
    if when is None or not isinstance(handoffs, list):
        return None
    holder: Optional[str] = None
    for handoff in handoffs:
        if not isinstance(handoff, dict):
            continue
        start = _parse_iso(handoff.get("validFrom"))
        subject = handoff.get("credentialSubject")
        if not isinstance(subject, dict):
            continue
        to = subject.get("toController")
        if start is not None and start <= when and isinstance(to, str):
            holder = to
    return holder


class ControlContinuity:
    """The outcome of a control-continuity check: ok plus any gaps or overlaps."""

    def __init__(self, ok: bool, gaps: List[Dict[str, str]], overlaps: List[Dict[str, str]]):
        self.ok = ok
        self.gaps = gaps
        self.overlaps = overlaps

    def __repr__(self) -> str:
        return f"ControlContinuity(ok={self.ok}, gaps={self.gaps}, overlaps={self.overlaps})"


def check_control_continuity(handoffs: List[Dict[str, Any]]) -> ControlContinuity:
    """
    Confirm the control timeline is continuous and single-held: every handoff after
    the first begins where the previous one left off (its fromController is the
    previous toController), so there is no moment with no attributed controller and
    no moment with two. A link whose fromController is not the previous toController
    is reported as an overlap (two controllers claim authority across the seam); the
    same discontinuity leaves the prior controller's authority unaccounted for and
    is reported as a gap. Returns a ControlContinuity with the offending seams.
    """
    gaps: List[Dict[str, str]] = []
    overlaps: List[Dict[str, str]] = []
    prev_to: Optional[str] = None
    if not isinstance(handoffs, list):
        return ControlContinuity(False, [], [])
    for handoff in handoffs:
        subject = handoff.get("credentialSubject") if isinstance(handoff, dict) else None
        if not isinstance(subject, dict):
            return ControlContinuity(False, gaps, overlaps)
        frm = subject.get("fromController")
        to = subject.get("toController")
        frm = frm if isinstance(frm, str) else None
        to = to if isinstance(to, str) else None
        if prev_to is not None and frm != prev_to:
            seam = {"expected": prev_to, "found": frm or ""}
            gaps.append(seam)
            overlaps.append(seam)
        prev_to = to
    return ControlContinuity(not gaps and not overlaps, gaps, overlaps)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> Optional[int]:
    """A strict protocol time in ns (comparisons only), or None."""
    return time_ns(value)


__all__ = [
    "CONTROL_HANDOFF_TYPE",
    "CONTROL_MODES",
    "ControlContinuity",
    "build_control_handoff",
    "verify_control_handoff",
    "verify_control_chain",
    "controller_at",
    "check_control_continuity",
]
