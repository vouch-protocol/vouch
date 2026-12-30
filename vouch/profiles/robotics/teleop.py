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
from typing import Any, Dict, List, Mapping, Optional, Union

from vouch.profiles.robotics import _core
from vouch.profiles.robotics._verify import (
    time_ns,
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """
    Build a signed control handoff: the receiving controller `to_controller` takes
    control of `robot_did` from `from_controller` under `mode`, signed by the
    receiver (the party taking responsibility). A controller is a Vouch identity
    that may be an autonomous policy or a human operator. `prev_handoff_id` is
    the ``id`` of the previous handoff in the chain. `credential_id` sets this
    handoff's ``id`` (a fresh urn:uuid by default).

    ``post_quantum`` (True by default) signs the handoff with two proofs, the
    Ed25519 one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone. Raises ValueError
    when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(receiver_signer, post_quantum)
    check_valid_seconds(valid_seconds)
    if not robot_did or not from_controller or not to_controller:
        raise RoboticsError("robot_did, from_controller, and to_controller are required")
    if mode not in CONTROL_MODES:
        raise RoboticsError(f"mode must be one of {sorted(CONTROL_MODES)}, got {mode!r}")
    issued = (handoff_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "robotDid": robot_did,
        "fromController": from_controller,
        "toController": to_controller,
        "mode": mode,
        "validFrom": _iso(issued),
        "prevHandoffId": prev_handoff_id,
        "credentialId": credential_id or f"urn:uuid:{uuid.uuid4()}",
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return _core.call(
        "build_control_handoff",
        {"seed": _core.seed_of(receiver_signer), "params": {**params, **how}},
    )


def verify_control_handoff(
    credential: Dict[str, Any],
    receiver_public_key: Any,
    *,
    robot_did: Optional[str] = None,
    now: Now = None,
    to_controller: Optional[str] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    The handoff must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the receiver's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone, unless
    the receiver's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, subject).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    keys = _core.key_map(
        receiver_public_key, _core.issuers_of([credential]), issuer_did=to_controller
    )
    res = _core.check(
        "verify_control_handoff",
        {"params": {"credential": credential, "publicKeys": keys, "robotDid": robot_did}, **rule},
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res["subject"]


def verify_control_chain(
    handoffs: List[Dict[str, Any]],
    public_keys: Dict[str, Any],
    *,
    robot_did: str,
    origin_controller: Optional[str] = None,
    now: Now = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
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

    Each handoff in the chain must carry two proofs, Ed25519 and ML-DSA, by
    default: ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives its receiver's
    ML-DSA key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless its receiver's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, current_controller).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    if not isinstance(robot_did, str) or not robot_did or not isinstance(handoffs, list):
        return False, None
    if not isinstance(origin_controller, str) or not origin_controller:
        return False, None
    res = _core.check(
        "verify_control_chain",
        {
            "params": {
                "handoffs": handoffs,
                "publicKeys": _core.key_map(public_keys, _core.issuers_of(handoffs)),
                "robotDid": robot_did,
                "originController": origin_controller,
            },
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not res.get("ok"):
        return False, None
    return True, res.get("currentController")


def controller_at(
    handoffs: List[Dict[str, Any]],
    at: str,
) -> Optional[str]:
    """
    Return the controller in charge at ISO time `at`: the receiver (toController) of
    the most recent handoff at or before `at`. Returns None if no handoff had
    occurred yet. `handoffs` is assumed in chain order.
    """
    if not isinstance(at, str) or not isinstance(handoffs, list):
        return None
    res = _core.check("controller_at", {"params": {"handoffs": handoffs, "at": at}})
    return res.get("controller") if isinstance(res, dict) else None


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
    if not isinstance(handoffs, list):
        return ControlContinuity(False, [], [])
    res = _core.check("check_control_continuity", {"params": {"handoffs": handoffs}})
    if not isinstance(res, dict):
        return ControlContinuity(False, [], [])
    return ControlContinuity(bool(res["ok"]), list(res["gaps"]), list(res["overlaps"]))


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
