"""
Vouch Protocol for Gemini Robotics-ER 2: check every tool call before the robot moves.

Gemini Robotics-ER 2 plans a task and asks for robot tools through Gemini API
function calling. This module sits between that function call and the robot's
hardware. Before a tool runs, it checks the call against the robot's signed
grant, in the Vouch Protocol core:

1. no trusted emergency stop is out for this robot, and its heartbeat is fresh
   (when you give one);
2. the tool is one the grant names, the grant is signed by someone the robot
   trusts, has not ended and has not been revoked;
3. the point the call moves to (in meters, never image pixels) is inside the
   signed work area, and the force, speed, zone and time of day fit the
   physical limits the work area carries;
4. the grant's call rate is not used up;
5. a tool marked ``needs_approval`` waits for a person's signed approval of
   this exact call, and is refused when none comes in time.

A refused call never reaches the hardware. The refusal goes back to the model
as the function response, in plain words, so ER 2 can plan another step. Every
decision goes into a hash-chained audit trail that the robot signs at the end.

Vouch Protocol is the permission and record layer. It is not collision
avoidance and it is not a safety-rated controller: keep the robot's own
emergency stop, speed and force limits and safety controller in place.

::

    from vouch.integrations.gemini_robotics import guard_robot_tools, issue_robot_grant

    grant = issue_robot_grant(operator, robot=robot_did, tools=["move_arm", "grip"],
                              area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]},
                              limits={"maxForceN": 20, "maxSpeedMps": 0.5},
                              valid_seconds=8 * 3600)
    robot_tools = guard_robot_tools([move_arm, grip], robot=robot_signer, grant=grant,
                                    trust={operator_did: {"ed25519": operator_key,
                                                          "mldsa": operator_mldsa_key}})

    # Plain calls: hand the wrapped functions to google-genai as tools.
    config = types.GenerateContentConfig(tools=robot_tools.tools)
    # Live API: answer each tool call message, and call supersede() whenever
    # you send new text or speech, or reconnect.
    await session.send_tool_response(function_responses=robot_tools.respond(message.tool_call))

The google-genai package is needed only for :meth:`RobotTools.declarations`
and :meth:`RobotTools.respond`; install it with
``pip install "vouch-protocol[gemini-robotics]"``.
"""

from __future__ import annotations

import asyncio
import contextvars
import copy
import dataclasses
import functools
import hashlib
import inspect
import json
import logging
import math
import re
import secrets
import threading
import time
import typing
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from vouch import _steady_math
from vouch.accountability.audit_trail import AuditTrail, signed_export
from vouch.crypto.jcs import canonicalize

__all__ = [
    "ROBOT_GRANT_TYPE",
    "ROBOT_PEER_MESSAGE_TYPE",
    "MotorCheck",
    "RobotApprovalRequest",
    "RobotDecision",
    "robot_refusal_words",
    "RobotTool",
    "RobotTools",
    "check_motor_command",
    "current_robot_order",
    "guard_robot_tools",
    "issue_robot_grant",
    "robot_peer_message",
    "robot_tool",
]

#: The ``type`` of the small JSON object that carries a robot's two signed grants.
ROBOT_GRANT_TYPE = "RobotToolGrant"
#: The ``type`` of a signed message from one robot to another.
ROBOT_PEER_MESSAGE_TYPE = "RobotPeerMessage"

#: Where a decision goes in the audit trail (the entry's ``decision``).
ALLOWED = "allowed"
APPROVED = "approved"
REFUSED = "refused"
FAILED = "failed"
ALREADY_DONE = "already_done"
ACCEPTED = "accepted"

#: The words every refusal ends with, the same in every Vouch Protocol SDK.
_NOT_MOVED = "The robot did not move, so plan another step."

#: Argument names read as a position, force, speed or zone when a tool does not say.
_POSITION_NAMES = ("x", "y", "z")
_FORCE_NAME = "force_n"
_SPEED_NAME = "speed_mps"
_ZONE_NAME = "zone"

#: How long a signed order for a hand-off tool holds, in seconds.
ORDER_SECONDS = 300
#: The member of a hand-off order that holds the narrower limits its motor
#: commands must fit, when another tool needs a person's approval.
_HAND_OFF_LIMITS = "handOffLimits"
#: Each limit a hand-off order can narrow: the tool's amount and the limit's name.
_HAND_OFF_DIMENSIONS = (("force", "maxForceN"), ("speed", "maxSpeedMps"))
#: How old a robot-to-robot message may be when it arrives, in seconds.
PEER_MESSAGE_SECONDS = 120
# How far ahead of the reader's clock a robot-to-robot message may be signed,
# in seconds: the sender's clock may run a little fast.
_PEER_CLOCK_AHEAD_SECONDS = 5

_INSTALL = 'pip install "vouch-protocol[gemini-robotics]"'


def _genai_types() -> Any:
    """google.genai.types, or a clear ImportError that says how to install it."""
    try:
        from google.genai import types
    except ImportError as exc:  # pragma: no cover - depends on the environment
        raise ImportError(
            f"This needs Google's Gen AI SDK (google-genai). Install it with: {_INSTALL}"
        ) from exc
    return types


# ---------------------------------------------------------------------------
# Describing a tool
# ---------------------------------------------------------------------------

#: A force or speed: an argument name, a fixed number, or argument names whose
#: values are the parts of a vector (its size is checked).
Amount = Union[str, float, Tuple[str, ...]]


@dataclass(frozen=True)
class RobotTool:
    """How one robot tool's arguments map to the physical checks.

    Args:
        position: the three argument names that hold the point the tool moves
            to, in meters, in the same frame as the work area. None means the
            tool acts where the robot is, and ``where=`` gives that point.
        force: the argument that holds the force in newtons, a fixed number for
            a tool that always uses that force (0 for one that pushes on
            nothing), or a tuple of argument names that are the parts of a
            force vector.
        speed: the same for speed in m/s. A drive tool that takes velocities
            gives ``speed=("vx", "vy")`` and the size of that vector is checked.
        zone: the argument that holds the zone name, when the limits list zones.
        needs_approval: wait for a person's signed approval of each call.
        image_points: the arguments are ER 2 image points ([y, x] on a 0 to
            1000 grid), so the ``resolve=`` function turns them into meters
            before any check. The pixels themselves are never checked.
        instruction: the argument that holds a plain-language instruction for
            the robot's own controller (a vision-language-action model). The
            call is signed together with the robot's physical limits, so the
            controller checks each motor command itself
            (:func:`check_motor_command`). When another tool needs a person's
            approval, the order is narrowed to what the tools that run without
            a person may do, and setup refuses a tool set where that cannot
            keep a hand-off step from doing what the other tool waits for.
    """

    position: Optional[Tuple[str, str, str]] = None
    force: Optional[Amount] = None
    speed: Optional[Amount] = None
    zone: Optional[str] = None
    needs_approval: bool = False
    image_points: bool = False
    instruction: Optional[str] = None


_SPEC_ATTR = "__vouch_robot_tool__"


def _amount(value: Any, what: str) -> Any:
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        if not value or not all(isinstance(v, str) and v for v in value):
            raise ValueError(f"{what} must name the arguments that are its parts")
        return tuple(value)
    if not _finite(value):
        raise ValueError(f"a fixed {what} must be a finite number")
    return value


def robot_tool(
    func: Optional[Callable[..., Any]] = None,
    *,
    position: Optional[Sequence[str]] = None,
    force: Optional[Any] = None,
    speed: Optional[Any] = None,
    zone: Optional[str] = None,
    needs_approval: bool = False,
    image_points: bool = False,
    instruction: Optional[str] = None,
) -> Any:
    """Say how a tool's arguments map to the physical checks (see :class:`RobotTool`).

    The function is returned unchanged, with the description attached. A tool
    with no description is read from its argument names: ``x``, ``y``, ``z``
    for the point, ``force_n``, ``speed_mps`` and ``zone``::

        @robot_tool(needs_approval=True)
        def grip(force_n: float) -> str: ...
    """

    def attach(f: Callable[..., Any]) -> Callable[..., Any]:
        pos = None
        if position is not None:
            pos = tuple(position)
            if len(pos) != 3 or not all(isinstance(p, str) and p for p in pos):
                raise ValueError("position must name three arguments, for example ('x', 'y', 'z')")
        if instruction is not None and (not isinstance(instruction, str) or not instruction):
            raise ValueError("instruction must name the argument that holds the instruction")
        setattr(
            f,
            _SPEC_ATTR,
            RobotTool(
                position=pos,  # type: ignore[arg-type]
                force=_amount(force, "force"),
                speed=_amount(speed, "speed"),
                zone=zone,
                needs_approval=bool(needs_approval),
                image_points=bool(image_points),
                instruction=instruction,
            ),
        )
        return f

    return attach(func) if func is not None else attach


def _spec_of(func: Callable[..., Any], params: Mapping[str, inspect.Parameter]) -> RobotTool:
    """What :func:`robot_tool` said, with anything it left out read from the
    argument names."""
    said = getattr(func, _SPEC_ATTR, None)
    if not isinstance(said, RobotTool):
        said = RobotTool()
    reads_point = not said.image_points and not said.instruction
    named = RobotTool(
        position=said.position
        or (_POSITION_NAMES if reads_point and all(n in params for n in _POSITION_NAMES) else None),
        force=said.force
        if said.force is not None
        else (_FORCE_NAME if _FORCE_NAME in params else None),
        speed=said.speed
        if said.speed is not None
        else (_SPEED_NAME if _SPEED_NAME in params else None),
        zone=said.zone or (_ZONE_NAME if _ZONE_NAME in params else None),
        needs_approval=said.needs_approval,
        image_points=said.image_points,
        instruction=said.instruction,
    )
    names: List[str] = list(named.position or ())
    for value in (named.force, named.speed):
        if isinstance(value, str):
            names.append(value)
        elif isinstance(value, tuple):
            names.extend(value)
    names += [n for n in (named.zone, named.instruction) if n]
    for name in names:
        if name not in params:
            raise ValueError(f"{func.__name__} has no argument {name!r}")
    if named.image_points and named.instruction:
        raise ValueError(f"{func.__name__} cannot both take image points and an instruction")
    return named


# ---------------------------------------------------------------------------
# The grant
# ---------------------------------------------------------------------------


def issue_robot_grant(
    operator: Any,
    *,
    robot: str,
    tools: Sequence[str],
    area: Dict[str, Any],
    valid_seconds: int,
    limits: Optional[Dict[str, Any]] = None,
    rate: Optional[Dict[str, Any]] = None,
    needs_approval: Optional[Sequence[str]] = None,
    resource: Optional[str] = None,
    grant_id: Optional[str] = None,
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Issue a robot's grant for Gemini Robotics tools, signed by ``operator``.

    It holds two signed credentials, both made by the existing Vouch Protocol
    features and both for the robot's DID ``robot``:

    - ``toolGrant``: a delegation grant naming the tools the robot may call
      (its actions), on the resource ``resource`` (default ``robot/<DID>``),
      and, when given, the call ``rate`` (for example
      ``{"limit": 30, "window": "PT1M"}``: at most 30 calls a minute) and
      the tools in ``needs_approval`` (for example ``["grip"]``): every guard
      under the grant asks a person before they run, and a step it hands to
      the robot's controller may do only what its other tools may do;
    - ``areaGrant``: a geoscoped grant with the work area (a box, sphere or
      altitude band in meters) and, when given, the physical ``limits``
      (``maxForceN``, ``maxSpeedMps``, ``maxSpeedNearHumansMps``,
      ``allowedZones``, ``shiftWindows``).

    Both end after ``valid_seconds``. To revoke them early, add a status entry
    to each with ``vouch.profiles.robotics.attach_credential_status``.

    Both carry two signatures, Ed25519 and ML-DSA, so the operator needs an
    ML-DSA key. ``post_quantum=False`` signs them with the Ed25519 key alone;
    a robot then accepts them only when its guard runs with
    ``post_quantum=False`` too.
    """
    from vouch._operator_grant import signer_grant
    from vouch.autosign import resolve_signer
    from vouch.profiles.robotics.geoscope import build_geoscoped_grant

    names = list(tools)
    if not names or not all(isinstance(n, str) and n for n in names):
        raise ValueError("tools must name at least one tool")
    if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds <= 0:
        raise ValueError("valid_seconds must be a positive whole number of seconds")
    if post_quantum is not True and post_quantum is not False:
        raise ValueError("post_quantum is True or False")
    if rate is not None:
        _take_rate(rate, [], 0)
    signer = resolve_signer(getattr(operator, "signer", operator))
    if signer is None:
        raise ValueError("the operator has no signing key")
    intent: Dict[str, Any] = {
        "action": names if len(names) > 1 else names[0],
        "target": robot,
        "resource": resource or f"robot/{robot}",
        "delegatee": robot,
    }
    if rate is not None:
        intent["rate"] = dict(rate)
    if isinstance(needs_approval, str):
        raise ValueError('needs_approval must list the tools, for example ["grip"]')
    gated: List[str] = []
    for name in needs_approval or ():
        if not isinstance(name, str) or name not in names or name in gated:
            raise ValueError(
                f"needs_approval must list tools the grant names, once each, got {name!r}"
            )
        gated.append(name)
    if gated:
        intent["needsApproval"] = gated
    tool_grant = signer_grant(signer, None).grant(
        signer,
        intent,
        valid_seconds=valid_seconds,
        reputation_score=None,
        post_quantum=post_quantum,
    )
    area_grant = build_geoscoped_grant(
        signer,
        holder_did=robot,
        grant_id=grant_id or f"urn:uuid:{_uuid4()}",
        region=area,
        valid_seconds=valid_seconds,
        physical_scope=limits,
        post_quantum=post_quantum,
    )
    return {"type": ROBOT_GRANT_TYPE, "toolGrant": tool_grant, "areaGrant": area_grant}


def _take_rate(rate: Any, used_ms: List[int], at_ms: int) -> Tuple[bool, List[int]]:
    """Whether one more call may run now under ``rate``, counted in the core
    (``rate.take``), and the call times to keep. ValueError for a rate that
    cannot be read."""
    from vouch import _corecall

    try:
        answer = _corecall.call_secret(
            "limits_rules", {"fn": "rate.take", "rate": rate, "usedMs": used_ms, "atMs": at_ms}
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(
            'rate must look like {"limit": 30, "window": "PT1M"}: ' + _corecall.message(exc)
        ) from None
    return answer.get("allowed") is True, list(answer.get("usedMs") or [])


def _uuid4() -> str:
    import uuid

    return str(uuid.uuid4())


def _sha256_jcs(value: Any) -> str:
    """SHA-256 (hex) of the JCS form of ``value``, the same in every SDK."""
    return hashlib.sha256(canonicalize(value)).hexdigest()


# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------


@dataclass
class RobotDecision:
    """What the guard decided for one call.

    ``decision`` is ``allowed``, ``approved``, ``already_done`` or ``refused``.
    ``words`` is the plain sentence the model gets back for a refusal.
    ``reasons`` are the fixed reason codes (and the core's own reasons for a
    physical limit).
    """

    tool: str
    decision: str
    reasons: List[str] = field(default_factory=list)
    words: str = ""
    approvers: List[str] = field(default_factory=list)
    call_id: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision in (ALLOWED, APPROVED, ALREADY_DONE)


@dataclass(frozen=True)
class RobotApprovalRequest:
    """One call waiting for a person's approval.

    The approver signs a physical-action approval for ``action_id`` and
    ``robot_did`` (``vouch.profiles.robotics.build_action_approval``) and the
    ``approve`` function returns it. ``action_id`` is a digest of the robot,
    the tool, the arguments, the place in the room, the grant, the call id, a
    fresh one-time value and ``expires``: an approval holds for this one call
    and no other, and only until ``expires``. ``world`` is the place in meters
    (and any force or speed) that the image points were turned into, for a
    tool that takes image points; show it to the person.
    """

    tool: str
    arguments: Dict[str, Any]
    action_id: str
    robot_did: str
    call_id: str = ""
    expires: str = ""
    world: Optional[Dict[str, Any]] = None


def _refusal(tool: str, why: str) -> str:
    return f"Vouch Protocol refused {tool}: {why}. {_NOT_MOVED}"


_WHY = {
    "unknown_tool": "it is not one of this robot's tools",
    "stopped": "an emergency stop is in force for this robot",
    "stale_heartbeat": "the robot's heartbeat is missing or too old",
    "tool_not_granted": "the robot's signed grant does not cover this tool",
    "grant_not_verified": (
        "the robot's signed grant does not hold now (it may have ended, "
        "or it is not signed by someone the robot trusts)"
    ),
    "revoked": "the robot's signed grant has been revoked",
    "status_unknown": "the robot's grant could not be checked for revocation",
    "area_not_verified": (
        "the robot's signed work area does not hold now (it may have ended, "
        "or it is not signed by someone the robot trusts)"
    ),
    "no_resolver": (
        "its arguments are image points and there is no way to turn them into a place in the room"
    ),
    "bad_resolution": "its image points could not be turned into a place in the room",
    "outside_area": "the point is outside the robot's allowed work area",
    "rate_limited": "the robot's grant allows no more calls right now",
    "rate_not_counted": (
        "the robot's grant sets a call rate and the installed Vouch Protocol core "
        "cannot count call rates yet, so every call under this grant is refused "
        "until a newer core is installed"
    ),
    "no_approval": "no person approved it in time",
    "approval_not_valid": "the approval does not hold for this exact call",
    "superseded": "a newer instruction replaced it",
    "not_recorded": "its record could not be written",
}


def robot_refusal_words(tool: str, code: str, detail: str = "") -> str:
    """The plain sentence for a refusal code, the same in every SDK."""
    if code == "bad_arguments":
        return _refusal(tool, detail)
    if code == "over_limits":
        return _refusal(tool, f"it is past the robot's physical limits ({detail})")
    return _refusal(tool, _WHY[code])


# ---------------------------------------------------------------------------
# Reading the model's arguments
# ---------------------------------------------------------------------------

_NUMBER_TEXT = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")
_INT_TEXT = re.compile(r"^[+-]?\d+$")
#: The largest whole number every language reads exactly.
_MAX_EXACT = 2**53 - 1


def _finite(value: Any) -> bool:
    return (type(value) is int) or (type(value) is float and math.isfinite(value))


def _number(value: Any) -> Optional[float]:
    """A finite number from a resolver (numpy numbers too) as a float, else None."""
    if isinstance(value, (bool, str, bytes)):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _plain_json(name: str, value: Any) -> Any:
    """``value`` as plain JSON, every number finite and exact in every language."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if type(value) is int:
        return float(value) if abs(value) > _MAX_EXACT else value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError(f"argument {name} is not a finite number")
        return value
    if isinstance(value, (list, tuple)):
        return [_plain_json(name, v) for v in value]
    if isinstance(value, Mapping):
        out = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"argument {name} is not plain JSON")
            out[k] = _plain_json(name, v)
        return out
    raise ValueError(f"argument {name} is not plain JSON")


def _kind(annotation: Any) -> Optional[str]:
    """The JSON kind an annotation asks for: number, integer, boolean, string."""
    args = getattr(annotation, "__args__", None)
    if args and type(None) in args:  # Optional[X]
        rest = [a for a in args if a is not type(None)]
        annotation = rest[0] if len(rest) == 1 else None
    return {float: "number", int: "integer", bool: "boolean", str: "string"}.get(annotation)  # type: ignore[call-overload]


def coerce_argument(name: str, kind: Optional[str], value: Any) -> Any:
    """The value the tool gets, or ValueError with plain words.

    The model may send a number as text ("0.4"); that is read as a number.
    NaN, infinity and text that is not a plain number are refused.
    """
    if kind == "number":
        if isinstance(value, str) and _NUMBER_TEXT.match(value.strip()):
            value = float(value.strip())
        if not _finite(value):
            raise ValueError(f"argument {name} is not a finite number")
        if type(value) is int and abs(value) > _MAX_EXACT:
            # Read as every language reads it: a float.
            value = float(value)
        return value
    if kind == "integer":
        if isinstance(value, str) and _INT_TEXT.match(value.strip()):
            value = int(value.strip())
        elif type(value) is float and value.is_integer():
            value = int(value)
        if type(value) is not int:
            raise ValueError(f"argument {name} is not a whole number")
        if abs(value) > _MAX_EXACT:
            raise ValueError(f"argument {name} is too large")
        return value
    if kind == "boolean":
        if isinstance(value, str) and value.strip().lower() in ("true", "false"):
            value = value.strip().lower() == "true"
        if type(value) is not bool:
            raise ValueError(f"argument {name} is not true or false")
        return value
    if kind == "string":
        if not isinstance(value, str):
            raise ValueError(f"argument {name} is not text")
        return value
    return _plain_json(name, value)


# ---------------------------------------------------------------------------
# Stops and revocation, for the guard and for the robot's controller
# ---------------------------------------------------------------------------


def _check_stop_options(stops: Any, stop_authorities: Any, fleet: Any = None) -> None:
    # A name on its own would be read letter by letter, and its stops missed.
    if fleet is not None and not (
        isinstance(fleet, (list, tuple, set, frozenset))
        and all(isinstance(n, str) and n for n in fleet)
    ):
        raise ValueError('fleet= must be a list of names, for example ["fleet:cell-1"]')
    if (stops is None) != (not stop_authorities):
        raise ValueError(
            "give stops= (returns the emergency stops seen so far) together with "
            "stop_authorities= (the DIDs and keys allowed to stop this robot)"
        )


def _readable_stop(entry: Any) -> bool:
    """Whether ``entry`` has the parts every signed stop has. Whether the
    signature holds is a separate question."""
    if not isinstance(entry, dict) or not entry.get("issuer") or not entry.get("proof"):
        return False
    subject = entry.get("credentialSubject")
    return isinstance(subject, dict) and all(
        isinstance(subject.get(k), str) for k in ("id", "command")
    )


def _stop_in_force(
    stops: Optional[Callable[[], Any]],
    authorities: Mapping[str, Any],
    targets: Any,
    now: datetime,
) -> bool:
    """True when a trusted emergency stop names one of ``targets``, or when
    the stops cannot be read. ``stops`` returns a list of stops: anything else
    (one stop on its own, or a list entry that is not a whole stop, for
    example) cannot be read, so it counts as a stop. A target matches only as
    exactly the same text."""
    from vouch.profiles.robotics.blackbox import EMERGENCY_STOP, verify_killswitch_credential

    if stops is None:
        return False
    authorities, _ = _pinned(authorities, "stop_authorities")
    try:
        got = stops()
        if not isinstance(got, (list, tuple)):
            return True
        seen = list(got)
    except Exception:  # noqa: BLE001 - stops that cannot be read count as a stop
        return True
    for credential in seen:
        if not _readable_stop(credential):
            return True
        try:
            # A stop fails safe: one signed by a trusted authority's Ed25519
            # key is honored, with or without its ML-DSA proof.
            ok, subject = verify_killswitch_credential(
                credential,
                dict(authorities),
                trusted_authorities=set(authorities),
                now=now,
                require_post_quantum=False,
            )
        except Exception:  # noqa: BLE001 - a stop nobody trusted signed is ignored
            continue
        if (
            ok
            and isinstance(subject, dict)
            and subject.get("command") == EMERGENCY_STOP
            and isinstance(subject.get("id"), str)
            and subject["id"] in targets
        ):
            return True
    return False


def _pinned(keys: Mapping[str, Any], name: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Split ``keys`` (``{did: key}``) into its Ed25519 keys and its ML-DSA keys.

    A key is the DID's Ed25519 public key, or a pin as a policy's
    ``trust.keys`` has it: ``{"ed25519": key, "mldsa": key}``. Robot
    credentials carry two proofs, Ed25519 and ML-DSA, and a check needs the
    signer's ML-DSA key from its pin to accept them.

    Raises:
        ValueError: a pin names no Ed25519 key, or names a key a robot check
            does not read.
    """
    ed: Dict[str, Any] = {}
    mldsa: Dict[str, Any] = {}
    for did, key in keys.items():
        if hasattr(key, "ed25519") and not isinstance(key, Mapping):  # a policy's pinned key
            key = {
                n: getattr(key, n)
                for n in ("ed25519", "mldsa", "slhdsa128")
                if getattr(key, n, None) is not None
            }
        if isinstance(key, Mapping) and ("ed25519" in key or "mldsa" in key):
            other = sorted(set(key) - {"ed25519", "mldsa"})
            if other or key.get("ed25519") is None:
                raise ValueError(
                    f'{name}: the pin of {str(did)[:80]} names "ed25519" and "mldsa" '
                    f"keys only, and always its Ed25519 key"
                    + (f", not {other[0]!r}" if other else "")
                )
            ed[did] = key["ed25519"]
            if key.get("mldsa") is not None:
                mldsa[did] = key["mldsa"]
        else:
            ed[did] = key
    return ed, mldsa


def _post_quantum_choice(post_quantum: Any, where: str) -> bool:
    """Check ``post_quantum`` (True by default), and log the opt-out."""
    if post_quantum is not True and post_quantum is not False:
        raise ValueError("post_quantum is True or False")
    if not post_quantum:
        logging.getLogger(__name__).warning(
            "%s runs with post_quantum=False: the robot signs with its Ed25519 key alone, and "
            "a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still "
            "needs its proof.",
            where,
        )
    return post_quantum


def _own_mldsa(signer: Any, did: str) -> Dict[str, Any]:
    """``{did: ML-DSA public key}`` of a signer that holds one, else empty."""
    try:
        return {did: signer.public_key_mldsa()}
    except (AttributeError, ValueError):  # a signer with no ML-DSA key has none to give
        return {}


def _revocation_code(
    credentials: Sequence[Any],
    trust: Mapping[str, Any],
    status_lists: Optional[Callable[[str], Dict[str, Any]]],
    now: datetime,
    trust_mldsa: Mapping[str, Any],
) -> Optional[str]:
    """None when none of ``credentials`` is revoked; ``revoked``, or
    ``status_unknown`` when a status cannot be read (fail closed). A list
    from a DID with a pinned ML-DSA key in ``trust_mldsa`` is checked with
    both keys."""
    from vouch.profiles.robotics.revocation import check_robot_credential_status
    from vouch.verifier import _coerce_ed25519_public_key

    def key_of(did: str, _vm: Any = None) -> Any:
        key = trust.get(did)
        return None if key is None else _coerce_ed25519_public_key(key)

    for credential in credentials:
        if not isinstance(credential, dict):
            return "status_unknown"
        entries = credential.get("credentialStatus")
        if entries is None:
            continue
        if status_lists is None:
            return "status_unknown"
        entries = entries if isinstance(entries, list) else [entries]
        urls = {e.get("statusListCredential") if isinstance(e, dict) else None for e in entries}
        if not urls or not all(isinstance(u, str) and u for u in urls):
            return "status_unknown"
        for url in sorted(urls):
            try:
                revoked = check_robot_credential_status(
                    credential,
                    status_lists(url),
                    key_resolver=key_of,
                    now=now,
                    mldsa_keys=trust_mldsa,
                )
            except Exception:  # noqa: BLE001 - a list that cannot be read fails closed
                return "status_unknown"
            if revoked:
                return "revoked"
    return None


# ---------------------------------------------------------------------------
# Orders for a robot's own controller
# ---------------------------------------------------------------------------

_ORDER: "contextvars.ContextVar[Optional[Dict[str, Any]]]" = contextvars.ContextVar(
    "vouch_robot_order", default=None
)


def current_robot_order() -> Optional[Dict[str, Any]]:
    """The signed order for the hand-off tool call running now, else None.

    Inside a tool marked ``robot_tool(instruction=...)``, hand this to the
    robot's own controller together with the instruction. The controller
    checks each motor command against it with :func:`check_motor_command`.
    """
    return _ORDER.get()


@dataclass
class MotorCheck:
    """What :func:`check_motor_command` found. ``ok`` is True only when every
    check passed; ``reasons`` holds the refusal codes otherwise."""

    ok: bool
    reasons: List[str] = field(default_factory=list)
    instruction: str = ""


def check_motor_command(
    order: Dict[str, Any],
    *,
    robot: str,
    trust: Mapping[str, Any],
    point: Sequence[float],
    robot_key: Optional[Any] = None,
    force_n: Optional[float] = None,
    speed_mps: Optional[float] = None,
    near_humans: Optional[bool] = None,
    zone: Optional[str] = None,
    now: Optional[datetime] = None,
    stops: Optional[Callable[[], Sequence[Dict[str, Any]]]] = None,
    stop_authorities: Optional[Mapping[str, Any]] = None,
    fleet: Optional[Sequence[str]] = None,
    status_lists: Optional[Callable[[str], Dict[str, Any]]] = None,
    post_quantum: bool = True,
) -> MotorCheck:
    """Check one motor command on the robot's side, against a signed order.

    Run this in the robot's controller (for example the ROS 2 node in front of
    the motors) for every command the controller is about to send, when the
    plan came from a hand-off tool. It checks, in the Vouch Protocol core:

    - no trusted emergency stop names ``robot`` (or a name in ``fleet``), when
      you give ``stops`` with ``stop_authorities``. A stop halts the commands
      of an order that was already signed, and stops that cannot be read
      count as a stop;
    - the order is signed by ``robot`` under a tool grant from someone in
      ``trust``, and still holds at ``now``. The order and the grants carry
      two signatures, Ed25519 and ML-DSA, and both must hold. So each key in
      ``trust`` is a pin with both keys, as a policy's ``trust.keys`` has
      it: ``{"ed25519": key, "mldsa": key}``. ``robot_key`` is the robot's
      pin. A did:key robot carries its Ed25519 key in its DID, and its pin
      still names its ML-DSA key. For any other robot (did:web, for example)
      the command is refused with ``robot_key_needed`` when ``robot_key`` is
      not given. Take that key from the controller's own configuration,
      never from the order or a message: it is what ties the order to the
      robot. ``robot_key`` only checks the robot's own signature: it never
      lets the robot start a grant;
    - neither the tool grant nor the work area has been revoked. A grant that
      can be revoked needs ``status_lists`` (fetches a signed status list by
      its URL); without it, or when the list cannot be read, the command is
      refused;
    - the work area the order carries is signed by someone in ``trust`` for
      ``robot`` and holds at ``now``;
    - ``point`` (meters, in the work area's frame) is inside the work area;
    - the force, speed, people-near flag, zone and time of day fit the
      physical limits. A value the limits need but the command leaves out is
      refused, and ``near_humans`` left as None counts as a person near;
    - when another tool needs a person's approval, the order carries
      ``handOffLimits``: the most force and speed the tools that run without
      a person may use. The command must fit them too, and those reasons start
      with ``hand_off_limits:``. A hand-off order under a grant that names
      tools needing approval (``needs_approval`` in
      :func:`issue_robot_grant`) and carries no such limits is refused as
      ``order_not_verified``.

    ``post_quantum=False`` is the opt-out, for a robot whose guard runs with
    it: an order or grant signed with the Ed25519 key alone is accepted when
    its signer's pin names no ML-DSA key. The opt-out is logged.

    Returns a :class:`MotorCheck`; send the command only when ``ok`` is True.
    """
    import vouch
    from vouch.profiles.robotics.capability import PhysicalAction, check_physical_action
    from vouch.profiles.robotics.geoscope import geoscope_permits, verify_geoscoped_grant

    _check_stop_options(stops, stop_authorities, fleet)
    both = _post_quantum_choice(post_quantum, "check_motor_command")
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if _stop_in_force(stops, stop_authorities or {}, {robot} | set(fleet or ()), moment):
        return MotorCheck(False, ["stopped"])
    if not isinstance(order, dict) or order.get("issuer") != robot:
        return MotorCheck(False, ["order_not_verified"])
    if robot_key is None and not str(robot).startswith("did:key:"):
        return MotorCheck(False, ["robot_key_needed"])
    trust, trust_mldsa = _pinned(trust, "trust")
    robot_mldsa: Optional[Any] = None
    if robot_key is not None:
        pinned, own = _pinned({robot: robot_key}, "robot_key")
        robot_key, robot_mldsa = pinned[robot], own.get(robot)
    try:
        outcome = vouch.verify(
            order,
            public_key=robot_key,
            mldsa_public_key=robot_mldsa,
            mldsa_key_resolver=trust_mldsa.get,
            require_post_quantum=both,
            trusted_root=dict(trust),
            allow_did_resolution=False,
            replay_store=False,
            check_status=False,
            now=moment,
            # You name this robot, so its area grant alone vouches for its key.
            _callers_by_name=(robot,) if both else (),
        )
    except Exception:  # noqa: BLE001 - an order that cannot be read does not hold
        return MotorCheck(False, ["order_not_verified"])
    intent = (order.get("credentialSubject") or {}).get("intent") or {}
    instruction = intent.get("instruction") if isinstance(intent, dict) else None
    area_grant = intent.get("areaGrant") if isinstance(intent, dict) else None
    chain = (order.get("credentialSubject") or {}).get("delegationChain")
    grants = [link.get("parentCredential") for link in chain or [] if isinstance(link, dict)]
    if (
        not outcome.valid
        or not isinstance(instruction, str)
        or not isinstance(area_grant, dict)
        or not grants
        or len(grants) != len(chain)
        or not all(isinstance(g, dict) for g in grants)
    ):
        return MotorCheck(False, ["order_not_verified"])
    # A grant that names tools needing a person's approval holds every hand-off
    # order made under it to the hand-off limits, unless the hand-off tool
    # itself needs approval. An order without them was not made by a guard that
    # follows the grant.
    for g in grants:
        listed = _approval_tools(g)
        if listed is None or (
            listed and intent.get("action") not in listed and _HAND_OFF_LIMITS not in intent
        ):
            return MotorCheck(False, ["order_not_verified"])
    code = _revocation_code(grants + [area_grant], trust, status_lists, moment, trust_mldsa)
    if code:
        return MotorCheck(False, [code], instruction)
    ok, subject = verify_geoscoped_grant(
        area_grant, dict(trust), now=moment, mldsa_keys=trust_mldsa, require_post_quantum=both
    )
    if not ok or not isinstance(subject, dict) or subject.get("id") != robot:
        return MotorCheck(False, ["area_not_verified"], instruction)
    try:
        here = [_number(v) for v in point]
    except TypeError:
        here = []
    if len(here) != 3 or None in here or not geoscope_permits(subject, here):
        return MotorCheck(False, ["outside_area"], instruction)
    action = PhysicalAction(
        force_n=force_n,
        speed_mps=speed_mps,
        near_humans=near_humans,
        zone=zone,
        time_hm=moment.astimezone().strftime("%H:%M"),
    )
    scope = subject.get("physicalScope")
    if scope is not None:
        result = check_physical_action(scope, action)
        if not result.ok:
            return MotorCheck(False, ["over_limits"] + list(result.reasons), instruction)
    if _HAND_OFF_LIMITS in intent:
        # The robot signed narrower limits into the order: what its tools that
        # run without a person may do. They only narrow the work area's limits.
        result = check_physical_action(intent[_HAND_OFF_LIMITS], action)
        if not result.ok:
            reasons = [f"hand_off_limits: {r}" for r in result.reasons]
            return MotorCheck(False, ["over_limits"] + reasons, instruction)
    return MotorCheck(True, [], instruction)


def _approval_tools(tool_grant: Any) -> Optional[List[str]]:
    """The tools the operator's grant says need a person's approval (the
    ``needsApproval`` list in the tool grant's intent), or None when the list
    cannot be read. A grant with no list names none."""
    subject = tool_grant.get("credentialSubject") if isinstance(tool_grant, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    listed = intent.get("needsApproval", []) if isinstance(intent, dict) else []
    if not isinstance(listed, list) or not all(isinstance(n, str) and n for n in listed):
        return None
    return list(listed)


def _hand_off_limits(tools: Sequence[RobotTool], scope: Any) -> Dict[str, Any]:
    """What a hand-off step may do when no person approves it: at most what the
    tools that run without a person may do (``tools``), within the work area's
    limits ``scope``.

    For each of force and speed, a tool's fixed amount counts, and a tool that
    reads the amount from its arguments (or does not say) counts as the work
    area's limit. The highest one is the hand-off limit. When the work area
    has no limit there, and a tool may use any amount, there is no hand-off
    limit for it either.
    """
    limits: Dict[str, Any] = {}
    for dim, key in _HAND_OFF_DIMENSIONS:
        given = scope.get(key) if isinstance(scope, dict) else None
        cap = given if _finite(given) and given >= 0 else None  # None: no limit
        top: Any = 0
        for spec in tools:
            fixed = getattr(spec, dim)
            if _finite(fixed):
                value: Any = max(fixed, 0)
                if cap is not None:
                    value = min(value, cap)
            else:
                value = cap
            if value is None:
                top = None
                break
            top = max(top, value)
        if top is not None:
            limits[key] = top
    return limits


def _held_apart(spec: RobotTool, limits: Dict[str, Any]) -> bool:
    """Whether the hand-off limits keep a hand-off step from doing what the
    tool ``spec`` (one that needs a person) does: the tool uses some force or
    speed above zero that the hand-off limits hold at zero. A hand-off tool
    can ask for anything in its instruction, so it is never held apart."""
    if spec.instruction:
        return False
    for dim, key in _HAND_OFF_DIMENSIONS:
        amount = getattr(spec, dim)
        above_zero = isinstance(amount, (str, tuple)) or (_finite(amount) and amount > 0)
        if above_zero and key in limits and limits[key] == 0:
            return True
    return False


# ---------------------------------------------------------------------------
# Messages from one robot to another
# ---------------------------------------------------------------------------


def _peer_task_id(text: str, nonce: str) -> str:
    return "urn:vouch:robot-message:" + _sha256_jcs({"text": text, "nonce": nonce})


_PEER_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,3}))?Z", re.ASCII)


def _peer_time(value: Any) -> datetime:
    """A peer message's signed time: UTC (``Z``), whole seconds or one to
    three fraction digits. Every SDK reads that exactly, so each gives the
    same answer; any other form raises ValueError."""
    m = _PEER_TIME.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        raise ValueError("not a peer message time")
    whole = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return whole + timedelta(milliseconds=int((m.group(2) or "").ljust(3, "0")))


def _peer_replay_key(robot: str, sender: str, task_id: str) -> str:
    """Where a message already read is kept: 64 hex characters, the same in every SDK."""
    return hashlib.sha256(f"robot-message:{robot}:{sender}:{task_id}".encode("utf-8")).hexdigest()


def robot_peer_message(sender: Any, *, to: str, text: str) -> Dict[str, Any]:
    """A signed message from robot ``sender`` to the robot whose DID is ``to``.

    It carries a custody release signed by the sender that names a digest of
    the text and a one-time value, so the receiver can tell who sent it, that
    the text was not changed and that it is not an old message sent again.
    The receiver reads it with :meth:`RobotTools.read_peer_message`.
    """
    from vouch.profiles.robotics.custody import build_release

    if not isinstance(text, str) or not text or not isinstance(to, str) or not to:
        raise ValueError("a peer message needs text and the receiving robot's DID")
    signer = getattr(sender, "signer", sender)
    nonce = secrets.token_hex(16)
    release = build_release(signer, task_id=_peer_task_id(text, nonce), to_actor=to)
    return {"type": ROBOT_PEER_MESSAGE_TYPE, "text": text, "nonce": nonce, "release": release}


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------


@dataclass
class _Tool:
    name: str
    func: Callable[..., Any]
    spec: RobotTool
    params: Dict[str, inspect.Parameter]
    kinds: Dict[str, Optional[str]]


@dataclass
class _Run:
    """The last call that ran, for the "already done" check."""

    key: str
    done: threading.Event
    call_id: str = ""
    result: Any = None
    ok: bool = False
    finished: float = 0.0


@dataclass
class _Checked:
    """What the checks found for a call that may run."""

    args: Dict[str, Any]
    signed: Optional[Dict[str, Any]] = None
    order: Optional[Dict[str, Any]] = None
    world: Optional[Dict[str, Any]] = None


def _ask(read: Optional[Callable[[], Any]]) -> Any:
    """What a developer's reading function returns, or None when there is
    none or it fails. None always counts against the call."""
    if read is None:
        return None
    try:
        return read()
    except Exception:  # noqa: BLE001 - a reading that fails is no reading
        return None


class _Refused(Exception):
    def __init__(self, decision: RobotDecision) -> None:
        super().__init__(decision.words)
        self.decision = decision


class RobotTools:
    """The guarded tools. Build it with :func:`guard_robot_tools`."""

    def __init__(
        self,
        tools: Sequence[Callable[..., Any]],
        *,
        robot: Any,
        grant: Dict[str, Any],
        trust: Mapping[str, Any],
        where: Optional[Callable[[], Sequence[float]]] = None,
        near_humans: Optional[Callable[[], Optional[bool]]] = None,
        zone: Optional[Callable[[], Optional[str]]] = None,
        resolve: Optional[Callable[[str, Dict[str, Any]], Mapping[str, Any]]] = None,
        approve: Optional[Callable[[RobotApprovalRequest], Any]] = None,
        approvers: Optional[Mapping[str, Any]] = None,
        threshold: int = 1,
        approval_timeout_seconds: float = 60.0,
        stops: Optional[Callable[[], Sequence[Dict[str, Any]]]] = None,
        stop_authorities: Optional[Mapping[str, Any]] = None,
        fleet: Optional[Sequence[str]] = None,
        status_lists: Optional[Callable[[str], Dict[str, Any]]] = None,
        heartbeat: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
        peers: Optional[Mapping[str, Any]] = None,
        peer_replay_store: Optional[Any] = None,
        repeat_window_seconds: float = 0.0,
        trail: Optional[Union[AuditTrail, str]] = None,
        clock: Optional[Callable[[], datetime]] = None,
        post_quantum: bool = True,
    ) -> None:
        self._signer = getattr(robot, "signer", robot)
        did = self._signer.get_did() if hasattr(self._signer, "get_did") else None
        if not isinstance(did, str) or not did:
            raise ValueError("robot must be the robot's Signer (or an identity with .signer)")
        self.robot_did = did
        if not isinstance(grant, dict) or grant.get("type") != ROBOT_GRANT_TYPE:
            raise ValueError(f"grant must be a {ROBOT_GRANT_TYPE} from issue_robot_grant")
        if not isinstance(grant.get("toolGrant"), dict) or not isinstance(
            grant.get("areaGrant"), dict
        ):
            raise ValueError("grant must hold a toolGrant and an areaGrant")
        if not isinstance(trust, Mapping) or not trust:
            raise ValueError("trust must map each DID you trust to issue grants to its key")
        self._grant = grant
        self._grant_digest = _sha256_jcs(grant["toolGrant"])
        self._trust, self._trust_mldsa = _pinned(trust, "trust")
        self._both = _post_quantum_choice(post_quantum, "guard_robot_tools")
        # With the opt-out the robot signs with its Ed25519 key alone, so its
        # own records are checked without its ML-DSA key.
        self._own_mldsa = _own_mldsa(self._signer, did) if self._both else {}
        self._where = where
        self._near_humans = near_humans
        self._zone = zone
        self._resolve = resolve
        self._approve = approve
        self._approvers, self._approvers_mldsa = _pinned(approvers or {}, "approvers")
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
            raise ValueError("threshold must be a whole number of at least 1")
        self._threshold = threshold
        if not _finite(approval_timeout_seconds) or approval_timeout_seconds <= 0:
            raise ValueError("approval_timeout_seconds must be a positive number of seconds")
        if approval_timeout_seconds > ORDER_SECONDS:
            raise ValueError(
                f"approval_timeout_seconds must be at most {ORDER_SECONDS} seconds, "
                "how long the robot's signed call holds"
            )
        self._timeout = float(approval_timeout_seconds)
        _check_stop_options(stops, stop_authorities, fleet)
        self._stops = stops
        self._stop_authorities = dict(stop_authorities or {})
        self._stop_targets = {did} | set(fleet or ())
        self._status_lists = status_lists
        self._heartbeat = heartbeat
        self._peers, self._peers_mldsa = _pinned(peers or {}, "peers")
        if peer_replay_store is None:
            from vouch.replay import MemoryReplayStore

            peer_replay_store = MemoryReplayStore()
        if not callable(getattr(peer_replay_store, "check_and_mark_sync", None)):
            raise ValueError(
                "peer_replay_store must be a replay store with check_and_mark_sync, "
                "for example vouch.replay.MemoryReplayStore or RedisReplayStore"
            )
        self._peer_store = peer_replay_store
        if not _finite(repeat_window_seconds) or repeat_window_seconds < 0:
            raise ValueError("repeat_window_seconds must be a number of seconds, zero or more")
        self._repeat_window = float(repeat_window_seconds)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.trail = trail if isinstance(trail, AuditTrail) else AuditTrail(trail)
        self._lock = threading.Lock()
        self._used_actions: set = set()
        self._generation = 0
        self._cancelled: Deque[str] = deque(maxlen=1024)
        self._waiting: set = set()
        self._used_ms: List[int] = []
        self._last_run: Optional[_Run] = None
        self._tools: Dict[str, _Tool] = {}
        self.tools: List[Callable[..., Any]] = []
        for func in tools:
            self._add(func)
        # A tool the operator's grant says needs a person's approval needs it
        # here too, whatever its @robot_tool says.
        self._grant_gates = _approval_tools(grant["toolGrant"])
        if self._grant_gates is None:
            raise ValueError("the grant's needsApproval must list tool names")
        for t in self._tools.values():
            if t.name in self._grant_gates and not t.spec.needs_approval:
                t.spec = dataclasses.replace(t.spec, needs_approval=True)
        if any(t.spec.needs_approval for t in self._tools.values()):
            if approve is None or not self._approvers:
                raise ValueError(
                    "a tool needs approval: give approve= (asks a person) and approvers= "
                    "(the DIDs and keys of the people who may approve)"
                )
            if threshold > len(self._approvers):
                raise ValueError("threshold is more than the number of approvers")
        self._hand_off_limits = self._narrow_hand_offs()
        for t in self._tools.values():
            if (
                t.spec.position is None
                and not t.spec.image_points
                and not t.spec.instruction
                and where is None
            ):
                raise ValueError(
                    f"{t.name} names no point to move to, so give where= "
                    "(a function that returns the robot's position [x, y, z] in meters)"
                )

    def _narrow_hand_offs(self) -> Optional[Dict[str, Any]]:
        """The limits signed into each order of a hand-off tool that runs with
        no person's approval, when another tool needs one (here, or in the
        grant's ``needsApproval`` list); else None.

        A ValueError when those limits cannot keep a hand-off step from doing
        what a tool that needs a person does: then the hand-off tool needs a
        person's approval too."""
        listed = self._grant_gates or []
        # A hand-off order that waited for a person carries no limits, and the
        # controller accepts that only for a tool on the grant's list.
        unlisted = [
            t.name
            for t in self._tools.values()
            if listed and t.spec.instruction and t.spec.needs_approval and t.name not in listed
        ]
        if unlisted:
            names = ", ".join(unlisted)
            one = len(unlisted) == 1
            raise ValueError(
                f"{names} {'needs' if one else 'need'} a person's approval, and the grant's "
                f"needs_approval leaves {'it' if one else 'them'} out, so the robot's controller "
                f"would refuse {'its' if one else 'their'} orders: add {names} to the grant's "
                f"needs_approval"
            )
        hand_offs = [
            t.name for t in self._tools.values() if t.spec.instruction and not t.spec.needs_approval
        ]
        gated = [t for t in self._tools.values() if t.spec.needs_approval]
        if not hand_offs or not (gated or listed):
            return None
        subject = self._grant["areaGrant"].get("credentialSubject")
        scope = subject.get("physicalScope") if isinstance(subject, dict) else None
        free = [
            t.spec
            for t in self._tools.values()
            if not t.spec.instruction and not t.spec.needs_approval
        ]
        limits = _hand_off_limits(free, scope)
        blocker = next((t.name for t in gated if not _held_apart(t.spec, limits)), None)
        # This guard cannot tell what a tool on the grant's list that it does
        # not have does, so no limit keeps a hand-off step from it.
        if blocker is None:
            blocker = next((n for n in listed if n not in self._tools), None)
        if blocker is not None:
            verb = "hands" if len(hand_offs) == 1 else "hand"
            names = ", ".join(hand_offs)
            raise ValueError(
                f"{names} {verb} steps to the robot's controller with no person's "
                f"approval, and the robot's limits cannot keep those steps from doing "
                f"what {blocker} needs approval for, so mark {names} needs_approval=True"
            )
        return limits

    def _add(self, func: Callable[..., Any]) -> None:
        if not callable(func):
            raise TypeError("each tool must be a function")
        name = getattr(func, "__name__", None)
        if not isinstance(name, str) or not name or name in self._tools:
            raise ValueError(f"tool names must be unique and present, got {name!r}")
        sig = inspect.signature(func)
        params = {
            n: p
            for n, p in sig.parameters.items()
            if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)
        }
        try:
            hints = typing.get_type_hints(func)
        except Exception:  # noqa: BLE001 - an annotation that does not resolve says nothing
            hints = {}
        kinds = {n: _kind(hints.get(n, p.annotation)) for n, p in params.items()}
        tool = _Tool(name, func, _spec_of(func, params), params, kinds)
        self._tools[name] = tool
        self.tools.append(self._wrap(tool))

    def _wrap(self, tool: _Tool) -> Callable[..., Any]:
        @functools.wraps(tool.func)
        def guarded(**kwargs: Any) -> Any:
            return self.call(tool.name, kwargs)

        return guarded

    # -- what ER 2 is told ---------------------------------------------------

    def declarations(self, api_option: str = "GEMINI_API") -> List[Any]:
        """The function declarations for ER 2, the same as the plain tools give."""
        types = _genai_types()
        return [
            types.FunctionDeclaration.from_callable_with_api_option(
                callable=t.func,
                api_option=api_option,  # type: ignore[arg-type]
            )
            for t in self._tools.values()
        ]

    # -- new instructions ----------------------------------------------------

    def supersede(self, call_ids: Optional[Sequence[str]] = None) -> None:
        """Mark calls that have not reached the robot yet as replaced.

        In a Live session, new text or speech replaces any tool call still
        waiting, and Gemini Robotics-ER 2 sends no cancel message for it; a
        reconnect drops it too. Call ``supersede()`` whenever your app sends
        new text or speech, and after a reconnect. A call that is still
        waiting (for example for a person's approval) is then refused, and an
        approval that arrives later does not move the robot. Camera frames
        alone do not replace a call, so do not call it for those.

        With ``call_ids``, only those calls are replaced (the ids of a
        ``tool_call_cancellation`` message; :meth:`respond` handles that
        message for you). A call already running on the hardware is not
        stopped by this: use the robot's own stop for that.
        """
        with self._lock:
            if call_ids is None:
                self._generation += 1
            else:
                self._cancelled.extend(c for c in call_ids if isinstance(c, str))
            waiting = list(self._waiting)
        for wake in waiting:
            wake.set()

    def _replaced(self, generation: int, cid: str) -> bool:
        return generation != self._generation or cid in self._cancelled

    # -- one call ------------------------------------------------------------

    def call(
        self, name: Any, arguments: Any = None, *, call_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Check one function call and run it when it is allowed.

        Returns the function response: ``{"output": result}`` when the tool
        ran (or had already run, see ``repeat_window_seconds``), ``{"error": words}``
        when it was refused (the hardware was not called) or failed.
        """
        with self._lock:
            generation = self._generation
        return self._call(name, arguments, call_id, generation)

    def _call(
        self, name: Any, arguments: Any, call_id: Optional[str], generation: int
    ) -> Dict[str, Any]:
        decision, result, ran = self._decide_and_run(name, arguments, call_id, generation)
        if decision.allowed and ran:
            return {"output": result}
        return {"error": decision.words}

    def _decide_and_run(
        self, name: Any, arguments: Any, call_id: Optional[str], generation: int
    ) -> Tuple[RobotDecision, Any, bool]:
        tool = self._tools.get(name) if isinstance(name, str) else None
        cid = call_id if isinstance(call_id, str) and call_id else secrets.token_hex(8)
        shown = name if isinstance(name, str) and name else "a tool"
        checked: Optional[_Checked] = None
        try:
            if tool is None:
                raise _Refused(self._refuse(shown, cid, "unknown_tool"))
            checked = self._check(tool, arguments, cid)
            earlier, waited = self._already_done(tool, checked)
            if earlier is not None:
                return self._repeat(tool, cid, checked, earlier)
            approvers: List[str] = []
            if tool.spec.needs_approval:
                approvers = self._ask_approval(tool, checked, cid, generation)
            if waited or approvers:
                # Time passed: check again, at this moment, before the robot moves.
                self._check_standing(tool, checked, cid)
            run, earlier = self._gate(tool, cid, checked, generation)
            if earlier is not None:
                return self._repeat(tool, cid, checked, earlier)
        except _Refused as refused:
            self._try_record(refused.decision, arguments if checked is None else checked.args)
            return refused.decision, None, False
        decision = RobotDecision(
            tool.name, APPROVED if approvers else ALLOWED, approvers=approvers, call_id=cid
        )
        try:
            self._record(decision, checked.args, checked)
        except Exception:  # noqa: BLE001 - a decision that is not recorded does not run
            run.done.set()
            refused_decision = self._refuse(tool.name, cid, "not_recorded")
            return refused_decision, None, False
        return self._run(tool, cid, checked, decision, run)

    def _run(
        self, tool: _Tool, cid: str, checked: _Checked, decision: RobotDecision, run: _Run
    ) -> Tuple[RobotDecision, Any, bool]:
        token = _ORDER.set(checked.order)
        try:
            result = tool.func(**checked.args)
        except Exception as exc:  # noqa: BLE001 - the model hears it failed
            decision.words = f"{tool.name} failed: {type(exc).__name__}: {exc}"
            try:
                self.trail.append(
                    tool.name,
                    actor=self.robot_did,
                    resource=self._resource(),
                    decision=FAILED,
                    metadata={"callId": cid, "why": decision.words},
                )
            except Exception:  # noqa: BLE001 - the failure is still told to the model
                pass
            run.finished = self._now().timestamp()
            run.done.set()
            return decision, None, False
        finally:
            _ORDER.reset(token)
        run.result, run.ok, run.finished = result, True, self._now().timestamp()
        run.done.set()
        return decision, result, True

    def _refuse(
        self, tool: str, cid: str, code: str, detail: str = "", reasons: Optional[List[str]] = None
    ) -> RobotDecision:
        return RobotDecision(
            tool, REFUSED, reasons or [code], robot_refusal_words(tool, code, detail), call_id=cid
        )

    def _no(self, tool: _Tool, cid: str, code: str, detail: str = "") -> _Refused:
        return _Refused(self._refuse(tool.name, cid, code, detail))

    def _check(self, tool: _Tool, arguments: Any, cid: str) -> _Checked:
        try:
            args = self._read_arguments(tool, arguments)
        except ValueError as exc:
            raise self._no(tool, cid, "bad_arguments", str(exc)) from None
        checked = _Checked(args)
        self._check_standing(tool, checked, cid)
        return checked

    def _check_standing(self, tool: _Tool, checked: _Checked, cid: str) -> None:
        """Checks 1 to 3. They run again right before the robot moves when the
        call waited (for a person, or for the same call to finish), so a stop,
        a revocation, an ended grant or a person who came near in the meantime
        still refuses it."""
        # 1. No emergency stop for this robot, and its heartbeat is fresh.
        if self._stopped():
            raise self._no(tool, cid, "stopped")
        if self._heartbeat is not None and not self._heartbeat_live():
            raise self._no(tool, cid, "stale_heartbeat")

        # 2. The tool is in the signed grant, which holds now and is not revoked.
        if checked.signed is None:
            code, checked.signed = self._check_tool_grant(tool, checked.args, cid)
        else:
            code = None if self._signed_call_holds(checked.signed) else "grant_not_verified"
        if code:
            raise self._no(tool, cid, code)
        code = self._check_revocation()
        if code:
            raise self._no(tool, cid, code)
        checked.order = checked.signed if tool.spec.instruction else None

        # 3. The point and the physical limits, from the signed work area.
        self._check_area(tool, checked, cid)

    def _read_arguments(self, tool: _Tool, arguments: Any) -> Dict[str, Any]:
        if arguments is None:
            arguments = {}
        if hasattr(arguments, "items") and not isinstance(arguments, dict):
            arguments = dict(arguments.items())
        if not isinstance(arguments, dict):
            raise ValueError("the arguments are not an object")
        out: Dict[str, Any] = {}
        for key in sorted(arguments):
            if not isinstance(key, str) or key not in tool.params:
                raise ValueError(f"argument {key} is not one of its arguments")
            out[key] = coerce_argument(key, tool.kinds.get(key), arguments[key])
        for pname, param in tool.params.items():
            if pname in out:
                continue
            if param.default is inspect.Parameter.empty:
                raise ValueError(f"argument {pname} is missing")
            # The default is what the tool will use, so it is what is checked.
            out[pname] = _plain_json(pname, param.default)
        return out

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return now

    # -- the three standing checks -------------------------------------------

    def _stopped(self) -> bool:
        """True when a trusted emergency stop names this robot (or its fleet),
        or when the stops cannot be read."""
        return _stop_in_force(self._stops, self._stop_authorities, self._stop_targets, self._now())

    def _heartbeat_live(self) -> bool:
        from vouch.profiles.robotics.liveness import is_live, verify_robot_heartbeat

        try:
            beat = self._heartbeat() if self._heartbeat is not None else None
            if not isinstance(beat, dict):
                return False
            now = self._now()
            ok, _ = verify_robot_heartbeat(
                beat,
                {self.robot_did: self._signer.get_public_key_jwk()},
                now=now,
                robot_did=self.robot_did,
                mldsa_keys=self._own_mldsa,
                require_post_quantum=self._both,
            )
            return bool(ok) and is_live(beat, now=now)
        except Exception:  # noqa: BLE001 - a heartbeat that cannot be read is not fresh
            return False

    def _check_revocation(self) -> Optional[str]:
        """None when neither grant is revoked; a refusal code otherwise."""
        return _revocation_code(
            [self._grant["toolGrant"], self._grant["areaGrant"]],
            self._trust,
            self._status_lists,
            self._now(),
            self._trust_mldsa,
        )

    # -- the grant, the area, the rate ---------------------------------------

    def _check_tool_grant(
        self, tool: _Tool, args: Dict[str, Any], cid: str
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Sign this call under the tool grant and verify it in the core. For a
        hand-off tool, the signed call is the order the controller checks."""
        from vouch.autosign import sign_intent

        grant = self._grant["toolGrant"]
        intent = (grant.get("credentialSubject") or {}).get("intent") or {}
        resource = intent.get("resource") if isinstance(intent, dict) else None
        if not isinstance(resource, str):
            return "grant_not_verified", None
        extra: Dict[str, Any] = {"argumentsSha256": _sha256_jcs(args), "callId": cid}
        if tool.spec.instruction:
            extra["instruction"] = args.get(tool.spec.instruction)
            extra["areaGrant"] = self._grant["areaGrant"]
            if self._hand_off_limits is not None and not tool.spec.needs_approval:
                extra[_HAND_OFF_LIMITS] = dict(self._hand_off_limits)
        try:
            credential = sign_intent(
                tool.name,
                target=self.robot_did,
                resource=resource,
                signer=self._signer,
                parent_credential=grant,
                publish=False,
                extra=extra,
                valid_seconds=ORDER_SECONDS,
                post_quantum=self._both,
            )
        except ValueError as exc:
            text = str(exc)
            return ("tool_not_granted" if "'action'" in text else "grant_not_verified"), None
        if credential is None or not self._signed_call_holds(credential):
            return "grant_not_verified", None
        return None, credential

    def _signed_call_holds(self, credential: Dict[str, Any]) -> bool:
        """The signed call verifies in the core, under the grant, at this moment.

        The robot signed the call itself, so its own key checks that signature;
        any robot DID works, did:web included. Only ``trust`` can start the
        grant chain: the robot never becomes a trusted issuer of its own grant.
        """
        import vouch

        outcome = vouch.verify(
            credential,
            public_key=self._signer.get_public_key_jwk(),
            mldsa_public_key=self._own_mldsa.get(self.robot_did),
            mldsa_key_resolver=self._trust_mldsa.get,
            require_post_quantum=self._both,
            trusted_root=self._trust,
            allow_did_resolution=False,
            replay_store=False,
            check_status=False,
            now=self._now(),
        )
        return bool(outcome.valid)

    def _amount(self, value: Any, args: Dict[str, Any]) -> Any:
        if isinstance(value, str):
            return args.get(value)
        if isinstance(value, tuple):
            parts = [args.get(n) for n in value]
            if not all(_finite(p) for p in parts):
                return float("nan")
            try:
                sizes = [float(p) for p in parts]
            except OverflowError:  # a whole number too large for a float
                return float("inf")
            # p * p, added in turn, as the core does. `** 2` is the system's
            # pow, and `sum` adds floats another way from Python 3.12 on.
            return math.sqrt(_steady_math.total(p * p for p in sizes))
        return value

    def _resolved(self, tool: _Tool, checked: _Checked, cid: str) -> Dict[str, Any]:
        """The world values for a tool whose arguments are image points."""
        if self._resolve is None:
            raise self._no(tool, cid, "no_resolver")
        try:
            got = self._resolve(tool.name, copy.deepcopy(checked.args))
            world = dict(got) if isinstance(got, Mapping) else None
        except Exception:  # noqa: BLE001 - a resolver that fails resolves nothing
            world = None
        point = world.get("point") if world else None
        out: Dict[str, Any] = {}
        if isinstance(point, (list, tuple)) and len(point) == 3:
            out["point"] = [_number(v) for v in point]
        if "point" not in out or None in out["point"]:
            raise self._no(tool, cid, "bad_resolution")
        for key in ("forceN", "speedMps"):
            if world is not None and key in world:
                out[key] = _number(world[key])
                if out[key] is None:
                    raise self._no(tool, cid, "bad_resolution")
        checked.world = out
        return out

    def _check_area(self, tool: _Tool, checked: _Checked, cid: str) -> None:
        from vouch.profiles.robotics.capability import PhysicalAction, check_physical_action
        from vouch.profiles.robotics.geoscope import geoscope_permits, verify_geoscoped_grant

        ok, subject = verify_geoscoped_grant(
            self._grant["areaGrant"],
            self._trust,
            now=self._now(),
            mldsa_keys=self._trust_mldsa,
            require_post_quantum=self._both,
        )
        if not ok or not isinstance(subject, dict) or subject.get("id") != self.robot_did:
            raise self._no(tool, cid, "area_not_verified")
        if tool.spec.instruction:
            # The robot's own controller checks each motor command against the
            # signed order (check_motor_command); there is no point here.
            return
        args = checked.args
        world: Dict[str, Any] = {}
        if tool.spec.image_points:
            # Resolved once: a check made again after a wait checks the same place.
            world = (
                checked.world if checked.world is not None else self._resolved(tool, checked, cid)
            )
            point: Optional[List[Any]] = world["point"]
        elif tool.spec.position is not None:
            point = [args.get(n) for n in tool.spec.position]
        else:
            try:
                point = [_number(v) for v in self._where()] if self._where is not None else None
            except Exception:  # noqa: BLE001 - no position, no move
                point = None
        if (
            point is None
            or len(point) != 3
            or not all(_finite(v) for v in point)
            or not geoscope_permits(subject, point)
        ):
            raise self._no(tool, cid, "outside_area")
        scope = subject.get("physicalScope")
        if scope is None:
            return
        near = _ask(self._near_humans)  # None, or a failed read, counts as a person near
        zone = args.get(tool.spec.zone) if tool.spec.zone else None
        if zone is None:
            zone = _ask(self._zone)  # no zone, when the limits list zones, is refused
        force = world["forceN"] if "forceN" in world else self._amount(tool.spec.force, args)
        speed = world["speedMps"] if "speedMps" in world else self._amount(tool.spec.speed, args)
        result = check_physical_action(
            scope,
            PhysicalAction(
                force_n=force,
                speed_mps=speed,
                near_humans=near if isinstance(near, bool) else None,
                zone=zone,
                time_hm=self._now().astimezone().strftime("%H:%M"),
            ),
        )
        if not result.ok:
            reasons = list(result.reasons)
            raise _Refused(
                self._refuse(
                    tool.name, cid, "over_limits", "; ".join(reasons), ["over_limits"] + reasons
                )
            )

    def _rate(self) -> Any:
        intent = (self._grant["toolGrant"].get("credentialSubject") or {}).get("intent") or {}
        return intent.get("rate") if isinstance(intent, dict) else None

    # -- "already done" ------------------------------------------------------

    def _repeat_key(self, tool: _Tool, checked: _Checked) -> str:
        """The same tool, the same arguments and the same place in the room."""
        body: Dict[str, Any] = {"tool": tool.name, "arguments": checked.args}
        if checked.world is not None:
            body["world"] = checked.world
        return _sha256_jcs(body)

    def _same_as_last(self, key: str) -> Optional[_Run]:
        """The last call that ran, when it is this same call, still running or
        done well within the window. Call with the lock held."""
        last = self._last_run
        if self._repeat_window <= 0 or last is None or last.key != key:
            return None
        if last.done.is_set() and (
            not last.ok or self._now().timestamp() - last.finished > self._repeat_window
        ):
            return None
        return last

    def _already_done(self, tool: _Tool, checked: _Checked) -> Tuple[Optional[_Run], bool]:
        """The run to answer from, when this call already ran (or is running),
        and whether it waited for a run in progress to end."""
        key = self._repeat_key(tool, checked)
        with self._lock:
            last = self._same_as_last(key)
        if last is None:
            return None, False
        waited = not last.done.is_set()
        last.done.wait()
        return (last if last.ok else None), waited

    def _repeat(
        self, tool: _Tool, cid: str, checked: _Checked, earlier: _Run
    ) -> Tuple[RobotDecision, Any, bool]:
        """Answer a call that already ran: say it was not run again, and give
        what the first run returned."""
        earlier.done.wait()
        if not earlier.ok:
            decision = self._refuse(tool.name, cid, "superseded")
            self._try_record(decision, checked.args)
            return decision, None, False
        decision = RobotDecision(tool.name, ALREADY_DONE, call_id=cid)
        self._try_record(decision, checked.args)
        at = datetime.fromtimestamp(earlier.finished, timezone.utc)
        note = (
            f"already done at {at.strftime('%Y-%m-%dT%H:%M:%SZ')} "
            f"for call {earlier.call_id}; not run again"
        )
        return decision, {"repeat": note, "firstResult": earlier.result}, True

    # -- the last check before the robot moves -------------------------------

    def _gate(
        self, tool: _Tool, cid: str, checked: _Checked, generation: int
    ) -> Tuple[_Run, Optional[_Run]]:
        """The last check, made at once with marking the call as running: it
        was not replaced, it did not run a moment ago, and the rate allows it."""
        rate = self._rate()
        at_ms = math.floor(self._now().timestamp() * 1000)
        key = self._repeat_key(tool, checked)
        with self._lock:
            if self._replaced(generation, cid):
                raise self._no(tool, cid, "superseded")
            earlier = self._same_as_last(key)
            if earlier is not None:
                return earlier, earlier
            if rate is not None:
                # Counted in the core, the same in every SDK. A rate that
                # cannot be read allows nothing.
                try:
                    allowed, used = _take_rate(rate, self._used_ms, at_ms)
                except ValueError:
                    allowed, used = False, self._used_ms
                if not allowed:
                    raise self._no(tool, cid, "rate_limited")
                self._used_ms = used
            run = _Run(key, threading.Event(), cid)
            self._last_run = run
        return run, None

    # -- a person's approval -------------------------------------------------

    def _action_id(self, tool: str, checked: _Checked, cid: str, expires: str) -> str:
        body: Dict[str, Any] = {
            "robot": self.robot_did,
            "tool": tool,
            "argumentsSha256": _sha256_jcs(checked.args),
            "grantSha256": self._grant_digest,
            "callId": cid,
            "nonce": secrets.token_hex(16),
            "expires": expires,
        }
        if checked.world is not None:
            body["worldSha256"] = _sha256_jcs(checked.world)
        return f"urn:vouch:robot-call:{_sha256_jcs(body)}"

    def _ask_approval(self, tool: _Tool, checked: _Checked, cid: str, generation: int) -> List[str]:
        from vouch.profiles.robotics.physical_quorum import verify_action_authorization

        deadline = time.monotonic() + self._timeout
        expires_at = self._now() + timedelta(seconds=self._timeout)
        expires = expires_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # Copies: what the person is shown cannot change what the robot gets.
        request = RobotApprovalRequest(
            tool.name,
            copy.deepcopy(checked.args),
            self._action_id(tool.name, checked, cid, expires),
            self.robot_did,
            cid,
            expires,
            copy.deepcopy(checked.world),
        )
        answer: List[Any] = []
        wake = threading.Event()

        def ask() -> None:
            try:
                answer.append(self._approve(request))  # type: ignore[misc]
            except Exception:  # noqa: BLE001 - no answer is a refusal
                answer.append(None)
            finally:
                wake.set()

        with self._lock:
            self._waiting.add(wake)
        try:
            threading.Thread(target=ask, name="vouch-approval", daemon=True).start()
            while not answer:
                left = deadline - time.monotonic()
                if left <= 0 or self._replaced(generation, cid):
                    break
                wake.wait(left)
                wake.clear()
        finally:
            with self._lock:
                self._waiting.discard(wake)
        if self._replaced(generation, cid):
            raise self._no(tool, cid, "superseded")
        if not answer or answer[0] is None or time.monotonic() > deadline:
            raise self._no(tool, cid, "no_approval")
        approvals = answer[0]
        if isinstance(approvals, dict):
            approvals = [approvals]
        if not isinstance(approvals, list) or not approvals:
            raise self._no(tool, cid, "no_approval")
        with self._lock:
            if request.action_id in self._used_actions:
                raise self._no(tool, cid, "approval_not_valid")
            try:
                ok, who = verify_action_authorization(
                    approvals,
                    action_id=request.action_id,
                    robot_did=self.robot_did,
                    approver_keys=self._approvers,
                    threshold=self._threshold,
                    approver_set=set(self._approvers),
                    now=self._now(),
                    mldsa_keys=self._approvers_mldsa,
                    require_post_quantum=self._both,
                )
            except Exception:  # noqa: BLE001 - an approval that cannot be read does not count
                ok, who = False, []
            if not ok:
                raise self._no(tool, cid, "approval_not_valid")
            self._used_actions.add(request.action_id)
        return list(who)

    # -- messages from other robots ------------------------------------------

    def read_peer_message(self, message: Any) -> Optional[str]:
        """The text of a signed message from another robot, or None.

        The message (from :func:`robot_peer_message`) is accepted only when
        it comes from a robot in ``peers=``, is addressed to this robot, was
        signed in the last two minutes, was not seen before and its text was
        not changed. Messages already read are kept in ``peer_replay_store``
        until four minutes after they were signed. That store is in memory by
        default, so give one that keeps them on disk or in Redis (for example
        the ROS 2 package's ``FileReplayStore``) to remember them across a
        restart. A store that cannot answer drops the message. The robot then signs its own acceptance (a custody
        hand-off, checked in the core with ``verify_handoff``). Every message,
        accepted or not, goes into the audit trail. Pass the text on to the
        Live session only when this returns it.
        """
        from vouch.profiles.robotics.custody import build_handoff, verify_handoff

        if not self._peers:
            raise ValueError("give peers= (the DIDs and keys of robots that may message this one)")
        sender = None
        text = message.get("text") if isinstance(message, dict) else None
        try:
            if not isinstance(message, dict) or message.get("type") != ROBOT_PEER_MESSAGE_TYPE:
                raise ValueError("not a peer message")
            nonce, release = message.get("nonce"), message.get("release")
            if not isinstance(text, str) or not isinstance(nonce, str) or not nonce:
                raise ValueError("no text")
            if not isinstance(release, dict):
                raise ValueError("no release")
            sender = release.get("issuer")
            if sender not in self._peers:
                raise ValueError("not a known robot")
            task_id = _peer_task_id(text, nonce)
            now = self._now()
            valid_from = release.get("validFrom")
            signed_at = _peer_time(valid_from)
            age = (now - signed_at).total_seconds()
            if age > PEER_MESSAGE_SECONDS or age < -_PEER_CLOCK_AHEAD_SECONDS:
                raise ValueError("too old")
            # The hand-over is checked at the later of now and the release's
            # signed time, so a release signed a little ahead (just checked)
            # is not refused as not yet valid. A later time never loosens an
            # expiry: every end is checked at or after now.
            check_at = valid_from if signed_at > now else now
            handoff = build_handoff(
                self._signer,
                task_id=task_id,
                from_actor=sender,
                to_actor=self.robot_did,
                release=release,
                handoff_at=now,
                valid_seconds=PEER_MESSAGE_SECONDS,
                post_quantum=self._both,
            )
            ok, _ = verify_handoff(
                handoff,
                {self.robot_did: self._signer.get_public_key_jwk()},
                task_id=task_id,
                releaser_public_key={sender: self._peers[sender]},
                mldsa_keys={
                    **{k: v for k, v in self._peers_mldsa.items() if k == sender},
                    **self._own_mldsa,
                },
                require_release=True,
                require_post_quantum=self._both,
                from_actor=sender,
                to_actor=self.robot_did,
                now=check_at,
            )
            if not ok:
                raise ValueError("not verified")
            # Kept well past the two minutes a message is read in, and no longer.
            until = signed_at.timestamp() + 2 * PEER_MESSAGE_SECONDS
            key = _peer_replay_key(self.robot_did, sender, task_id)
            if not self._peer_store.check_and_mark_sync(key, until, now=now.timestamp()):
                raise ValueError("seen before")
        except Exception:  # noqa: BLE001 - a message that does not check out is dropped
            self._try_peer_record(sender, REFUSED, text)
            return None
        try:
            self._peer_record(sender, ACCEPTED, text)
        except Exception:  # noqa: BLE001 - a message whose record is not written is refused
            return None
        return text

    def _peer_record(self, sender: Any, decision: str, text: Any) -> None:
        self.trail.append(
            "peer_message",
            actor=self.robot_did,
            resource=sender if isinstance(sender, str) else None,
            decision=decision,
            metadata={"textSha256": _sha256_jcs(text if isinstance(text, str) else "")},
        )

    def _try_peer_record(self, sender: Any, decision: str, text: Any) -> None:
        try:
            self._peer_record(sender, decision, text)
        except Exception:  # noqa: BLE001 - a dropped message stays dropped
            pass

    # -- the record ----------------------------------------------------------

    def _resource(self) -> Optional[str]:
        intent = (self._grant["toolGrant"].get("credentialSubject") or {}).get("intent") or {}
        res = intent.get("resource") if isinstance(intent, dict) else None
        return res if isinstance(res, str) else None

    def _try_record(self, decision: RobotDecision, arguments: Any) -> None:
        try:
            self._record(decision, arguments, None)
        except Exception:  # noqa: BLE001 - a refusal stands even when not written
            pass

    def _record(self, decision: RobotDecision, arguments: Any, checked: Optional[_Checked]) -> None:
        try:
            shown_args = json.loads(json.dumps(arguments, default=str, allow_nan=False))
        except (TypeError, ValueError):
            shown_args = repr(arguments)
        meta: Dict[str, Any] = {
            "callId": decision.call_id,
            "arguments": json.dumps(shown_args, sort_keys=True, separators=(",", ":")),
            "reasons": decision.reasons,
        }
        if decision.words:
            meta["why"] = decision.words
        if decision.approvers:
            meta["approvers"] = decision.approvers
        if checked is not None and checked.world is not None:
            meta["world"] = json.dumps(checked.world, sort_keys=True, separators=(",", ":"))
        if checked is not None and checked.order is not None:
            meta["orderId"] = checked.order.get("id")
        self.trail.append(
            decision.tool,
            actor=self.robot_did,
            resource=self._resource(),
            decision=decision.decision,
            metadata=meta,
        )

    def signed_record(self, *, post_quantum: bool = True) -> Dict[str, Any]:
        """The whole audit trail, signed by the robot (a ``VouchAuditTrailExport``)
        with its two keys. ``post_quantum=False`` signs with the Ed25519 key alone."""
        return signed_export(self.trail, self._signer, post_quantum=post_quantum)

    # -- Gemini API messages -------------------------------------------------

    def respond(self, tool_call: Any) -> List[Any]:
        """Answer one Live API tool call message (``LiveServerToolCall``).

        Each function call is checked and run in order, and the answer is the
        list of ``FunctionResponse`` to send back with
        ``session.send_tool_response(function_responses=...)``. A
        ``FunctionCall`` (from a plain ``generate_content`` answer) works too.
        A ``tool_call_cancellation`` message (it has ``ids``) marks those
        calls replaced and returns an empty list.
        """
        calls = getattr(tool_call, "function_calls", None)
        if calls is None and isinstance(getattr(tool_call, "ids", None), list):
            self.supersede(tool_call.ids)
            return []
        types = _genai_types()
        if calls is None:
            calls = [tool_call]
        with self._lock:
            generation = self._generation
        out = []
        for fc in calls or []:
            name = getattr(fc, "name", None)
            cid = getattr(fc, "id", None)
            response = self._call(name, getattr(fc, "args", None), cid, generation)
            out.append(types.FunctionResponse(id=cid, name=name, response=response))
        return out

    async def respond_async(self, tool_call: Any) -> List[Any]:
        """:meth:`respond` for an asyncio Live session: the checks, the wait
        for an approval and the hardware run off the event loop."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self.respond, tool_call)


def guard_robot_tools(
    tools: Sequence[Callable[..., Any]],
    *,
    robot: Any,
    grant: Dict[str, Any],
    trust: Mapping[str, Any],
    **options: Any,
) -> RobotTools:
    """Guard a robot's tools for Gemini Robotics-ER 2.

    Args:
        tools: the robot's tool functions. Their names, arguments and
            docstrings are what ER 2 sees, unchanged.
        robot: the robot's Signer (its DID is the grant's holder).
        grant: the robot's grant from :func:`issue_robot_grant`.
        trust: ``{did: pin}`` of the operators whose grants the robot accepts.
            Grants carry two signatures, Ed25519 and ML-DSA, and both must
            hold, so each pin names both keys, as a policy's ``trust.keys``
            has it: ``{"ed25519": key, "mldsa": key}``. ``approvers`` and
            ``peers`` take pins the same way. The robot's own ML-DSA key
            comes from its Signer.
        **options:

            - ``where``, ``near_humans``, ``zone``: where the robot is, whether
              a person is near, which zone it is in;
            - ``resolve``: turns a tool's image points into meters
              (``resolve(tool_name, args)`` returns ``{"point": [x, y, z]}``,
              plus ``forceN`` or ``speedMps`` when it knows them);
            - ``approve``, ``approvers``, ``threshold``, ``approval_timeout_seconds``
              (seconds, default 60, at most 300: how long the robot's signed
              call holds): a person's approval;
            - ``stops`` with ``stop_authorities`` and ``fleet``: emergency stops;
            - ``status_lists``: fetches a status list by its URL, for grants
              that can be revoked;
            - ``heartbeat``: returns the robot's latest signed heartbeat;
            - ``peers``: robots that may send this one messages, and
              ``peer_replay_store``: where messages already read are kept
              (in memory by default);
            - ``repeat_window_seconds``: seconds in which the same call, sent again,
              is not run again. The answer says when it was done and for which
              call id, with the first run's result;
            - ``trail`` (an AuditTrail or a file path) and ``clock``;
            - ``post_quantum=False``: the opt-out, logged when it is used.
              The robot signs with its Ed25519 key alone, and a signer
              pinned by its Ed25519 key alone is accepted. A pin that names
              an ML-DSA key still needs that proof.

    Returns:
        A :class:`RobotTools`: ``.tools`` are the wrapped functions,
        ``.call(name, args)`` checks and runs one call, ``.respond(tool_call)``
        answers a Live API tool call, ``.supersede()`` replaces waiting calls,
        and ``.signed_record()`` signs the trail.
    """
    return RobotTools(tools, robot=robot, grant=grant, trust=trust, **options)
