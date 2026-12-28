"""
Vouch Protocol for Gemini Robotics-ER 2: check every tool call before the robot moves.

Gemini Robotics-ER 2 plans a task and asks for robot tools through Gemini API
function calling. This module sits between that function call and the robot's
hardware. Before a tool runs, it checks the call against the robot's signed
grant, in the Vouch Protocol core:

1. the tool is one the grant names, and the grant is signed by someone the
   robot trusts and has not ended;
2. the point the call moves to (or the robot's own position) is inside the
   signed work area, and the force, speed, zone and time of day fit the
   physical limits the work area carries;
3. a tool marked ``needs_approval`` waits for a person's signed approval of
   this exact call, and is refused when none comes in time.

A refused call never reaches the hardware. The refusal goes back to the model
as the function response, in plain words, so ER 2 can plan another step. Every
decision (allowed, approved, refused) goes into a hash-chained audit trail
that the robot signs at the end.

::

    from vouch.integrations.gemini_robotics import guard_robot_tools, issue_robot_grant

    grant = issue_robot_grant(operator, robot=robot_did, tools=["move_arm", "grip"],
                              area={"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]},
                              limits={"maxForceN": 20, "maxSpeedMps": 0.5},
                              valid_seconds=8 * 3600)
    robot_tools = guard_robot_tools([move_arm, grip], robot=robot_signer, grant=grant,
                                    trust={operator_did: operator_key})

    # Plain calls: hand the wrapped functions to google-genai as tools.
    config = types.GenerateContentConfig(tools=robot_tools.tools)
    # Live API: answer each tool call message.
    await session.send_tool_response(function_responses=robot_tools.respond(message.tool_call))

The google-genai package is needed only for :meth:`RobotTools.declarations`
and :meth:`RobotTools.respond`; install it with
``pip install "vouch-protocol[gemini-robotics]"``.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
import math
import re
import secrets
import threading
import typing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from vouch.accountability.audit_trail import AuditTrail, signed_export
from vouch.crypto.jcs import canonicalize

__all__ = [
    "ROBOT_GRANT_TYPE",
    "RobotApprovalRequest",
    "RobotDecision",
    "robot_refusal_words",
    "RobotTool",
    "RobotTools",
    "guard_robot_tools",
    "issue_robot_grant",
    "robot_tool",
]

#: The ``type`` of the small JSON object that carries a robot's two signed grants.
ROBOT_GRANT_TYPE = "RobotToolGrant"

#: Where a decision goes in the audit trail (the entry's ``decision``).
ALLOWED = "allowed"
APPROVED = "approved"
REFUSED = "refused"
FAILED = "failed"

#: The words every refusal ends with, the same in every Vouch Protocol SDK.
_NOT_MOVED = "The robot did not move, so plan another step."

#: Argument names read as a position, force, speed or zone when a tool does not say.
_POSITION_NAMES = ("x", "y", "z")
_FORCE_NAME = "force_n"
_SPEED_NAME = "speed_mps"
_ZONE_NAME = "zone"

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


@dataclass(frozen=True)
class RobotTool:
    """How one robot tool's arguments map to the physical checks.

    Args:
        position: the three argument names that hold the point the tool moves
            to, in meters, in the same frame as the work area. None means the
            tool acts where the robot is, and ``where=`` gives that point.
        force: the argument that holds the force in newtons, or a fixed number
            for a tool that always uses that force (0 for one that pushes on
            nothing).
        speed: the argument that holds the speed in m/s, or a fixed number.
        zone: the argument that holds the zone name, when the limits list zones.
        needs_approval: wait for a person's signed approval of each call.
    """

    position: Optional[Tuple[str, str, str]] = None
    force: Optional[Union[str, float]] = None
    speed: Optional[Union[str, float]] = None
    zone: Optional[str] = None
    needs_approval: bool = False


_SPEC_ATTR = "__vouch_robot_tool__"


def robot_tool(
    func: Optional[Callable[..., Any]] = None,
    *,
    position: Optional[Sequence[str]] = None,
    force: Optional[Union[str, float]] = None,
    speed: Optional[Union[str, float]] = None,
    zone: Optional[str] = None,
    needs_approval: bool = False,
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
        setattr(
            f,
            _SPEC_ATTR,
            RobotTool(
                position=pos,  # type: ignore[arg-type]
                force=force,
                speed=speed,
                zone=zone,
                needs_approval=bool(needs_approval),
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
    named = RobotTool(
        position=said.position
        or (_POSITION_NAMES if all(n in params for n in _POSITION_NAMES) else None),
        force=said.force
        if said.force is not None
        else (_FORCE_NAME if _FORCE_NAME in params else None),
        speed=said.speed
        if said.speed is not None
        else (_SPEED_NAME if _SPEED_NAME in params else None),
        zone=said.zone or (_ZONE_NAME if _ZONE_NAME in params else None),
        needs_approval=said.needs_approval,
    )
    for value in (named.force, named.speed):
        if isinstance(value, str) and value not in params:
            raise ValueError(f"{func.__name__} has no argument {value!r}")
        if value is not None and not isinstance(value, str) and not _finite(value):
            raise ValueError("a fixed force or speed must be a finite number")
    for name in list(named.position or ()) + ([named.zone] if named.zone else []):
        if name not in params:
            raise ValueError(f"{func.__name__} has no argument {name!r}")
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
    resource: Optional[str] = None,
    grant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Issue a robot's grant for Gemini Robotics tools, signed by ``operator``.

    It holds two signed credentials, both made by the existing Vouch Protocol
    features and both for the robot's DID ``robot``:

    - ``toolGrant``: a delegation grant naming the tools the robot may call
      (its actions), on the resource ``resource`` (default ``robot/<DID>``);
    - ``areaGrant``: a geoscoped grant with the work area (a box, sphere or
      altitude band in meters) and, when given, the physical ``limits``
      (``maxForceN``, ``maxSpeedMps``, ``maxSpeedNearHumansMps``,
      ``allowedZones``, ``shiftWindows``).

    Both end after ``valid_seconds``.
    """
    from vouch.autosign import delegate
    from vouch.profiles.robotics.geoscope import build_geoscoped_grant

    names = list(tools)
    if not names or not all(isinstance(n, str) and n for n in names):
        raise ValueError("tools must name at least one tool")
    if isinstance(valid_seconds, bool) or not isinstance(valid_seconds, int) or valid_seconds <= 0:
        raise ValueError("valid_seconds must be a positive whole number of seconds")
    signer = getattr(operator, "signer", operator)
    tool_grant = delegate(
        action=names if len(names) > 1 else names[0],  # type: ignore[arg-type]
        target=robot,
        resource=resource or f"robot/{robot}",
        to=robot,
        signer=signer,
        valid_seconds=valid_seconds,
    )
    if tool_grant is None:
        raise ValueError("the operator has no signing key")
    area_grant = build_geoscoped_grant(
        signer,
        holder_did=robot,
        grant_id=grant_id or f"urn:uuid:{_uuid4()}",
        region=area,
        valid_seconds=valid_seconds,
        physical_scope=limits,
    )
    return {"type": ROBOT_GRANT_TYPE, "toolGrant": tool_grant, "areaGrant": area_grant}


def _uuid4() -> str:
    import uuid

    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Decisions
# ---------------------------------------------------------------------------


@dataclass
class RobotDecision:
    """What the guard decided for one call.

    ``decision`` is ``allowed``, ``approved`` or ``refused``. ``words`` is the
    plain sentence the model gets back for a refusal. ``reasons`` are the
    fixed reason codes (and the core's own reasons for a physical limit).
    """

    tool: str
    decision: str
    reasons: List[str] = field(default_factory=list)
    words: str = ""
    approvers: List[str] = field(default_factory=list)
    call_id: str = ""

    @property
    def allowed(self) -> bool:
        return self.decision in (ALLOWED, APPROVED)


@dataclass(frozen=True)
class RobotApprovalRequest:
    """One call waiting for a person's approval.

    The approver signs a physical-action approval for ``action_id`` and
    ``robot_did`` (``vouch.profiles.robotics.build_action_approval``) and the
    ``approve`` function returns it. ``action_id`` names this one call: a new
    one is made for every call, so an approval never covers another call.
    """

    tool: str
    arguments: Dict[str, Any]
    action_id: str
    robot_did: str


def _refusal(tool: str, why: str) -> str:
    return f"Vouch Protocol refused {tool}: {why}. {_NOT_MOVED}"


_WHY = {
    "unknown_tool": "it is not one of this robot's tools",
    "tool_not_granted": "the robot's signed grant does not cover this tool",
    "grant_not_verified": (
        "the robot's signed grant does not hold now (it may have ended, "
        "or it is not signed by someone the robot trusts)"
    ),
    "area_not_verified": (
        "the robot's signed work area does not hold now (it may have ended, "
        "or it is not signed by someone the robot trusts)"
    ),
    "outside_area": "the point is outside the robot's allowed work area",
    "no_approval": "no person approved it in time",
    "approval_not_valid": "the approval does not hold for this exact call",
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


def _arguments_digest(args: Dict[str, Any]) -> str:
    """The SHA-256 (hex) of the call's arguments as sorted JSON. The signed
    call names its arguments by this digest, so any number the model sends
    can be signed."""
    text = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _finite(value: Any) -> bool:
    return (type(value) is int) or (type(value) is float and math.isfinite(value))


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
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"argument {name} is not a finite number")
    return value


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
        approve: Optional[Callable[[RobotApprovalRequest], Any]] = None,
        approvers: Optional[Mapping[str, Any]] = None,
        threshold: int = 1,
        approval_timeout: float = 60.0,
        trail: Optional[Union[AuditTrail, str]] = None,
        clock: Optional[Callable[[], datetime]] = None,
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
        self._trust = dict(trust)
        self._where = where
        self._near_humans = near_humans
        self._zone = zone
        self._approve = approve
        self._approvers = dict(approvers or {})
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
            raise ValueError("threshold must be a whole number of at least 1")
        self._threshold = threshold
        if not _finite(approval_timeout) or approval_timeout <= 0:
            raise ValueError("approval_timeout must be a positive number of seconds")
        self._timeout = float(approval_timeout)
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self.trail = trail if isinstance(trail, AuditTrail) else AuditTrail(trail)
        self._used_actions: set = set()
        self._lock = threading.Lock()
        self._tools: Dict[str, _Tool] = {}
        self.tools: List[Callable[..., Any]] = []
        for func in tools:
            self._add(func)
        if any(t.spec.needs_approval for t in self._tools.values()):
            if approve is None or not self._approvers:
                raise ValueError(
                    "a tool needs approval: give approve= (asks a person) and approvers= "
                    "(the DIDs and keys of the people who may approve)"
                )
            if threshold > len(self._approvers):
                raise ValueError("threshold is more than the number of approvers")
        for t in self._tools.values():
            if t.spec.position is None and where is None:
                raise ValueError(
                    f"{t.name} names no point to move to, so give where= "
                    "(a function that returns the robot's position [x, y, z] in meters)"
                )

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

    # -- one call ------------------------------------------------------------

    def call(
        self, name: Any, arguments: Any = None, *, call_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Check one function call and run it when it is allowed.

        Returns the function response: ``{"output": result}`` when the tool
        ran, ``{"error": words}`` when it was refused (the hardware was not
        called) or failed.
        """
        decision, result, ran = self._decide_and_run(name, arguments, call_id)
        if decision.allowed and ran:
            return {"output": result}
        return {"error": decision.words}

    def _decide_and_run(
        self, name: Any, arguments: Any, call_id: Optional[str]
    ) -> Tuple[RobotDecision, Any, bool]:
        tool = self._tools.get(name) if isinstance(name, str) else None
        cid = call_id if isinstance(call_id, str) and call_id else secrets.token_hex(8)
        decision, args = self._decide(tool, name, arguments, cid)
        try:
            self._record(decision, arguments if args is None else args)
        except Exception:  # noqa: BLE001 - a decision that is not recorded does not run
            if decision.allowed:
                decision = RobotDecision(
                    decision.tool,
                    REFUSED,
                    ["not_recorded"],
                    robot_refusal_words(decision.tool, "not_recorded"),
                    call_id=cid,
                )
            return decision, None, False
        if not decision.allowed or tool is None:
            return decision, None, False
        try:
            result = tool.func(**args)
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
            return decision, None, False
        return decision, result, True

    def _refuse(
        self, tool: str, cid: str, code: str, detail: str = "", reasons: Optional[List[str]] = None
    ) -> RobotDecision:
        return RobotDecision(
            tool, REFUSED, reasons or [code], robot_refusal_words(tool, code, detail), call_id=cid
        )

    def _decide(
        self, tool: Optional[_Tool], name: Any, arguments: Any, cid: str
    ) -> Tuple[RobotDecision, Optional[Dict[str, Any]]]:
        shown = name if isinstance(name, str) and name else "a tool"
        if tool is None:
            return self._refuse(shown, cid, "unknown_tool"), None
        try:
            args = self._read_arguments(tool, arguments)
        except ValueError as exc:
            return self._refuse(tool.name, cid, "bad_arguments", str(exc)), None

        # 1. The tool must be in the signed grant, and the grant must hold now.
        code = self._check_tool_grant(tool.name, args)
        if code:
            return self._refuse(tool.name, cid, code), args

        # 2. The point and the physical limits, from the signed work area.
        refused = self._check_area(tool, args, cid)
        if refused is not None:
            return refused, args

        # 3. A person's approval, for tools that need one.
        if tool.spec.needs_approval:
            return self._ask_approval(tool, args, cid), args
        return RobotDecision(tool.name, ALLOWED, call_id=cid), args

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
            out[pname] = param.default
        return out

    def _now(self) -> datetime:
        now = self._clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        return now

    def _check_tool_grant(self, tool: str, args: Dict[str, Any]) -> Optional[str]:
        """Sign this call under the tool grant and verify it in the core."""
        import vouch
        from vouch.autosign import sign_intent

        grant = self._grant["toolGrant"]
        intent = (grant.get("credentialSubject") or {}).get("intent") or {}
        resource = intent.get("resource") if isinstance(intent, dict) else None
        if not isinstance(resource, str):
            return "grant_not_verified"
        try:
            credential = sign_intent(
                tool,
                target=self.robot_did,
                resource=resource,
                signer=self._signer,
                parent_credential=grant,
                publish=False,
                extra={"argumentsSha256": _arguments_digest(args)},
            )
        except ValueError as exc:
            text = str(exc)
            return "tool_not_granted" if "'action'" in text else "grant_not_verified"
        if credential is None:
            return "grant_not_verified"
        outcome = vouch.verify(
            credential,
            trusted_root=self._trust,
            allow_did_resolution=False,
            replay_store=False,
            check_status=False,
            now=self._now(),
        )
        if not outcome.valid:
            return "grant_not_verified"
        return None

    def _point(self, tool: _Tool, args: Dict[str, Any]) -> Optional[List[float]]:
        if tool.spec.position is not None:
            return [args.get(n) for n in tool.spec.position]  # type: ignore[misc]
        if self._where is None:
            return None
        try:
            here = list(self._where())
        except Exception:  # noqa: BLE001 - no position, no move
            return None
        return here

    def _physical(self, tool: _Tool, args: Dict[str, Any], key: str) -> Any:
        value = getattr(tool.spec, key)
        if isinstance(value, str):
            return args.get(value)
        return value

    def _check_area(self, tool: _Tool, args: Dict[str, Any], cid: str) -> Optional[RobotDecision]:
        from vouch.profiles.robotics.capability import PhysicalAction, check_physical_action
        from vouch.profiles.robotics.geoscope import geoscope_permits, verify_geoscoped_grant

        ok, subject = verify_geoscoped_grant(self._grant["areaGrant"], self._trust, now=self._now())
        if not ok or not isinstance(subject, dict) or subject.get("id") != self.robot_did:
            return self._refuse(tool.name, cid, "area_not_verified")
        point = self._point(tool, args)
        if (
            point is None
            or len(point) != 3
            or not all(_finite(v) for v in point)
            or not geoscope_permits(subject, point)
        ):
            return self._refuse(tool.name, cid, "outside_area")
        scope = subject.get("physicalScope")
        if scope is None:
            return None
        near = self._near_humans() if self._near_humans is not None else None
        zone = args.get(tool.spec.zone) if tool.spec.zone else None
        if zone is None and self._zone is not None:
            zone = self._zone()
        action = PhysicalAction(
            force_n=self._physical(tool, args, "force"),
            speed_mps=self._physical(tool, args, "speed"),
            near_humans=near if isinstance(near, bool) else None,
            zone=zone,
            time_hm=self._now().astimezone().strftime("%H:%M"),
        )
        result = check_physical_action(scope, action)
        if not result.ok:
            reasons = list(result.reasons)
            return self._refuse(
                tool.name, cid, "over_limits", "; ".join(reasons), ["over_limits"] + reasons
            )
        return None

    def _action_id(self, tool: str, args: Dict[str, Any], cid: str) -> str:
        nonce = secrets.token_hex(16)
        body = {
            "robot": self.robot_did,
            "tool": tool,
            "arguments": args,
            "callId": cid,
            "nonce": nonce,
        }
        digest = hashlib.sha256(canonicalize(body)).hexdigest()
        return f"urn:vouch:robot-call:{digest}"

    def _ask_approval(self, tool: _Tool, args: Dict[str, Any], cid: str) -> RobotDecision:
        from vouch.profiles.robotics.physical_quorum import verify_action_authorization

        request = RobotApprovalRequest(
            tool.name, dict(args), self._action_id(tool.name, args, cid), self.robot_did
        )
        answer: List[Any] = []
        done = threading.Event()

        def ask() -> None:
            try:
                answer.append(self._approve(request))  # type: ignore[misc]
            except Exception:  # noqa: BLE001 - no answer is a refusal
                answer.append(None)
            finally:
                done.set()

        threading.Thread(target=ask, name="vouch-approval", daemon=True).start()
        if not done.wait(self._timeout) or not answer or answer[0] is None:
            return self._refuse(tool.name, cid, "no_approval")
        approvals = answer[0]
        if isinstance(approvals, dict):
            approvals = [approvals]
        if not isinstance(approvals, list) or not approvals:
            return self._refuse(tool.name, cid, "no_approval")
        with self._lock:
            if request.action_id in self._used_actions:
                return self._refuse(tool.name, cid, "approval_not_valid")
            try:
                ok, who = verify_action_authorization(
                    approvals,
                    action_id=request.action_id,
                    robot_did=self.robot_did,
                    approver_keys=self._approvers,
                    threshold=self._threshold,
                    approver_set=set(self._approvers),
                    now=self._now(),
                )
            except Exception:  # noqa: BLE001 - an approval that cannot be read does not count
                ok, who = False, []
            if not ok:
                return self._refuse(tool.name, cid, "approval_not_valid")
            self._used_actions.add(request.action_id)
        return RobotDecision(tool.name, APPROVED, approvers=list(who), call_id=cid)

    # -- the record ----------------------------------------------------------

    def _resource(self) -> Optional[str]:
        intent = (self._grant["toolGrant"].get("credentialSubject") or {}).get("intent") or {}
        res = intent.get("resource") if isinstance(intent, dict) else None
        return res if isinstance(res, str) else None

    def _record(self, decision: RobotDecision, arguments: Any) -> None:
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
        self.trail.append(
            decision.tool,
            actor=self.robot_did,
            resource=self._resource(),
            decision=decision.decision,
            metadata=meta,
        )

    def signed_record(self) -> Dict[str, Any]:
        """The whole audit trail, signed by the robot (a ``VouchAuditTrailExport``)."""
        return signed_export(self.trail, self._signer)

    # -- Gemini API messages -------------------------------------------------

    def respond(self, tool_call: Any) -> List[Any]:
        """Answer one Live API tool call message (``LiveServerToolCall``).

        Each function call is checked and run in order, and the answer is the
        list of ``FunctionResponse`` to send back with
        ``session.send_tool_response(function_responses=...)``. A
        ``FunctionCall`` (from a plain ``generate_content`` answer) works too.
        """
        types = _genai_types()
        calls = getattr(tool_call, "function_calls", None)
        if calls is None:
            calls = [tool_call]
        out = []
        for fc in calls or []:
            name = getattr(fc, "name", None)
            cid = getattr(fc, "id", None)
            response = self.call(name, getattr(fc, "args", None), call_id=cid)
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
        trust: ``{did: key}`` of the operators whose grants the robot accepts.
        **options: ``where`` (the robot's position), ``near_humans``, ``zone``,
            ``approve`` and ``approvers`` with ``threshold`` and
            ``approval_timeout`` (seconds, default 60), ``trail`` (an
            AuditTrail or a file path) and ``clock``. See :class:`RobotTools`.

    Returns:
        A :class:`RobotTools`: ``.tools`` are the wrapped functions,
        ``.call(name, args)`` checks and runs one call, ``.respond(tool_call)``
        answers a Live API tool call, and ``.signed_record()`` signs the trail.
    """
    return RobotTools(tools, robot=robot, grant=grant, trust=trust, **options)
