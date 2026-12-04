"""
Physical capability scope schema for robots (Phase 5.3).

Extends the capability/attenuation model to the physical world: the maximum
force and speed a robot may exert, a slower speed cap near humans, the zones it
may operate in, and the shift windows during which it may act. A physical scope
is carried in a signed credential, so the bound is cryptographically enforceable:
a controller checks a proposed physical action against the granted scope before
actuating, and a delegated scope must attenuate (narrow, never broaden) its
parent.

Physical scope schema (credentialSubject.physicalScope):

  {
    "maxForceN": <number, newtons>,
    "maxSpeedMps": <number, m/s>,
    "maxSpeedNearHumansMps": <number, m/s>,
    "allowedZones": [<zone id string>, ...],
    "shiftWindows": [{"start": "HH:MM", "end": "HH:MM"}, ...]
  }

Every value is checked strictly before it is used. A cap must be a finite,
non-negative number (never a boolean, a string or NaN). Zones must be a list of
strings. A shift window must have both "start" and "end" in strict 24-hour
"HH:MM" form with start <= end. A dimension the scope sets but cannot be read is
a violation, never "no limit". An empty zone or window list allows nothing.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from vouch.profiles.robotics._signing import attach_proof
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
PHYSICAL_SCOPE_TYPE = "PhysicalCapabilityScope"


class PhysicalScopeError(Exception):
    """Raised on malformed physical-scope input."""


@dataclass
class PhysicalAction:
    """A proposed physical action to check against a scope."""

    force_n: Optional[float] = None
    speed_mps: Optional[float] = None
    near_humans: bool = False
    zone: Optional[str] = None
    time_hm: Optional[str] = None  # "HH:MM" local


@dataclass
class CheckResult:
    ok: bool
    reasons: List[str] = field(default_factory=list)


def build_physical_scope_credential(
    signer: Any,
    *,
    subject_did: str,
    max_force_n: Optional[float] = None,
    max_speed_mps: Optional[float] = None,
    max_speed_near_humans_mps: Optional[float] = None,
    allowed_zones: Optional[List[str]] = None,
    shift_windows: Optional[List[Dict[str, str]]] = None,
    valid_seconds: Optional[int] = None,
    valid_from: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Build a signed PhysicalCapabilityScope credential."""
    check_valid_seconds(valid_seconds)
    scope: Dict[str, Any] = {}
    if max_force_n is not None:
        scope["maxForceN"] = max_force_n
    if max_speed_mps is not None:
        scope["maxSpeedMps"] = max_speed_mps
    if max_speed_near_humans_mps is not None:
        scope["maxSpeedNearHumansMps"] = max_speed_near_humans_mps
    if allowed_zones is not None:
        scope["allowedZones"] = list(allowed_zones)
    if shift_windows is not None:
        scope["shiftWindows"] = list(shift_windows)

    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    credential: Dict[str, Any] = {
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", PHYSICAL_SCOPE_TYPE],
        "issuer": signer.get_did(),
        "validFrom": _iso(issued),
        "credentialSubject": {"id": subject_did, "physicalScope": scope},
    }
    if valid_seconds is not None:
        credential["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    return attach_proof(credential, signer)


CAP_KEYS = ("maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps")
SCOPE_KEYS = frozenset(CAP_KEYS + ("allowedZones", "shiftWindows"))
_HM = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])", re.ASCII)


def parse_hm(value: Any) -> Optional[int]:
    """Minutes since midnight for a strict "HH:MM" string (00:00-23:59), else None."""
    if not isinstance(value, str):
        return None
    m = _HM.fullmatch(value)
    if m is None:
        return None
    return int(m.group(1)) * 60 + int(m.group(2))


def finite_number(value: Any) -> bool:
    """A finite int or float. Booleans, strings, NaN and infinities are refused."""
    if type(value) is int:
        return True
    return type(value) is float and math.isfinite(value)


def valid_cap(value: Any) -> bool:
    """A usable physical cap: a finite, non-negative number."""
    return finite_number(value) and value >= 0


def parse_window(window: Any) -> "Optional[tuple[int, int]]":
    """(start, end) minutes for a well-formed {"start","end"} window with start <= end."""
    if not isinstance(window, dict):
        return None
    start = parse_hm(window.get("start"))
    end = parse_hm(window.get("end"))
    if start is None or end is None or start > end:
        return None
    return start, end


def parse_windows(windows: Any) -> "Optional[List[tuple[int, int]]]":
    """Every window of a list, or None if the list or any window is malformed."""
    if not isinstance(windows, list):
        return None
    out = []
    for w in windows:
        parsed = parse_window(w)
        if parsed is None:
            return None
        out.append(parsed)
    return out


def parse_zones(zones: Any) -> "Optional[List[str]]":
    """The zone ids of a list of strings, or None if malformed."""
    if not isinstance(zones, list) or not all(isinstance(z, str) for z in zones):
        return None
    return list(zones)


def scope_problems(scope: Any) -> List[str]:
    """Reasons the scope itself cannot be read. Empty when every set dimension is well-formed."""
    if not isinstance(scope, dict):
        return ["scope_malformed: not an object"]
    problems: List[str] = []
    for key in CAP_KEYS:
        if key in scope and not valid_cap(scope[key]):
            problems.append(f"scope_malformed: {key} is not a finite non-negative number")
    if "allowedZones" in scope and parse_zones(scope["allowedZones"]) is None:
        problems.append("scope_malformed: allowedZones is not a list of strings")
    if "shiftWindows" in scope and parse_windows(scope["shiftWindows"]) is None:
        problems.append("scope_malformed: shiftWindows is not a list of HH:MM windows")
    return problems


def verify_physical_scope_credential(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    subject_did: Optional[str] = None,
    now: Optional[datetime] = None,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """Verify a PhysicalCapabilityScope credential and return its physicalScope.

    The proof must be bound to the issuer (`public_key` is a ``{did: key}``
    map, a resolver, or the bare key of a did:key issuer), the credential
    must be inside its validity window at `now`, the scope must be
    well-formed with no unknown dimension (a misspelt cap would otherwise
    limit nothing), and, when given, the subject must be `subject_did`.

    Returns:
        (ok, physicalScope).
    """
    from vouch.profiles.robotics._verify import WINDOW_FROM_REQUIRED, verify_robotics_credential

    res = verify_robotics_credential(
        credential, public_key, PHYSICAL_SCOPE_TYPE, now=now, window=WINDOW_FROM_REQUIRED
    )
    if not res.ok:
        return False, None
    if subject_did is not None and res.subject.get("id") != subject_did:
        return False, None
    scope = res.subject.get("physicalScope")
    if not isinstance(scope, dict) or scope_problems(scope) or set(scope) - SCOPE_KEYS:
        return False, None
    return True, scope


def _in_window(hm: str, window: Dict[str, str]) -> bool:
    t = parse_hm(hm)
    w = parse_window(window)
    return t is not None and w is not None and w[0] <= t <= w[1]


def check_physical_action(scope: Dict[str, Any], action: PhysicalAction) -> CheckResult:
    """Check a proposed physical action against a physical scope object.

    A scope dimension that is set but malformed, and an action value that is
    not a finite number (NaN, infinity, a string) or not a strict "HH:MM",
    are violations. An empty zone or shift-window list allows nothing.
    """
    reasons: List[str] = scope_problems(scope)
    if reasons:
        return CheckResult(ok=False, reasons=reasons)

    for name, value in (("force_n", action.force_n), ("speed_mps", action.speed_mps)):
        if value is not None and (not finite_number(value) or value < 0):
            reasons.append(f"action_malformed: {name} is not a finite non-negative number")
    if type(action.near_humans) is not bool:
        reasons.append("action_malformed: near_humans is not a boolean")
    if reasons:
        return CheckResult(ok=False, reasons=reasons)

    if action.force_n is not None and "maxForceN" in scope:
        if action.force_n > scope["maxForceN"]:
            reasons.append(f"force_exceeded: {action.force_n}N > {scope['maxForceN']}N")

    if action.speed_mps is not None:
        cap = scope.get("maxSpeedMps")
        if action.near_humans and "maxSpeedNearHumansMps" in scope:
            near = scope["maxSpeedNearHumansMps"]
            cap = near if cap is None else min(cap, near)
        if cap is not None and action.speed_mps > cap:
            label = "near_humans " if action.near_humans else ""
            reasons.append(f"{label}speed_exceeded: {action.speed_mps} m/s > {cap} m/s")

    if action.zone is not None and "allowedZones" in scope:
        if not isinstance(action.zone, str) or action.zone not in scope["allowedZones"]:
            reasons.append(f"zone_not_allowed: {action.zone}")

    if action.time_hm is not None and "shiftWindows" in scope:
        t = parse_hm(action.time_hm)
        if t is None:
            reasons.append(f"action_malformed: time_hm {action.time_hm!r} is not HH:MM")
        elif not any(s <= t <= e for s, e in parse_windows(scope["shiftWindows"]) or []):
            reasons.append(f"outside_shift_window: {action.time_hm}")

    return CheckResult(ok=not reasons, reasons=reasons)


def attenuates(parent: Dict[str, Any], child: Dict[str, Any]) -> bool:
    """
    True if `child` is a valid attenuation of `parent`: never broader on any
    physical dimension.

    Both scopes must be well-formed (see :func:`scope_problems`). For every
    dimension the parent sets, the child must set it too and be no broader:
    a numeric cap no higher, a non-empty list of zones that is a subset of
    the parent's, and a non-empty list of shift windows that each fit inside
    some parent window. A child that leaves a dimension out, or gives an
    empty list for it, is never an attenuation of a parent that limits it.
    """
    if scope_problems(parent) or scope_problems(child):
        return False
    for key in CAP_KEYS:
        if key in parent:
            if key not in child or child[key] > parent[key]:
                return False

    if "allowedZones" in parent:
        c_zones = child.get("allowedZones")
        if not c_zones or not set(c_zones).issubset(set(parent["allowedZones"])):
            return False

    if "shiftWindows" in parent:
        p_windows = parse_windows(parent["shiftWindows"]) or []
        c_windows = parse_windows(child.get("shiftWindows")) if "shiftWindows" in child else None
        if not c_windows:
            return False
        for cs, ce in c_windows:
            if not any(ps <= cs and ce <= pe for ps, pe in p_windows):
                return False
    return True


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "PHYSICAL_SCOPE_TYPE",
    "PhysicalScopeError",
    "PhysicalAction",
    "CheckResult",
    "build_physical_scope_credential",
    "check_physical_action",
    "attenuates",
    "verify_physical_scope_credential",
    "CAP_KEYS",
    "SCOPE_KEYS",
    "parse_hm",
    "parse_window",
    "parse_windows",
    "parse_zones",
    "finite_number",
    "valid_cap",
    "scope_problems",
]
