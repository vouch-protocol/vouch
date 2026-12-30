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

An action must give every value the scope limits: a force for a force cap, a
speed for either speed cap, a zone for allowed zones and a time for shift
windows. A value left out is refused as "field_missing", because an action
with no speed is unchecked, never "slow enough". An action that does not say
whether a person is near (``near_humans`` left as None) is checked as if one
were, so the lower near-human speed cap applies. Set ``near_humans=False`` to
say no person is near.

A scope must be a plain object with only the members above, and it must set
at least one of them. A scope with a member the check does not know (a
misspelt cap, or a whole signed credential handed in where the scope goes),
or with no limit at all, allows nothing.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional

from vouch.profiles.robotics import _core
from vouch.profiles.robotics.identity import RoboticsError
from vouch._lifetime import check_valid_seconds

VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2"
VOUCH_CONTEXT_V1 = "https://vouch-protocol.com/contexts/v1"
PHYSICAL_SCOPE_TYPE = "PhysicalCapabilityScope"


class PhysicalScopeError(Exception):
    """Raised on malformed physical-scope input."""


@dataclass
class PhysicalAction:
    """A proposed physical action to check against a scope.

    ``near_humans`` left as None means the action does not say, and it is
    checked as if a person were near. Pass False to say no person is near.
    """

    force_n: Optional[float] = None
    speed_mps: Optional[float] = None
    near_humans: Optional[bool] = None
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
    post_quantum: bool = True,
) -> Dict[str, Any]:
    """Build a signed PhysicalCapabilityScope credential.

    ``post_quantum`` (True by default) signs it with two proofs, the Ed25519
    one and an ML-DSA one, so the signer must hold an ML-DSA key.
    ``post_quantum=False`` signs with the Ed25519 key alone.

    Raises RoboticsError, with the reasons, when the limits given do not make
    a scope the check can read (for example, no limit at all). Raises
    ValueError when the signer holds no ML-DSA key (add one, or pass
    ``post_quantum=False``).
    """
    how = _core.signing_params(signer, post_quantum)
    check_valid_seconds(valid_seconds)
    issued = (valid_from or datetime.now(timezone.utc)).astimezone(timezone.utc)
    params: Dict[str, Any] = {
        "issuerDid": signer.get_did(),
        "subjectDid": subject_did,
        "maxForceN": max_force_n,
        "maxSpeedMps": max_speed_mps,
        "maxSpeedNearHumansMps": max_speed_near_humans_mps,
        "allowedZones": None if allowed_zones is None else list(allowed_zones),
        "shiftWindows": None if shift_windows is None else list(shift_windows),
        "validFrom": _iso(issued),
    }
    if valid_seconds is not None:
        params["validUntil"] = _iso(issued + timedelta(seconds=valid_seconds))
    scope = {key: params[key] for key in SCOPE_KEYS if params[key] is not None}
    problems = scope_problems(scope)
    if problems:
        raise RoboticsError("; ".join(problems))
    return _core.call(
        "build_physical_scope_credential",
        {"signerSeed": _core.seed_of(signer), "params": {**params, **how}},
    )


CAP_KEYS = ("maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps")
SCOPE_KEYS = frozenset(CAP_KEYS + ("allowedZones", "shiftWindows"))


def parse_hm(value: Any) -> Optional[int]:
    """Minutes since midnight for a strict "HH:MM" string (00:00-23:59), else None."""
    if not isinstance(value, str):
        return None
    return _core.check("parse_hm", {"params": {"value": value}})


def finite_number(value: Any) -> bool:
    """A finite int or float. Booleans, strings, NaN and infinities are refused."""
    if type(value) is int:
        return True
    return type(value) is float and math.isfinite(value)


def valid_cap(value: Any) -> bool:
    """A usable physical cap: a finite, non-negative number."""
    return finite_number(value) and value >= 0


def parse_window(window: Any) -> "Optional[tuple[int, int]]":
    """(start, end) minutes for a well-formed {"start","end"} window with start <= end.

    A window with any other member is malformed: an extra limit would be
    skipped if it were read past.
    """
    if not isinstance(window, dict) or set(window) - {"start", "end"}:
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
    """Reasons the scope itself cannot be read.

    Empty when the scope is a plain object that sets at least one limit, has
    no member outside :data:`SCOPE_KEYS`, and every set dimension is
    well-formed.
    """
    if not isinstance(scope, dict):
        return ["scope_malformed: not an object"]
    try:
        return list(_core.call("scope_problems", {"params": {"scope": scope}}))
    except (TypeError, ValueError):
        # A value with no JSON form (NaN, infinity, bytes) is never a usable cap.
        return [
            f"scope_malformed: {key} is not a finite non-negative number"
            for key in CAP_KEYS
            if key in scope and not valid_cap(scope[key])
        ] or ["scope_malformed: a value is not JSON"]


def verify_physical_scope_credential(
    credential: Dict[str, Any],
    public_key: Any,
    *,
    subject_did: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> "tuple[bool, Optional[Dict[str, Any]]]":
    """Verify a PhysicalCapabilityScope credential and return its physicalScope.

    The proof must be bound to the issuer (`public_key` is a ``{did: key}``
    map, a resolver, or the bare key of a did:key issuer), the credential
    must be inside its validity window at `now`, the scope must be
    well-formed with no unknown dimension (a misspelt cap would otherwise
    limit nothing), and, when given, the subject must be `subject_did`.

    The credential must carry two proofs, Ed25519 and ML-DSA, by default:
    ``mldsa_keys`` (``{DID: ML-DSA public key}``) gives the issuer's ML-DSA
    key. ``require_post_quantum=False`` accepts the Ed25519 proof alone,
    unless the issuer's ML-DSA key is in ``mldsa_keys``.

    Returns:
        (ok, physicalScope).
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    key = _core.issuer_key(credential, public_key)
    if key is None:
        return False, None
    scope = _core.check(
        "verify_physical_scope_credential",
        {
            "credential": credential,
            "publicKey": key[0],
            "issuerDid": key[1],
            "subjectDid": subject_did,
            **rule,
        },
        now,
    )
    if not isinstance(scope, dict):
        return False, None
    return True, scope


def _action_problems(action: PhysicalAction) -> List[str]:
    """Action values that have no JSON number or boolean form for the core."""
    reasons: List[str] = []
    for name, value in (("force_n", action.force_n), ("speed_mps", action.speed_mps)):
        if value is not None and (not finite_number(value) or value < 0):
            reasons.append(f"action_malformed: {name} is not a finite non-negative number")
    if action.near_humans is not None and type(action.near_humans) is not bool:
        reasons.append("action_malformed: near_humans is not a boolean")
    return reasons


def check_physical_action(scope: Dict[str, Any], action: PhysicalAction) -> CheckResult:
    """Check a proposed physical action against a physical scope object.

    A scope that :func:`scope_problems` refuses (not a plain object, a member
    the check does not know, no limit at all, or a dimension that is set but
    malformed) allows nothing. So does an action value that is not a finite
    number (NaN, infinity, a string) or not a strict "HH:MM". The action must
    give every value the scope limits (``force_n`` for ``maxForceN``,
    ``speed_mps`` for either speed cap, ``zone`` for ``allowedZones`` and
    ``time_hm`` for ``shiftWindows``); a value left out is refused as
    ``field_missing``. An action whose ``near_humans`` is None is checked as
    if a person were near. An empty zone or shift-window list allows nothing.
    """
    reasons: List[str] = scope_problems(scope)
    if reasons:
        return CheckResult(ok=False, reasons=reasons)
    reasons = _action_problems(action)
    if reasons:
        return CheckResult(ok=False, reasons=reasons)
    request = {
        "forceN": action.force_n,
        "speedMps": action.speed_mps,
        "nearHumans": action.near_humans,
        "zone": action.zone,
        "timeHm": action.time_hm,
    }
    for name in ("zone", "timeHm"):
        if request[name] is not None and not isinstance(request[name], str):
            if name == "zone":
                return CheckResult(ok=False, reasons=[f"zone_not_allowed: {action.zone}"])
            text = f"action_malformed: time_hm {action.time_hm!r} is not HH:MM"
            return CheckResult(ok=False, reasons=[text])
    res = _core.call("check_physical_action_scope", {"scope": scope, "action": request})
    return CheckResult(ok=bool(res["ok"]), reasons=list(res["reasons"]))


#: The one reason when the scope credential is refused. These are the core's
#: own words, so every Vouch Protocol SDK gives the same text.
SCOPE_NOT_VERIFIED = "scope credential does not verify"


def _unreadable_action(action: PhysicalAction) -> List[str]:
    """Why an action's values cannot be read, before any scope is looked at.

    The plain check runs against a stand-in scope, and only its reasons about
    the action itself are kept.
    """
    res = check_physical_action({"maxForceN": 0}, action)
    return [r for r in res.reasons if r.startswith(("action_malformed:", "zone_not_allowed:"))]


def check_signed_physical_action(
    credential: Dict[str, Any],
    action: PhysicalAction,
    public_key: Any,
    *,
    subject_did: Optional[str] = None,
    now: Optional[datetime] = None,
    mldsa_keys: Optional[Mapping[str, Any]] = None,
    require_post_quantum: bool = True,
) -> CheckResult:
    """Check a proposed physical action against a signed scope credential.

    Use this at a border, where the scope comes from someone else. It checks
    the signature first. Only a scope whose credential verifies is used.

    It answers what these two give together: :func:`verify_physical_scope_credential`
    on the credential, then :func:`check_physical_action` on the scope inside
    it. The credential is read once, so nothing can change it between the two.

    :func:`check_physical_action` is different: it takes a plain scope and
    checks no signature. Every Vouch Protocol SDK has this function under
    the same name (``checkSignedPhysicalAction``, ``CheckSignedPhysicalAction``).

    Args:
        credential: The signed PhysicalCapabilityScope credential.
        action: The action the robot wants to take.
        public_key: The key of the credential's issuer: a ``{did: key}`` map,
            a resolver, or the bare key of a did:key issuer.
        subject_did: When given, the credential must be about this robot.
        now: The verifier's clock (default: now).
        mldsa_keys: The ML-DSA public keys you know, ``{DID: key}``. The
            credential's ML-DSA proof must hold under its issuer's key.
        require_post_quantum: True (the default) refuses a credential with
            the Ed25519 proof alone. False accepts it, unless the issuer's
            ML-DSA key is in ``mldsa_keys``.

    Returns:
        A CheckResult. An action value that cannot be read gives the same
        reasons as :func:`check_physical_action`. A credential that does not
        verify gives ok False and the one reason "scope credential does not
        verify".
    """
    rule = _core.post_quantum_rule(mldsa_keys, require_post_quantum)
    unreadable = _unreadable_action(action)
    if unreadable:
        return CheckResult(ok=False, reasons=unreadable)
    refused = CheckResult(ok=False, reasons=[SCOPE_NOT_VERIFIED])
    request = _core.action_json(action)
    key = _core.issuer_key(credential, public_key)
    if request is None or key is None:
        return refused
    res = _core.check(
        "check_physical_action",
        {
            "scopeCredential": credential,
            "action": request,
            "publicKey": key[0],
            "issuerDid": key[1],
            "robotDid": subject_did,
            **rule,
        },
        now,
    )
    if not isinstance(res, dict) or not isinstance(res.get("reasons"), list):
        return refused
    if res.get("ok") is True:
        return CheckResult(ok=True, reasons=[])
    reasons = [r for r in res["reasons"] if isinstance(r, str)]
    return CheckResult(ok=False, reasons=reasons or [SCOPE_NOT_VERIFIED])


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
    return _core.check("attenuates", {"parent": parent, "child": child}) is True


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


__all__ = [
    "PHYSICAL_SCOPE_TYPE",
    "PhysicalScopeError",
    "PhysicalAction",
    "CheckResult",
    "build_physical_scope_credential",
    "check_physical_action",
    "check_signed_physical_action",
    "SCOPE_NOT_VERIFIED",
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
