"""v1.7 capability attenuation: the non-expansion rule over the six delegation
dimensions, verifier cost budgets, and chain-cascade revocation
(Specification 9.3-9.6).

This is a faithful port of ``core/vouch-core/src/attenuation.rs``. The two MUST
agree verdict-for-verdict; the shared vectors in
``test-vectors/delegation-attenuation/vector.json`` are the contract.

Security posture: default-deny. Any malformed input, unknown shape, or
ambiguous comparison rejects rather than admits, because a delegation chain
grants authority and a false "valid" is an authority-escalation bug.

The rules, in plain terms (the same in every language):

* A dimension a link leaves out is inherited from its parent. A dimension a
  link writes down must be well formed: ``null`` or the wrong type is refused
  on every link, so nobody can erase a bound by writing ``null``.
* A parent bound that is malformed refuses the step: the child cannot be shown
  to be inside it.
* A resource is refused when it holds a backslash, ``%2F`` or ``%5C`` (any
  case), an ASCII control character, or a ``.`` or ``..`` path segment (also
  spelled with ``%2e``), because a server that normalises the URL would land
  outside the parent's resource.
* Rates may never allow a burst the parent forbids. With the parent at ``pl``
  per ``pw`` seconds and the child at ``cl`` per ``cw`` seconds, the child is
  within the parent only if ``cl <= pl`` and ``cl * ceil(pw / cw) <= pl``, in
  exact integers (see :func:`rate_within`).
* Every number in a budget or a rate is an integer of the right range.
* Times follow the one strict grammar in :mod:`vouch.timefmt`, compared to the
  nanosecond.
* There is no fixed depth limit; a caller may set ``maxDepth``. A chain whose
  JCS form is larger than 1 MiB is refused, and so is JSON nested deeper than
  128 levels, a lone surrogate, or a number that is not finite.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from vouch.timefmt import MAX_CLOCK_SKEW_SECONDS, ProtocolTimeError, parse_protocol_time_ns

_DIMENSIONS = ("action", "target", "resource", "time", "rate", "policy")

#: Largest integer every language represents exactly (2^53 - 1).
MAX_SAFE_INTEGER = 9_007_199_254_740_991

#: Deepest JSON nesting a delegation chain may use (the Rust parser's limit).
MAX_JSON_NESTING = 128

#: Largest encoded chain (compact JSON, UTF-8) a verifier will look at.
MAX_CHAIN_BYTES = 1024 * 1024

_NS_PER_SECOND = 1_000_000_000

# P[nM][nD][T[nH][nM][nS]]: ISO-8601 order, ASCII digits only. A month in the
# date part counts as 30 days, as it always has.
_DURATION = re.compile(
    r"P(?:(\d+)M)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?",
    re.ASCII,
)
_DURATION_UNITS = (2_592_000, 86_400, 3_600, 60, 1)
_MAX_DURATION_DIGITS = 16


# ---------------------------------------------------------------------------
# Small value checks
# ---------------------------------------------------------------------------


def _is_number(v: Any) -> bool:
    """A JSON number: int or finite float, never bool."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return True
    return isinstance(v, float) and math.isfinite(v)


def _as_int(v: Any, low: int, high: int) -> Optional[int]:
    """The integer value of ``v`` when it is a JSON number with an integral
    value in ``[low, high]`` (so 2 and 2.0 are both 2), else None."""
    if not _is_number(v):
        return None
    if isinstance(v, float):
        if not v.is_integer():
            return None
        v = int(v)
    if v < low or v > high:
        return None
    return v


def json_nesting_exceeds(value: Any, limit: int = MAX_JSON_NESTING) -> bool:
    """True when ``value`` nests lists or dicts deeper than ``limit`` levels.

    Walks with an explicit stack, so a hostile value cannot exhaust Python's
    recursion limit. A scalar has depth 0 and ``[]`` has depth 1.
    """
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children: Iterable[Any] = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        depth += 1
        if depth > limit:
            return True
        for child in children:
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, depth))
    return False


def encoded_size(value: Any) -> int:
    """UTF-8 length of the JCS (RFC 8785) form of ``value``, the size every
    language measures a delegation chain by.

    Raises:
        ValueError: ``value`` is not plain JSON (NaN, infinity, a lone
            surrogate, or a type JSON cannot carry) or nests deeper than
            :data:`MAX_JSON_NESTING`.
    """
    from vouch.crypto.jcs import canonicalize

    if json_nesting_exceeds(value):
        raise ValueError("delegation chain nests too deeply")
    try:
        return len(canonicalize(value))
    except (TypeError, ValueError) as e:
        raise ValueError(f"delegation chain is not plain JSON: {str(e)[:120]}") from e


def chain_budget_exceeded(
    chain: Any,
    *,
    max_depth: Optional[int] = None,
    max_bytes: int = MAX_CHAIN_BYTES,
) -> Optional[str]:
    """The cost limit a delegation chain breaks, or None.

    This is the one check the wired verifiers and :func:`validate_chain` share
    (Specification 9.4): ``"depth"`` when the caller set ``max_depth`` and the
    chain has more links, ``"size"`` when its compact JSON encoding is larger
    than ``max_bytes`` (1 MiB by default). There is no default depth limit.
    Run it before checking any signature.

    Raises:
        ValueError: The chain is not plain JSON or nests deeper than 128 levels
            (the caller reports it as malformed).
    """
    if max_depth is not None and isinstance(chain, list) and len(chain) > max_depth:
        return "depth"
    if encoded_size(chain) > max_bytes:
        return "size"
    return None


def _json_equal(a: Any, b: Any) -> bool:
    """Equality in the JSON data model: numbers by value (9 == 9.0), but a
    boolean is never a number, and containers compare element by element."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_number(a) or _is_number(b):
        return _is_number(a) and _is_number(b) and a == b
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and a == b
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    return False


# ---------------------------------------------------------------------------
# Dimension helpers
# ---------------------------------------------------------------------------


def _string_set(v: Any) -> set:
    """A str or a list of str -> set; anything else (null included) raises."""
    if isinstance(v, str):
        return {v}
    if isinstance(v, list):
        out = set()
        for item in v:
            if not isinstance(item, str):
                raise ValueError("action/target array must be strings")
            out.add(item)
        return out
    raise ValueError("action/target must be a string or array of strings")


def resource_is_unsafe(resource: str) -> bool:
    """True when a resource could escape its parent once a server normalises it.

    Refused: a backslash, ``%2F`` or ``%5C`` in any case, an ASCII control
    character, or a ``.`` / ``..`` segment (with ``%2e`` read as ``.``) in the
    part before the first ``?`` or ``#``.
    """
    lowered = resource.lower()
    if "\\" in resource or "%2f" in lowered or "%5c" in lowered:
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in resource):
        return True
    path = re.split(r"[?#]", lowered, maxsplit=1)[0]
    for segment in path.split("/"):
        if segment.replace("%2e", ".") in (".", ".."):
            return True
    return False


def resource_within(child: str, parent: str) -> bool:
    """True when ``child`` equals ``parent`` or extends it at a ``/`` boundary
    (trailing slashes ignored) and ``child`` is not an unsafe resource."""
    if resource_is_unsafe(child):
        return False
    c = child.rstrip("/")
    p = parent.rstrip("/")
    if c == p:
        return True
    return len(c) > len(p) and c.startswith(p) and c[len(p)] == "/"


# Kept for callers of the old private name.
_is_sub_resource = resource_within


def parse_duration_seconds(s: Any) -> int:
    """Seconds in an ISO-8601 duration ``P[nM][nD][T[nH][nM][nS]]``.

    Digits are ASCII only, every field and the total are at most 2^53 - 1, and
    at least one field is present. A month in the date part is 30 days.

    Raises:
        ValueError: The value does not follow that grammar or is too large.
    """
    if not isinstance(s, str):
        raise ValueError("a duration is a string")
    m = _DURATION.fullmatch(s)
    if m is None or s in ("P", "PT") or s.endswith("T"):
        raise ValueError(f"invalid duration: {s[:64]!r}")
    total = 0
    saw_field = False
    for digits, unit in zip(m.groups(), _DURATION_UNITS):
        if digits is None:
            continue
        if len(digits) > _MAX_DURATION_DIGITS:
            raise ValueError("duration field is too large")
        total += int(digits) * unit
        saw_field = True
    if not saw_field:
        raise ValueError(f"invalid duration: {s[:64]!r}")
    if total > MAX_SAFE_INTEGER:
        raise ValueError("duration is too large")
    return total


def rate_within(child_limit: int, child_window: int, parent_limit: int, parent_window: int) -> bool:
    """True when a child rate can never allow more events than its parent.

    The parent allows ``parent_limit`` events in any ``parent_window`` seconds.
    A child window as long as the parent's (or longer) can spend its whole
    limit in one burst, so it needs ``child_limit <= parent_limit``. A shorter
    child window repeats ``ceil(parent_window / child_window)`` times inside
    one parent window, so it needs ``child_limit * ceil(...) <= parent_limit``.
    For example, under 10 per hour: 240 per day is refused (240 at once),
    1 per minute is refused (60 in an hour), 2 per 12 minutes is allowed (10 in
    an hour). Exact integers, no rounding, no overflow.
    """
    repeats = -(-parent_window // child_window)  # ceil for positive integers
    return child_limit <= parent_limit and child_limit * repeats <= parent_limit


def _parse_rate(rate: Any) -> Tuple[int, int]:
    """``(limit, window_seconds)`` of a rate object.

    Raises:
        ValueError: Not an object, the limit is not an integer from 0 to
            2^53 - 1, or the window is not a positive duration.
    """
    if not isinstance(rate, dict):
        raise ValueError("rate must be an object")
    limit = _as_int(rate.get("limit"), 0, MAX_SAFE_INTEGER)
    if limit is None:
        raise ValueError("rate.limit must be an integer from 0 to 2^53 - 1")
    secs = parse_duration_seconds(rate.get("window"))
    if secs <= 0:
        raise ValueError("rate.window must be positive")
    return limit, secs


def _policy_not_weaker(parent: Any, child: Any) -> bool:
    """Child policy is equal to or stricter than the parent's.

    Numeric values narrow by the key's name: a key starting with "max" is a
    ceiling (the child may lower it, never raise it), a key starting with "min"
    is a floor (the child may raise it, never lower it), and any other numeric
    key must be restated unchanged, because its direction is unknown. Other
    values must be equal in the JSON data model (``true`` is not ``1``).
    """
    if not isinstance(parent, dict) or not isinstance(child, dict):
        return False
    for k, pv in parent.items():
        if k not in child:
            return False  # child dropped a parent constraint => weaker
        cv = child[k]
        p_num = _is_number(pv)
        c_num = _is_number(cv)
        if p_num and c_num:
            if k.startswith("max"):
                if cv > pv:
                    return False
            elif k.startswith("min"):
                if cv < pv:
                    return False
            elif cv != pv:
                return False
        elif p_num != c_num:
            return False  # type mismatch
        elif not _json_equal(pv, cv):
            return False  # non-numeric must match exactly
    return True


def _time_ns(value: Any) -> int:
    try:
        return parse_protocol_time_ns(value)
    except ProtocolTimeError as e:
        raise ValueError(str(e)) from e


def _window(link: dict) -> Tuple[Optional[int], Optional[int]]:
    """A link's ``(validFrom, validUntil)`` in nanoseconds; None when absent.

    Raises:
        ValueError: A bound is present but null, not a string, or not a
            protocol time.
    """
    vf = _time_ns(link["validFrom"]) if "validFrom" in link else None
    vu = _time_ns(link["validUntil"]) if "validUntil" in link else None
    return vf, vu


def malformed_dimension(link: Any) -> Optional[str]:
    """The first dimension a link writes down in a form that cannot be
    compared, or None.

    A present dimension must be well formed: action and target a string or an
    array of strings; resource a string that is not unsafe
    (:func:`resource_is_unsafe`); validFrom / validUntil protocol times; rate
    an object with an integer limit and a positive duration window; policy an
    object nested no deeper than 128 levels. ``null`` is malformed everywhere.
    """
    if not isinstance(link, dict):
        return "action"
    intent = link.get("intent", {})
    if not isinstance(intent, dict):
        return "action"
    for dim in ("action", "target"):
        if dim in intent:
            try:
                _string_set(intent[dim])
            except ValueError:
                return dim
    if "resource" in intent:
        res = intent["resource"]
        if not isinstance(res, str) or resource_is_unsafe(res):
            return "resource"
    try:
        _window(link)
    except ValueError:
        return "time"
    if "rate" in link:
        try:
            _parse_rate(link["rate"])
        except ValueError:
            return "rate"
    if "policy" in link:
        policy = link["policy"]
        if not isinstance(policy, dict) or json_nesting_exceeds(policy, MAX_JSON_NESTING):
            return "policy"
    return None


def capability_view(credential: Dict[str, Any], *, include_time: bool = True) -> Dict[str, Any]:
    """Map a signed Vouch credential onto the six-dimension link shape that
    `non_expansion` compares (Specification 9.2).

    action, target, and resource come from `credentialSubject.intent`; time from
    `validFrom` / `validUntil`; rate and policy from `intent.rate` and
    `intent.policy` when present. `subject` is the grant's `intent.delegatee`.
    A key that is present keeps its value (``null`` included), so the
    comparison sees exactly what was signed. Used by both the signer (refusing
    to mint a broader child) and the verifier (refusing a chain where any step
    is broader), so they agree by construction.
    """
    subject = credential.get("credentialSubject") or {}
    intent = subject.get("intent") if isinstance(subject, dict) else None
    intent = intent if isinstance(intent, dict) else {}
    issuer = credential.get("issuer")
    if isinstance(issuer, list):
        issuer = issuer[0] if issuer else None
    view: Dict[str, Any] = {
        "issuer": issuer,
        "subject": intent.get("delegatee"),
        "intent": {k: intent[k] for k in ("action", "target", "resource", "amount") if k in intent},
    }
    if include_time:
        for k in ("validFrom", "validUntil"):
            if k in credential:
                view[k] = credential[k]
    for k in ("rate", "policy"):
        if k in intent:
            view[k] = intent[k]
    return view


def effective_capability(
    credential: Dict[str, Any], *, include_time: bool = True
) -> Dict[str, Any]:
    """A grant's effective capability: its own view with every dimension it
    omits inherited from the grants in its embedded delegation chain."""
    subject = credential.get("credentialSubject") or {}
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    effective: Optional[Dict[str, Any]] = None
    for link in chain if isinstance(chain, list) else []:
        grant = link.get("parentCredential") if isinstance(link, dict) else None
        if isinstance(grant, dict):
            view = capability_view(grant, include_time=include_time)
            effective = view if effective is None else inherit(effective, view)
    own = capability_view(credential, include_time=include_time)
    return own if effective is None else inherit(effective, own)


def non_expansion(parent: dict, child: dict) -> Optional[str]:
    """Return the offending dimension name if ``child`` broadens ``parent``,
    else None.

    A malformed dimension on either side (:func:`malformed_dimension`) is
    reported as that dimension: a child cannot erase a bound with ``null``, and
    nothing can be shown to sit inside a malformed parent bound.
    """
    dim = malformed_dimension(child)
    if dim is not None:
        return dim
    dim = malformed_dimension(parent)
    if dim is not None:
        return dim
    p_intent = parent.get("intent", {})
    c_intent = child.get("intent", {})

    # action / target: child set must be a subset of the parent's.
    for dim in ("action", "target"):
        if dim in c_intent and dim in p_intent:
            if not _string_set(c_intent[dim]).issubset(_string_set(p_intent[dim])):
                return dim

    # resource: child resource must be a sub-resource of the parent's.
    if "resource" in c_intent and "resource" in p_intent:
        if not resource_within(c_intent["resource"], p_intent["resource"]):
            return "resource"

    # time: child window within the parent's (to the nanosecond).
    cf, cu = _window(child)
    pf, pu = _window(parent)
    if cf is not None and pf is not None and cf < pf:
        return "time"
    if cu is not None and pu is not None and cu > pu:
        return "time"

    # rate: never a burst the parent forbids, in exact integers.
    if "rate" in child and "rate" in parent:
        c_limit, c_secs = _parse_rate(child["rate"])
        p_limit, p_secs = _parse_rate(parent["rate"])
        if not rate_within(c_limit, c_secs, p_limit, p_secs):
            return "rate"

    # policy: child must be equal to or stricter than the parent's.
    p_pol = parent.get("policy")
    if "policy" in child and p_pol is not None:
        if not _policy_not_weaker(p_pol, child["policy"]):
            return "policy"

    # spend: an action's intent.amount stays within the parent's maxSpend.
    if isinstance(p_pol, dict) and "maxSpend" in p_pol and "amount" in c_intent:
        amount = c_intent["amount"]
        cap = p_pol["maxSpend"]
        if not _is_number(amount) or not _is_number(cap) or amount > cap:
            return "policy"

    return None


_INHERITED_TOP = ("rate", "policy", "validFrom", "validUntil")


def inherit(parent_effective: dict, child: dict) -> dict:
    """The child's effective capability: any dimension it omits is inherited
    unchanged from its parent's effective capability (Specification 9.2).
    `amount` is per action and is never inherited."""
    out = dict(child)
    p_intent = parent_effective.get("intent") or {}
    c_intent = child.get("intent")
    c_intent = dict(c_intent) if isinstance(c_intent, dict) else {}
    if isinstance(p_intent, dict):
        for k in ("action", "target", "resource"):
            if k not in c_intent and k in p_intent:
                c_intent[k] = p_intent[k]
    out["intent"] = c_intent
    for k in _INHERITED_TOP:
        if out.get(k) is None and parent_effective.get(k) is not None:
            out[k] = parent_effective[k]
    return out


def first_broader_step(views: List[dict]) -> Optional[str]:
    """Walk root -> leaf comparing each step against its parent's EFFECTIVE
    capability (inherited dimensions included). Returns the first offending
    dimension, or None. A malformed dimension on the root is reported too."""
    if not views:
        return None
    dim = malformed_dimension(views[0])
    if dim is not None:
        return dim
    effective = views[0]
    for child in views[1:]:
        dimension = non_expansion(effective, child)
        if dimension is not None:
            return dimension
        effective = inherit(effective, child)
    return None


# ---------------------------------------------------------------------------
# Full chain validation
# ---------------------------------------------------------------------------


def _malformed(detail: str) -> Dict[str, Any]:
    return {"valid": False, "code": "malformed_delegation", "detail": detail}


def _check_options(
    trusted_roots: Any,
    revoked_indices: Any,
    budget: Any,
    now_iso: Any,
    clock_skew_seconds: Any,
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Validate the caller's options. Returns ``(verdict_or_None, parsed)``."""
    parsed: Dict[str, Any] = {}
    if trusted_roots is not None:
        if not isinstance(trusted_roots, (list, tuple)) or not all(
            isinstance(r, str) for r in trusted_roots
        ):
            return _malformed("trustedRoots must be a list of strings"), parsed
        parsed["roots"] = list(trusted_roots)
    else:
        parsed["roots"] = None

    revoked: List[int] = []
    if revoked_indices is not None:
        if not isinstance(revoked_indices, (list, tuple)):
            return _malformed("revokedIndices must be a list of integers"), parsed
        for v in revoked_indices:
            idx = _as_int(v, 0, MAX_SAFE_INTEGER)
            if idx is None:
                return _malformed("revokedIndices must be integers from 0 to 2^53 - 1"), parsed
            revoked.append(idx)
    parsed["revoked"] = revoked

    if budget is None:
        budget = {}
    if not isinstance(budget, dict):
        return _malformed("budget must be an object"), parsed
    for key, name in (("maxDepth", "max_depth"), ("maxCumulativeTtlSeconds", "max_ttl")):
        if key in budget:
            n = _as_int(budget[key], 0, MAX_SAFE_INTEGER)
            if n is None:
                return _malformed(f"budget.{key} must be an integer from 0 to 2^53 - 1"), parsed
            parsed[name] = n
        else:
            parsed[name] = None

    skew = _as_int(clock_skew_seconds, 0, MAX_CLOCK_SKEW_SECONDS)
    if skew is None:
        return _malformed(
            f"clockSkewSeconds must be an integer from 0 to {MAX_CLOCK_SKEW_SECONDS}"
        ), parsed
    parsed["skew_ns"] = skew * _NS_PER_SECOND

    try:
        parsed["now_ns"] = _time_ns(now_iso)
    except ValueError as e:
        return _malformed(f"nowIso: {e}"), parsed
    return None, parsed


def validate_chain(
    chain: List[dict],
    trusted_roots: Optional[List[str]] = None,
    revoked_indices: Optional[List[int]] = None,
    budget: Optional[Dict[str, Any]] = None,
    now_iso: str = "",
    clock_skew_seconds: int = 30,
) -> Dict[str, Any]:
    """Validate a delegation chain (root -> leaf) under the v1.7 rules and
    return a verdict dict identical in shape to the core JSON boundary.

    Args:
        chain: The links, root first.
        trusted_roots: None skips the root check (the caller anchors trust
            elsewhere). A list names the trusted roots; an empty list trusts
            nobody.
        revoked_indices: Link indexes the caller resolved as revoked.
        budget: Optional ``maxDepth`` and ``maxCumulativeTtlSeconds`` limits.
            There is no default depth limit.
        now_iso: The evaluation time (a protocol time).
        clock_skew_seconds: 0 to 120 seconds.
    """
    bad, opt = _check_options(trusted_roots, revoked_indices, budget, now_iso, clock_skew_seconds)
    if bad is not None:
        return bad

    if not isinstance(chain, list) or not chain:
        return _malformed("empty delegation chain")

    if opt["max_depth"] is not None and len(chain) > opt["max_depth"]:
        return {"valid": False, "code": "verifier_budget_exceeded", "limit": "depth"}
    try:
        over = chain_budget_exceeded(chain)
    except ValueError as e:
        return _malformed(str(e))
    if over is not None:
        return {"valid": False, "code": "verifier_budget_exceeded", "limit": over}

    for i, link in enumerate(chain):
        if (
            not isinstance(link, dict)
            or not isinstance(link.get("issuer"), str)
            or not isinstance(link.get("subject"), str)
            or not isinstance(link.get("intent", {}), dict)
        ):
            return _malformed(f"link {i} malformed")

    roots = opt["roots"]
    if roots is not None and chain[0]["issuer"] not in roots:
        return {"valid": False, "code": "untrusted_principal"}

    revoked = [i for i in opt["revoked"] if i < len(chain)]
    if revoked:
        return {"valid": False, "code": "delegation_revoked", "linkIndex": min(revoked)}

    dim = malformed_dimension(chain[0])
    if dim is not None:
        return {"valid": False, "code": "scope_exceeds_parent", "dimension": dim}
    effective = chain[0]
    windows = [_window(chain[0])]
    for i in range(1, len(chain)):
        parent, child = chain[i - 1], chain[i]
        if parent.get("subject") != child.get("issuer"):
            return {"valid": False, "code": "subject_issuer_mismatch", "linkIndex": i}
        dim = non_expansion(effective, child)
        if dim is not None:
            return {"valid": False, "code": "scope_exceeds_parent", "dimension": dim}
        effective = inherit(effective, child)
        windows.append(_window(effective))

    # Effective validity window: the latest start and the earliest end.
    starts = [vf for vf, _ in windows if vf is not None]
    ends = [vu for _, vu in windows if vu is not None]
    eff_start = max(starts) if starts else None
    eff_end = min(ends) if ends else None
    now = opt["now_ns"]
    skew = opt["skew_ns"]
    if eff_start is not None and eff_end is not None and eff_start > eff_end:
        return {"valid": False, "code": "outside_validity_window"}
    if eff_start is not None and now < eff_start - skew:
        return {"valid": False, "code": "outside_validity_window"}
    if eff_end is not None and now > eff_end + skew:
        return {"valid": False, "code": "outside_validity_window"}

    # Cumulative TTL over each link's effective (inherited) window. A link
    # with an open end has no finite TTL, so a TTL budget refuses it.
    max_ttl = opt["max_ttl"]
    if max_ttl is not None:
        total = 0
        for vf, vu in windows:
            if vf is None or vu is None:
                return {
                    "valid": False,
                    "code": "verifier_budget_exceeded",
                    "limit": "cumulative_ttl",
                }
            total += max(0, vu - vf)
        if total > max_ttl * _NS_PER_SECOND:
            return {"valid": False, "code": "verifier_budget_exceeded", "limit": "cumulative_ttl"}

    return {"valid": True}


_REQUEST_OPTIONS = ("trustedRoots", "revokedIndices", "budget", "nowIso", "clockSkewSeconds")


_MAX_INT_DIGITS = 4300  # Python 3.11+'s own limit, applied on every version


def _reject_constant(token: str) -> Any:
    raise ValueError(f"{token} is not a JSON number")


def _parse_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("a number in the request is too large to be finite")
    return value


def _has_lone_surrogate(value: Any) -> bool:
    """True when any string (key or value) holds a surrogate code point. A
    well-formed pair is decoded to one character, so only a lone one is left."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in item):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > _MAX_INT_DIGITS:
        raise ValueError("integer has too many digits")
    return int(text)


def validate_chain_json(request_json: str) -> str:
    """JSON boundary matching the core: request in, verdict JSON out. Infallible.

    Request: ``{"chain": [...], "trustedRoots"?: [str], "revokedIndices"?: [int],
    "budget"?: {"maxDepth"?: int, "maxCumulativeTtlSeconds"?: int},
    "nowIso": str, "clockSkewSeconds"?: int}``. An option that is present must
    be well formed (``null`` included). NaN, Infinity, a number too large to
    be finite (``1e400``), a lone surrogate (``"\\ud800"``) and JSON nested
    deeper than 128 levels are refused.
    """
    if not isinstance(request_json, (str, bytes, bytearray)):
        return json.dumps(_malformed("request must be JSON text"))
    try:
        req = json.loads(
            request_json,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
        )
    except (ValueError, RecursionError) as e:
        return json.dumps(_malformed(f"request json: {str(e)[:200]}"))
    if json_nesting_exceeds(req):
        return json.dumps(_malformed("request nests too deeply"))
    if _has_lone_surrogate(req):
        return json.dumps(_malformed("request holds a lone surrogate"))
    if not isinstance(req, dict):
        return json.dumps(_malformed("request must be a JSON object"))
    if not isinstance(req.get("chain"), list):
        return json.dumps(_malformed("missing chain array"))
    for key in _REQUEST_OPTIONS:
        if key in req and req[key] is None:
            return json.dumps(_malformed(f"{key} must not be null"))
    verdict = validate_chain(
        chain=req["chain"],
        trusted_roots=req.get("trustedRoots"),
        revoked_indices=req.get("revokedIndices"),
        budget=req.get("budget"),
        now_iso=req.get("nowIso", ""),
        clock_skew_seconds=req.get("clockSkewSeconds", 30),
    )
    return json.dumps(verdict)
