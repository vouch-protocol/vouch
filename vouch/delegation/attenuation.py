"""v1.7 capability attenuation: the non-expansion rule over the six delegation
dimensions, verifier cost budgets, and chain-cascade revocation
(Specification 9.3-9.6).

The rules run in the Rust core (``core/vouch-core/src/attenuation.rs``), the
same code every Vouch Protocol SDK uses; this module hands them Python
values. The shared vectors in ``test-vectors/delegation-attenuation`` are the
contract.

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
* A policy may only get stricter: a key starting with "max" may be lowered, a
  key starting with "min" may be raised, any other value must be restated
  unchanged. Under the parent's ``maxSpend`` an action (a view whose
  ``subject`` names nobody: its intent names no delegatee) states its
  ``intent.amount``, a number from zero up to the cap. A grant states none and
  hands the cap on.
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
from typing import Any, Dict, Iterable, List, Optional, Tuple

from vouch._corecall import CoreError, call
from vouch._renamed import renamed

_DIMENSIONS = ("action", "target", "resource", "time", "rate", "policy")

#: Largest integer every language represents exactly (2^53 - 1).
MAX_SAFE_INTEGER = 9_007_199_254_740_991

#: Deepest JSON nesting a delegation chain may use (the Rust parser's limit).
MAX_JSON_NESTING = 128

#: Largest encoded chain (compact JSON, UTF-8) a verifier will look at.
MAX_CHAIN_BYTES = 1024 * 1024


def _rule(rule: str, **arguments: Any) -> Any:
    """One capability rule, run in the Rust core."""
    return call("attenuation_rules", dict(arguments, fn=rule))["ok"]


# ---------------------------------------------------------------------------
# Small value checks (also used by the reasoning profile's caveats)
# ---------------------------------------------------------------------------


def _is_number(v: Any) -> bool:
    """A JSON number: int or finite float, never bool."""
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return True
    return isinstance(v, float) and math.isfinite(v)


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
    chain has more links, ``"size"`` when its JCS encoding is larger than
    ``max_bytes`` (1 MiB by default). There is no default depth limit. Run it
    before checking any signature.

    Raises:
        ValueError: The chain is not plain JSON or nests deeper than 128 levels
            (the caller reports it as malformed).
    """
    if max_depth is not None and isinstance(chain, list) and len(chain) > max_depth:
        return "depth"
    if encoded_size(chain) > max_bytes:
        return "size"
    return None


# ---------------------------------------------------------------------------
# Dimension rules (in the core)
# ---------------------------------------------------------------------------


def resource_is_unsafe(resource: str) -> bool:
    """True when a resource could escape its parent once a server normalises it.

    Refused: a backslash, ``%2F`` or ``%5C`` in any case, an ASCII control
    character, or a ``.`` / ``..`` segment (with ``%2e`` read as ``.``) in the
    part before the first ``?`` or ``#``.
    """
    return bool(_rule("resourceIsUnsafe", resource=resource))


def resource_within(child: str, parent: str) -> bool:
    """True when ``child`` equals ``parent`` or extends it at a ``/`` boundary
    (trailing slashes ignored) and ``child`` is not an unsafe resource."""
    return bool(_rule("resourceWithin", child=child, parent=parent))


def parse_duration_seconds(s: Any) -> int:
    """Seconds in an ISO-8601 duration ``P[nM][nD][T[nH][nM][nS]]``.

    Digits are ASCII only, every field and the total are at most 2^53 - 1, and
    at least one field is present. A month in the date part is 30 days.

    Raises:
        ValueError: The value does not follow that grammar or is too large.
    """
    if not isinstance(s, str):
        raise ValueError("a duration is a string")
    answer = call("attenuation_rules", {"fn": "parseDurationSeconds", "value": s})
    if "error" in answer:
        raise ValueError(answer["error"])
    return int(answer["ok"])


def rate_within(child_limit: int, child_window: int, parent_limit: int, parent_window: int) -> bool:
    """True when a child rate can never allow more events than its parent.

    The parent allows ``parent_limit`` events in any ``parent_window`` seconds.
    A child window as long as the parent's (or longer) can spend its whole
    limit in one burst, so it needs ``child_limit <= parent_limit``. A shorter
    child window repeats ``ceil(parent_window / child_window)`` times inside
    one parent window, so it needs ``child_limit * ceil(...) <= parent_limit``.
    For example, under 10 per hour: 240 per day is refused (240 at once),
    1 per minute is refused (60 in an hour), 2 per 12 minutes is allowed (10 in
    an hour). Exact integers, no rounding, no overflow; a negative limit or a
    window that is not positive is refused.
    """
    return bool(
        _rule(
            "rateWithin",
            childLimit=child_limit,
            childWindow=child_window,
            parentLimit=parent_limit,
            parentWindow=parent_window,
        )
    )


def _dimension_rule(rule: str, fallback: str, **arguments: Any) -> Optional[str]:
    """A rule that answers with a dimension name (or None). A value with no
    JSON form, or one nested too deeply for the core to read, cannot be shown
    to be inside anything: it is reported as ``fallback`` (default-deny)."""
    try:
        return _rule(rule, **arguments)
    except (CoreError, TypeError, ValueError, RecursionError):
        return fallback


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
    if "policy" in link and json_nesting_exceeds(link["policy"], MAX_JSON_NESTING):
        return "policy"
    return _dimension_rule("malformedDimension", "policy", link=link)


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
    return _rule("capabilityView", credential=credential, includeTime=include_time)


def effective_capability(
    credential: Dict[str, Any], *, include_time: bool = True
) -> Dict[str, Any]:
    """A grant's effective capability: its own view with every dimension it
    omits inherited from the grants in its embedded delegation chain."""
    return _rule("effectiveCapability", credential=credential, includeTime=include_time)


def non_expansion(parent: dict, child: dict) -> Optional[str]:
    """Return the offending dimension name if ``child`` broadens ``parent``,
    else None.

    A malformed dimension on either side (:func:`malformed_dimension`) is
    reported as that dimension: a child cannot erase a bound with ``null``, and
    nothing can be shown to sit inside a malformed parent bound. Action and
    target sets must be subsets, a resource must sit inside its parent's,
    the validity window inside the parent's (to the nanosecond), the rate
    never a burst the parent forbids, the policy equal or stricter, and,
    under the parent's ``maxSpend``, an action's ``intent.amount`` stated and
    within the cap. An action is a view whose ``subject`` is present and names
    nobody, as :func:`capability_view` writes it for a credential with no
    delegatee; a view with no ``subject`` key is compared on its dimensions
    only.
    """
    dim = malformed_dimension(child)
    if dim is not None:
        return dim
    dim = malformed_dimension(parent)
    if dim is not None:
        return dim
    return _dimension_rule("nonExpansion", "policy", parent=parent, child=child)


def inherit(parent_effective: dict, child: dict) -> dict:
    """The child's effective capability: any dimension it omits is inherited
    unchanged from its parent's effective capability (Specification 9.2).
    `amount` is per action and is never inherited."""
    return _rule("inherit", parentEffective=parent_effective, child=child)


def first_broader_step(views: List[dict]) -> Optional[str]:
    """Walk root -> leaf comparing each step against its parent's EFFECTIVE
    capability (inherited dimensions included). Returns the first offending
    dimension, or None. A malformed dimension on the root is reported too."""
    if not views:
        return None
    for view in views:
        dim = malformed_dimension(view)
        if dim is not None and view is views[0]:
            return dim
    return _dimension_rule("firstBroaderStep", "policy", views=list(views))


# ---------------------------------------------------------------------------
# Full chain validation
# ---------------------------------------------------------------------------


def _malformed(detail: str) -> Dict[str, Any]:
    return {"valid": False, "code": "malformed_delegation", "detail": detail}


@renamed(trusted_roots="trusted_root")
def validate_chain(
    chain: List[dict],
    trusted_root: Optional[List[str]] = None,
    revoked_indices: Optional[List[int]] = None,
    budget: Optional[Dict[str, Any]] = None,
    now_iso: str = "",
    clock_skew_seconds: int = 30,
) -> Dict[str, Any]:
    """Validate a delegation chain (root -> leaf) under the v1.7 rules and
    return a verdict dict identical in shape to the core JSON boundary.

    In order: the options are checked, the chain must not be empty, the
    budget (depth, then 1 MiB of JCS) is applied, every link must name an
    issuer and a subject, the root must be trusted, no link may be revoked,
    each step must stay inside its parent's effective capability, the
    effective validity window must hold ``now_iso`` (with the clock skew),
    and the cumulative TTL must fit the budget.

    Args:
        chain: The links, root first.
        trusted_root: None skips the root check (the caller anchors trust
            elsewhere). A list names the trusted roots; an empty list trusts
            nobody.
        revoked_indices: Link indexes the caller resolved as revoked.
        budget: Optional ``maxDepth`` and ``maxCumulativeTtlSeconds`` limits.
            There is no default depth limit.
        now_iso: The evaluation time (a protocol time).
        clock_skew_seconds: 0 to 120 seconds.
    """
    request: Dict[str, Any] = {"chain": chain, "nowIso": now_iso}
    if trusted_root is not None:
        request["trustedRoot"] = trusted_root
    if revoked_indices is not None:
        request["revokedIndices"] = revoked_indices
    if budget is not None:
        request["budget"] = budget
    request["clockSkewSeconds"] = clock_skew_seconds
    try:
        text = json.dumps(request, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as e:
        return _malformed(f"request json: {str(e)[:200]}")
    return json.loads(validate_chain_json(text))


def validate_chain_json(request_json: str) -> str:
    """JSON boundary matching the core: request in, verdict JSON out. Infallible.

    Request: ``{"chain": [...], "trustedRoot"?: [str], "revokedIndices"?: [int],
    "budget"?: {"maxDepth"?: int, "maxCumulativeTtlSeconds"?: int},
    "nowIso": str, "clockSkewSeconds"?: int}``. An option that is present must
    be well formed (``null`` included). NaN, Infinity, a number too large to
    be finite (``1e400``), a lone surrogate (``"\\ud800"``) and JSON nested
    deeper than 128 levels are refused.
    """
    from vouch import _core

    if isinstance(request_json, (bytes, bytearray)):
        try:
            request_json = bytes(request_json).decode("utf-8")
        except UnicodeDecodeError:
            return json.dumps(_malformed("request json: the text is not UTF-8"))
    if not isinstance(request_json, str):
        return json.dumps(_malformed("request must be JSON text"))
    try:
        return _core.validate_delegation_chain(request_json)
    except UnicodeError:
        return json.dumps(_malformed("request holds a lone surrogate"))
