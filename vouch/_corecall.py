"""
The bridge to the Rust protocol core (the ``vouch._core`` extension).

Vouch Protocol's rules are written once, in Rust (``core/vouch-core``), and
every SDK runs that same code: TypeScript through WebAssembly, Go and the
native SDKs through the C ABI, and Python through ``vouch._core``, a PyO3
extension module shipped inside the ``vouch-protocol`` wheel.

Every call is JSON text in and JSON text out. This module turns Python
values into that JSON text (refusing values that have no JSON form the other
languages can read), parses the answers, and turns the core's errors into
plain messages. Python keeps the host's jobs: fetching DID documents and
status lists, replay stores, keys held in the process, and the Python API.
"""

from __future__ import annotations

import json
import math
from typing import Any, Mapping, Sequence

from vouch import _core

CoreError = _core.CoreError

# The kind the core puts in front of some messages (vouch_core::error). The
# Python API reports the message without it.
_KIND_PREFIXES = (
    "json error: ",
    "invalid did: ",
    "crypto error: ",
    "invalid multikey: ",
    "unknown multicodec prefix: ",
    "threshold signing error: ",
)


def message(error: BaseException) -> str:
    """The core's message for a refused request, without the error kind."""
    text = str(error)
    for prefix in _KIND_PREFIXES:
        if text.startswith(prefix):
            return text[len(prefix) :]
    return text


# The deepest nesting json_text writes: canonicalize reads up to 512 levels.
# The rule entries read a request only 128 levels deep (the root of trust
# entry reads 512); a deeper value there is refused by the core, or handed
# over as a readable view (json_view).
_MAX_DEPTH = 500

# The level a request adds around the values it carries: a value that may
# nest 500 levels (a document, a credential) still goes over as a member of
# its request. The core reads 512.
_REQUEST_LEVELS = 1

# How deep a value handed to a rule entry may nest inside its request.
_RULE_DEPTH = 100
# How deep json_view's null copy keeps values.
_VIEW_DEPTH = 64


def _plain(value: Any, depth: int = 0) -> Any:
    """``value`` as plain JSON types (dict, list, str, int, float, bool,
    None), or TypeError / ValueError when it has none.

    Any mapping is an object and any sequence other than text is an array, as
    the protocol has always read them. Object keys must be text: a number
    key would otherwise be quietly written as text, and two languages would
    sign different bytes. NaN and Infinity have no JSON form (RFC 8785
    section 3.2.2.3).
    """
    if depth > _MAX_DEPTH:
        raise ValueError("the value is nested too deeply")
    if value is None or value is True or value is False or isinstance(value, str):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("JCS: NaN and Infinity are not permitted")
        return float(value)
    if isinstance(value, Mapping):
        out = {}
        for key in value:
            if not isinstance(key, str):
                raise TypeError(f"JCS: object keys must be strings, got {type(key).__name__}")
            out[str(key)] = _plain(value[key], depth + 1)
        return out
    if isinstance(value, (list, tuple)) or (
        isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray))
    ):
        return [_plain(item, depth + 1) for item in value]
    raise TypeError(f"JCS: unsupported type {type(value).__name__}: {value!r}")


def _nesting(value: Any, depth: int = 1) -> int:
    if isinstance(value, Mapping):
        return max([_nesting(v, depth + 1) for v in value.values()] or [depth])
    if isinstance(value, (list, tuple)):
        return max([_nesting(v, depth + 1) for v in value] or [depth])
    return depth - 1


def _wide_int(value: Any) -> bool:
    """True when an integer the core reads only as a float, or not at all,
    sits anywhere in ``value``."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return not -(2**63) <= value < 2**64
    if isinstance(value, Mapping):
        return any(_wide_int(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_wide_int(v) for v in value)
    return False


def readable(value: Any, max_depth: int = _MAX_DEPTH) -> bool:
    """True when the core reads ``value`` exactly as it is: it has a JSON
    form (no NaN, infinity, lone surrogate or key that is not text), every
    integer fits 64 bits, and it nests at most ``max_depth`` levels."""
    try:
        json_text(value).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return False
    return _nesting(value) <= max_depth and not _wide_int(value)


def json_view(value: Any) -> Any:
    """``value`` when a rule entry can read it, else a copy with every value
    that has no JSON form (NaN, an infinity, a lone surrogate, a number out of
    range, a key that is not text) and every level past the first 64 as None.

    Only for rules that read fields and check no signature (a seal time, a
    proof's suites, a document's key listing). A rule that checks a signature
    gets the original, or is told the value is unreadable: a copy is never
    verified, since a signed null could otherwise stand for any value the
    copy turns into null.
    """
    if readable(value, _RULE_DEPTH):
        return value

    def clean(v: Any, depth: int) -> Any:
        if depth > _VIEW_DEPTH:
            return None
        if isinstance(v, Mapping):
            return {k: clean(x, depth + 1) for k, x in v.items() if isinstance(k, str) and _utf8(k)}
        if isinstance(v, (list, tuple)):
            return [clean(x, depth + 1) for x in v]
        if isinstance(v, str):
            return v if _utf8(v) else None
        if v is None or v is True or v is False:
            return v
        if isinstance(v, int):
            return v if -(2**63) <= v < 2**64 else None
        if isinstance(v, float):
            return v if math.isfinite(v) else None
        return None

    return clean(value, 1)


def _utf8(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeError:
        return False
    return True


def json_text(value: Any, wrapper: int = 0) -> str:
    """``value`` as JSON text for the core. ``wrapper`` is how many levels
    of it are a request around the values it carries, on top of the 500
    levels a value may nest.

    Raises:
      TypeError: a value or object key has no JSON form.
      ValueError: a number is NaN or infinite, or the value nests too deeply.
    """
    return json.dumps(
        _plain(value, -wrapper), ensure_ascii=False, allow_nan=False, separators=(",", ":")
    )


def _request_text(request: Any) -> str:
    return json_text(request, _REQUEST_LEVELS)


def call(name: str, request: Any) -> Any:
    """Run the core's JSON entry point ``name`` on ``request`` and return
    its parsed answer.

    Raises:
      CoreError: the core refused the request (a ValueError).
      TypeError / ValueError: the request has no JSON form.
    """
    return json.loads(_core.call(name, _request_text(request)))


def call_secret(name: str, request: Any) -> Any:
    """:func:`call` for an entry whose request may hold a secret (a seed, a
    secret key, recovery shares): ``proof_rules``, ``recovery_rules`` and
    ``reasoning_rules``. The core wipes its copy of the request text."""
    return json.loads(_core.call_secret(name, _request_text(request)))


def call_text(name: str, request_text: str) -> Any:
    """:func:`call` with a request that is already JSON text."""
    return json.loads(_core.call(name, request_text))


def robotics(name: str, request: Any, limits: Any = None) -> Any:
    """Run the core's robotics facade ``name`` on ``request`` and return its
    parsed answer.

    The request holds the facade's arguments in camelCase: bytes (seeds,
    keys, frames) as standard base64 text, JSON arguments as JSON values,
    and an optional ``now`` (a protocol time; the host clock otherwise).

    ``limits`` sets the largest input of the log and history facades (the
    log checks, the fork check and their segment entry points): a
    :class:`vouch.policy.Policy`, its ``robotics`` section, or None for the
    default of 64 MiB and 1,000,000 items.

    Raises:
      CoreError: the core refused the request (a ValueError), including
        limits above the hard ceiling of 1 GiB and 50,000,000 items.
      TypeError / ValueError: the request has no JSON form.
    """
    if limits is None:
        return json.loads(_core.robotics(name, _request_text(request)))
    section = getattr(limits, "robotics", limits)
    max_bytes = getattr(section, "max_input_bytes", None)
    max_items = getattr(section, "max_items", None)
    if not isinstance(max_bytes, int) or not isinstance(max_items, int):
        raise TypeError("limits must be a Policy or its robotics section")
    if max_bytes < 0 or max_items < 0:
        raise ValueError("limits must not be negative")
    return json.loads(_core.robotics(name, _request_text(request), max_bytes, max_items))


def canonical_text(value: Any) -> str:
    """The RFC 8785 canonical form of ``value``, as text."""
    try:
        return _core.canonicalize(json_text(value))
    except CoreError as e:
        # The only JSON the core cannot read back from Python is a number
        # beyond the range of a double.
        raise ValueError(f"JCS: {message(e)}") from None


__all__ = [
    "CoreError",
    "call",
    "call_secret",
    "call_text",
    "canonical_text",
    "json_text",
    "message",
    "robotics",
]
