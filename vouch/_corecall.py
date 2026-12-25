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

import array
import decimal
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


def _scalar(value: Any) -> Any:
    """``value`` as a plain JSON scalar, or ``_NOT_SCALAR`` for a container."""
    if value is None or value is True or value is False or isinstance(value, str):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("JCS: NaN and Infinity are not permitted")
        return float(value)
    return _NOT_SCALAR


_NOT_SCALAR = object()
_NO_KEY = object()


def _is_array(value: Any) -> bool:
    # array.array is named because Python 3.9 does not count it as a Sequence.
    return isinstance(value, (list, tuple, array.array)) or (
        isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray, str))
    )


def _plain(value: Any, depth: int = 0) -> Any:
    """``value`` as plain JSON types (dict, list, str, int, float, bool,
    None), or TypeError / ValueError when it has none.

    Any mapping is an object and any sequence other than text is an array, as
    the protocol has always read them. Object keys must be text: a number
    key would otherwise be quietly written as text, and two languages would
    sign different bytes. NaN and Infinity have no JSON form (RFC 8785
    section 3.2.2.3).

    The walk keeps its own stack, so how deep a value nests never depends on
    Python's recursion limit. It visits values in document order, so the
    first problem found is the same one a recursive walk would find.
    """
    holder: list = [None]
    # Each task: (value, depth, container to fill, slot, object key to check).
    stack: list = [(value, depth, holder, 0, _NO_KEY)]
    while stack:
        item, level, parent, slot, key = stack.pop()
        if key is not _NO_KEY and not isinstance(key, str):
            raise TypeError(f"JCS: object keys must be strings, got {type(key).__name__}")
        if level > _MAX_DEPTH:
            raise ValueError("the value is nested too deeply")
        plain = _scalar(item)
        if plain is not _NOT_SCALAR:
            parent[slot] = plain
            continue
        if isinstance(item, Mapping):
            out: dict = {}
            parent[slot] = out
            keys = list(item)
            tasks = []
            for k in keys:
                if isinstance(k, str):
                    out[str(k)] = None
                tasks.append((item[k] if isinstance(k, str) else None, level + 1, out, str(k), k))
            stack.extend(reversed(tasks))
            continue
        if _is_array(item):
            elements = list(item)
            arr: list = [None] * len(elements)
            parent[slot] = arr
            stack.extend(
                (element, level + 1, arr, index, _NO_KEY)
                for index, element in reversed(list(enumerate(elements)))
            )
            continue
        raise TypeError(f"JCS: unsupported type {type(item).__name__}: {item!r}")
    return holder[0]


def _nesting(value: Any) -> int:
    """How many levels of objects and arrays ``value`` nests (a scalar is 0,
    ``[]`` is 1, ``[[1]]`` is 2), with a stack of its own."""
    deepest = 0
    stack = [(value, 1)]
    while stack:
        item, level = stack.pop()
        if isinstance(item, Mapping):
            children = list(item.values())
        elif _is_array(item):
            children = list(item)
        else:
            deepest = max(deepest, level - 1)
            continue
        if not children:
            deepest = max(deepest, level)
        stack.extend((child, level + 1) for child in children)
    return deepest


def _first_wide_int(value: Any, floats: bool = False) -> Any:
    """The first whole number in ``value``, in document order, outside the
    64-bit range; None when there is none.

    With ``floats``, a float that RFC 8785 writes as such a whole number
    counts too, such as ``1e20`` (see :func:`_wide_float`): that text reads
    back as a whole number outside the range.

    Raises:
      ValueError: the value nests deeper than any JSON the core reads (a
        value that holds itself does too).
    """
    stack = [(value, 0)]
    while stack:
        item, level = stack.pop()
        if isinstance(item, bool):
            continue
        if isinstance(item, int):
            if not -(2**63) <= item < 2**64:
                return item
            continue
        if isinstance(item, float):
            if floats and _wide_float(item):
                return item
            continue
        # The same shapes _plain writes as objects and arrays: a deque or a
        # range is an array too.
        is_object = isinstance(item, Mapping)
        if not is_object and not _is_array(item):
            continue
        if level > _MAX_DEPTH:
            # Past what _plain takes (a value that holds itself goes on forever).
            raise ValueError("the value is nested too deeply")
        items = item.values() if is_object else item
        stack.extend((child, level + 1) for child in reversed(list(items)))
    return None


def _wide_float(f: float) -> bool:
    """True when RFC 8785 writes ``f`` as a whole number that is not the
    value ``f`` holds inside the 64-bit range.

    That is a whole float from 2^64 up to 1e21, such as ``1e20``, or the same
    below -2^63: its text reads back as a whole number outside the range. It
    is also a whole float from 2^53 up whose shortest digits are not its
    exact value, such as ``1.2345678901234567e19``: RFC 8785 writes it as
    ``12345678901234567000``, a different whole number inside the range. From
    1e21 up RFC 8785 keeps the exponent, so the text reads back as the double
    it is."""
    if not f.is_integer() or abs(f) >= 1e21:
        return False
    if not -(2.0**63) <= f < 2.0**64:
        return True
    return abs(f) >= 2.0**53 and _float_digits(f) != int(f)


def _float_digits(f: float) -> int:
    """The whole number RFC 8785 writes for the whole float ``f`` below 1e21:
    its shortest digits, as JavaScript and Go write them."""
    return int(decimal.Decimal(repr(f)))


class WholeNumberError(ValueError):
    """A value holds a whole number outside the 64-bit range, which has no
    exact JSON reading. The message is the core's, with the number's first
    digits, so it is not for a log."""


def check_whole_numbers(value: Any, floats: bool = False) -> None:
    """Refuse a value that holds a whole number outside the 64-bit range, the
    way the core refuses it in a signed document.

    A float, such as ``1e20``, is a double, and a record that holds one keeps
    verifying. ``floats`` is for a document about to be signed: there a float
    from 2^64 up to 1e21, or the same below -2^63, is refused too, as
    JavaScript and Go refuse it, because RFC 8785 writes it with every digit,
    and a copy in that form would read back as a whole number outside the
    range. From 1e21 up RFC 8785 keeps the exponent, so ``1e25`` is signed as
    before. A whole float from 2^53 up whose JSON digits are not its exact
    value, such as ``1.2345678901234567e19``, is refused there as well: its
    text reads back as a different whole number. Python tells a float from
    an int, so it can ask for the int.

    Raises:
      WholeNumberError: such a number, with the core's message.
      ValueError: the value nests too deeply.
    """
    wide = _first_wide_int(value, floats)
    if wide is not None:
        if isinstance(wide, float) and -(2.0**63) <= wide < 2.0**64:
            raise WholeNumberError(
                f"the float {wide!r} is written in JSON as {_float_digits(wide)}, "
                "which is not its exact value: write it as an int or as text"
            )
        if isinstance(wide, float):
            # The shortest digits of the double, as JavaScript and Go write
            # them: 2.0**64 is 18446744073709552000.
            literal = format(decimal.Decimal(repr(wide)), "f")[:40]
        else:
            # The first 40 characters, as the core shows them. A number of
            # thousands of digits is cut down first: Python may refuse to
            # write it.
            size = abs(wide)
            extra = max(0, int(size.bit_length() * 0.30102) - 50)
            literal = f"{'-' if wide < 0 else ''}{size // 10**extra}"[:40]
        raise WholeNumberError(
            f"the whole number {literal} is outside the 64-bit range, so it has no exact JSON reading"
        )


def wide_numbers_as_zero(value: Any) -> Any:
    """``value`` with each whole number outside the 64-bit range written as
    0, so the core can be shown it; ``value`` itself when it holds none.

    Only for a rule that reads no number, such as the DID document rules
    (which key a document gives a DID): a number there is still a number, so
    the answer is the same. Never for a document whose signature is checked.

    Raises:
      ValueError: the value nests too deeply.
    """
    if _first_wide_int(value) is None:
        return value

    def copy(item: Any) -> Any:
        if isinstance(item, bool):
            return item
        if isinstance(item, int):
            return item if -(2**63) <= item < 2**64 else 0
        if isinstance(item, Mapping):
            return {k: copy(v) for k, v in item.items()}
        if _is_array(item):
            return [copy(v) for v in item]
        return item

    try:
        return copy(value)
    except RecursionError:
        raise ValueError("the value is nested too deeply") from None


def readable(value: Any, max_depth: int = _MAX_DEPTH) -> bool:
    """True when the core reads ``value`` exactly as it is: it has a JSON
    form (no NaN, infinity, lone surrogate or key that is not text), every
    integer fits 64 bits, and it nests at most ``max_depth`` levels."""
    try:
        json_text(value).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return False
    return _nesting(value) <= max_depth and _first_wide_int(value) is None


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
    return _dump(_plain(value, -wrapper))


def _dump(plain: Any) -> str:
    """Plain JSON types as compact JSON text."""
    return json.dumps(plain, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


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
    return _canonical(_plain(value))


def exact_canonical_text(value: Any, floats: bool = False) -> str:
    """:func:`canonical_text` for a value whose hash or signature is kept: a
    whole number outside the 64-bit range is refused, as the core refuses it
    in a signed document.

    ``floats`` is for a value about to be signed or committed to: a float
    whose JSON text reads back as a different whole number is refused too
    (see :func:`check_whole_numbers`).

    Raises:
      TypeError / ValueError: the value has no JSON form, or holds such a
        number.
    """
    plain = _plain(value)
    check_whole_numbers(plain, floats)
    return _canonical(plain)


def _canonical(plain: Any) -> str:
    try:
        return _core.canonicalize(_dump(plain))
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
    "WholeNumberError",
    "check_whole_numbers",
    "exact_canonical_text",
    "json_text",
    "message",
    "robotics",
]
