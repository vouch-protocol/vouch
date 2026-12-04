"""
JSON Canonicalization Scheme (JCS) — RFC 8785.

Produces a deterministic, byte-identical canonical form of any JSON value across
languages and runtimes. Required by the Data Integrity `eddsa-jcs-2022`
cryptosuite for Vouch Credentials (Specification §7.1).

This is a vendored minimal implementation. Cross-implementation byte-for-byte
parity against the official RFC 8785 §3.2 test vectors is required for
conformance and is enforced in tests/test_jcs.py.
"""

from __future__ import annotations

import math
import re
from typing import Any, Mapping, Sequence


_ESCAPE_MAP = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}

_LITERAL_NUMBER = re.compile(r"^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$")


def canonicalize(value: Any) -> bytes:
    """Return the canonical JCS UTF-8 byte representation of `value`."""
    return _emit(value).encode("utf-8")


def canonicalize_str(value: Any) -> str:
    """Return the canonical JCS string representation of `value` (no encoding)."""
    return _emit(value)


def _emit(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _emit_number(value)
    if isinstance(value, str):
        return _emit_string(value)
    if isinstance(value, Mapping):
        return _emit_object(value)
    if isinstance(value, (list, tuple)) or (
        isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))
    ):
        return _emit_array(value)
    raise TypeError(f"JCS: unsupported type {type(value).__name__}: {value!r}")


def _emit_number(value: float | int) -> str:
    # JCS forbids NaN and Infinity (RFC 8785 §3.2.2.3).
    if isinstance(value, bool):  # bool is a subclass of int in Python; guard above.
        raise TypeError("JCS: booleans handled by separate branch")
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("JCS: NaN and Infinity are not permitted")
        return _es_number_to_string(value)
    # Integers inside the 64-bit range are written exactly, as the Rust core
    # and the Go sidecar write them. Beyond it they are numbers like any other
    # (the nearest double, in ECMAScript form), as every other language reads them.
    number = int(value)
    if -(2**63) <= number <= 2**64 - 1:
        return str(number)
    try:
        as_double = float(number)
    except OverflowError:
        raise ValueError("JCS: the number is too large to write") from None
    return _es_number_to_string(as_double)


def _es_number_to_string(value: float) -> str:
    """ECMAScript Number::toString (ECMA-262 §6.1.6.1.20), which RFC 8785
    §3.2.2.3 requires for every number.

    Python's repr() gives the same shortest round-trip digits as ECMAScript,
    but lays them out differently (``1e-07``, ``1e+16``); this rebuilds the
    ECMAScript layout from those digits.
    """
    from decimal import Decimal

    if value == 0:
        return "0"  # -0 is written as 0
    if value < 0:
        return "-" + _es_number_to_string(-value)
    # float.__repr__, so a float subclass (numpy.float64) gives the same digits.
    digits_tuple, exponent = Decimal(float.__repr__(value)).as_tuple()[1:]
    digits = "".join(str(d) for d in digits_tuple).rstrip("0") or "0"
    exponent += len("".join(str(d) for d in digits_tuple)) - len(digits)
    k = len(digits)
    n = exponent + k  # value = 0.digits * 10^n
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    sign = "+" if e >= 0 else "-"
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{mantissa}e{sign}{abs(e)}"


def _emit_string(value: str) -> str:
    out = ['"']
    for ch in value:
        cp = ord(ch)
        if cp in _ESCAPE_MAP:
            out.append(_ESCAPE_MAP[cp])
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _emit_object(obj: Mapping[Any, Any]) -> str:
    # Keys must be strings; sort by UTF-16 code units (RFC 8785 §3.2.3).
    items = []
    for k in obj:
        if not isinstance(k, str):
            raise TypeError(f"JCS: object keys must be strings, got {type(k).__name__}")
        items.append(k)
    items.sort(key=_utf16_sort_key)
    parts = []
    for key in items:
        parts.append(_emit_string(key))
        parts.append(":")
        parts.append(_emit(obj[key]))
        parts.append(",")
    if parts:
        parts.pop()  # remove trailing comma
    return "{" + "".join(parts) + "}"


def _emit_array(arr: Sequence[Any]) -> str:
    parts = []
    for item in arr:
        parts.append(_emit(item))
        parts.append(",")
    if parts:
        parts.pop()
    return "[" + "".join(parts) + "]"


def _utf16_sort_key(s: str) -> tuple[int, ...]:
    # RFC 8785 §3.2.3: object keys ordered by UTF-16 code-unit lexicographic order.
    # Encode to UTF-16-BE and read as 16-bit code units.
    encoded = s.encode("utf-16-be")
    return tuple((encoded[i] << 8) | encoded[i + 1] for i in range(0, len(encoded), 2))
