"""
``exp``, ``log``, ``pow``, ``sin``, ``cos``, ``acos``, ``sinh`` and ``cosh``
that give the same bits on every machine.

``math.exp``, ``math.log``, ``x ** y``, ``math.sin`` and the rest call the
system's C library, and each system may get the last digit of a double wrong
now and then (Windows' C library can be several steps off). When such a
value meets a threshold, one machine can say yes and another no.

So these work each answer out with 80 digits or more in :mod:`decimal` and
round it once to the nearest double. That is the nearest double to the true
value.
The Rust core's ``steady_math`` works with about 32 digits and gives the same
bits, except in rare cases where the true value is almost exactly halfway
between two doubles. There the core can be one step off, as for
``pow(0.9999999999999999, -1)``.

:func:`total` adds numbers one after another, as the core does. Python's own
``sum`` adds floats another way from 3.12 on, so its answer depends on the
Python version.
"""

from __future__ import annotations

import functools
import math
import struct
from decimal import ROUND_HALF_EVEN, Context, Decimal, localcontext
from fractions import Fraction
from typing import Callable, Dict, Iterable, Optional, Tuple, TypeVar

# Room for the smallest and the largest double, and nothing trapped: an
# answer too small for a double comes out as 0, as C's would.
_CONTEXT = Context(prec=80, Emax=999_999, Emin=-999_999, traps=[])


def total(values: Iterable[float]) -> float:
    """The sum of ``values``, each added in turn in the order given."""
    result: float = 0
    for value in values:
        result += value
    return result


def exact_total(values: Iterable[float]) -> float:
    """The true sum of ``values``, rounded once, whatever their order. Only for
    a sum the Rust core does not make too: the core adds in turn, as ``total``.

    Whole numbers, or no numbers at all, add up to a whole number, as with
    ``sum``: so a count written out as JSON reads ``0`` and not ``0.0``."""
    items = list(values)
    if all(isinstance(v, int) for v in items):
        return sum(items)
    return math.fsum(items)


def _round_once(value: Decimal) -> float:
    # float() of a Decimal reads its digits as a double, rounded once.
    return float(value)


def exp(x: float) -> float:
    """``math.exp(x)``, rounded to the nearest double."""
    x = float(x)
    if math.isnan(x) or math.isinf(x):
        return math.exp(x)
    # e^709.79 is above the largest double; e^-745.2 is below half the
    # smallest one, so it rounds to 0.
    if x > 709.79:
        raise OverflowError("math range error")
    if x < -745.2:
        return 0.0
    result = _round_once(_CONTEXT.exp(Decimal(x)))
    if math.isinf(result):
        raise OverflowError("math range error")
    return result


def log(x: float) -> float:
    """``math.log(x)`` (the natural log), rounded to the nearest double."""
    x = float(x)
    if math.isnan(x) or math.isinf(x) or x <= 0.0:
        return math.log(x)
    return _round_once(_CONTEXT.ln(Decimal(x)))


def _odd_and_power(x: float) -> Tuple[int, int]:
    """``x`` (above zero and finite) as an odd whole number times 2 to a
    power."""
    n, d = x.as_integer_ratio()
    e = 0
    while n % 2 == 0:
        n //= 2
        e += 1
    return n, e - (d.bit_length() - 1)


def _exact_pow(x: float, y: float) -> Optional[Fraction]:
    """``x`` to the power ``y`` exactly, when it is a whole number below 2^64
    times a power of two. ``x`` above zero and finite, ``y`` finite and not 0.

    A power can land exactly halfway between two doubles (94906267 squared
    is one), and then only the exact value says which way to round: ties go
    to the even one. With ``x = m 2^e`` (``m`` odd) and ``y = n / 2^k``
    (``n`` odd), ``x^y`` is such a number only when ``m`` is a perfect
    ``2^k``-th power ``r^(2^k)``, and then it is ``r^n 2^(e y)``. The Rust
    core's ``exact_pow`` makes the same choice."""
    m, e = _odd_and_power(x)
    ny, py = _odd_and_power(abs(y))
    if y < 0.0 and m != 1:
        return None
    r, shift = m, e
    if py < 0:
        if -py > 6 and r != 1:
            return None
        for _ in range(min(-py, 64)):
            if r != 1:
                root = math.isqrt(r)
                if root * root != r:
                    return None
                r = root
            if shift % 2:
                return None
            shift //= 2
    elif py > 64:
        return None
    whole = ny << py if py > 0 else ny
    if r != 1 and whole > 64:
        return None
    odd = r**whole
    if odd >= 2**64:
        return None
    power = shift * whole * (-1 if y < 0.0 else 1)
    if not -1300 <= power <= 1300:
        return None
    return Fraction(odd) * Fraction(2) ** power


def pow(x: float, y: float) -> float:  # noqa: A001 - mirrors math.pow
    """``math.pow(x, y)``, rounded to the nearest double.

    The special cases (a power of 0, a base of 1, 0, infinity or not a
    number) are exact already and are left to ``math.pow``. A negative base
    to a whole power is worked out from its size.
    """
    x, y = float(x), float(y)
    if y == 0.0 or x == 1.0 or x <= 0.0 or not math.isfinite(x) or not math.isfinite(y):
        if x < 0.0 and math.isfinite(x) and math.isfinite(y) and y == math.trunc(y):
            magnitude = pow(-x, y)
            return -magnitude if y % 2.0 != 0.0 else magnitude
        return math.pow(x, y)
    exact = _exact_pow(x, y)
    if exact is not None:
        # float() of a fraction rounds once, ties to even.
        try:
            return float(exact)
        except OverflowError:
            raise OverflowError("Numerical result out of range") from None
    # Far outside a double's range the answer is 0 or too large; the guess
    # (from the system's log) is used only well away from either edge.
    guess = math.log(x) * y
    if guess < -800.0:
        return 0.0
    if guess > 760.0:
        raise OverflowError("Numerical result out of range")
    result = _round_once(_CONTEXT.power(Decimal(x), Decimal(y)))
    if math.isinf(result):
        raise OverflowError("Numerical result out of range")
    return result


# ---------------------------------------------------------------------------
# sin, cos, acos, sinh and cosh. Decimal has none, so they are written out:
# pi from whole numbers, then a short series, all at 100 digits or more.
# ---------------------------------------------------------------------------

_SERIES = Context(prec=100, Emax=999_999, Emin=-999_999, traps=[])
_PI_DIGITS: Dict[int, Decimal] = {}

_F = TypeVar("_F", bound=Callable[..., float])


def _own_context(fn: _F) -> _F:
    """Run ``fn`` with this module's own 100-digit decimal context, so plain
    ``*``, ``/`` and ``-`` on decimals inside it never use the caller's
    context (whose precision a program may have set to anything)."""

    @functools.wraps(fn)
    def wrapper(*args: float) -> float:
        with localcontext(_SERIES):
            return fn(*args)

    return wrapper  # type: ignore[return-value]


def _atan_inverse(n: int, unity: int) -> int:
    """``atan(1/n) * unity``, in whole numbers."""
    total = term = unity // n
    square, k, sign = n * n, 1, -1
    while term:
        term //= square
        total += sign * (term // (2 * k + 1))
        sign, k = -sign, k + 1
    return total


def _pi(digits: int) -> Decimal:
    """pi to ``digits`` digits, from Machin's formula in whole numbers."""
    # list() takes the keys in one step: another thread may add one meanwhile.
    have = max((d for d in list(_PI_DIGITS) if d >= digits), default=None)
    if have is None:
        guard = digits + 20
        unity = 10**guard
        whole = 4 * (4 * _atan_inverse(5, unity) - _atan_inverse(239, unity))
        have = digits + 10
        ctx = Context(prec=have, Emax=999_999, Emin=-999_999, traps=[])
        _PI_DIGITS[have] = ctx.divide(Decimal(whole), Decimal(unity))
    return Context(prec=digits, traps=[]).plus(_PI_DIGITS[have])


def _reduce(x: Decimal) -> Tuple[int, Decimal]:
    """``x = (4j + q) pi/2 + r``, with ``q`` from 0 to 3 and ``|r|`` at most
    about pi/4. A double can sit within about 2^-62 of a multiple of pi/2,
    so pi carries 130 digits past the size of ``x``."""
    digits = max(0, x.adjusted()) + 130
    ctx = Context(prec=digits, Emax=999_999, Emin=-999_999, traps=[])
    half_pi = ctx.divide(_pi(digits + 10), Decimal(2))
    k = ctx.divide(x, half_pi).to_integral_value(rounding=ROUND_HALF_EVEN)
    return int(k) % 4, ctx.subtract(x, ctx.multiply(k, half_pi))


def _sum_series(first: Decimal, ratio) -> Decimal:  # type: ignore[no-untyped-def]
    """``first`` plus each next term, ``ratio(term, n)``, until they stop
    counting at 100 digits."""
    ctx = _SERIES
    total = term = first
    n = 1
    while True:
        term = ratio(term, n)
        if term == 0 or abs(term) < abs(total) * Decimal("1e-110"):
            return total
        total = ctx.add(total, term)
        n += 1


def _sin_small(r: Decimal) -> Decimal:
    z = _SERIES.multiply(r, r)
    return _sum_series(r, lambda t, n: _SERIES.divide(-t * z, (2 * n) * (2 * n + 1)))


def _cos_small(r: Decimal) -> Decimal:
    z = _SERIES.multiply(r, r)
    return _sum_series(Decimal(1), lambda t, n: _SERIES.divide(-t * z, (2 * n - 1) * (2 * n)))


def _sin_cos(x: float, sine: bool) -> Decimal:
    """sin ``x`` or cos ``x`` to 100 digits. ``x`` must be finite."""
    a = Decimal(abs(x))
    if a <= Decimal(math.pi / 4):
        q, r = 0, a
    else:
        q, r = _reduce(a)
    if sine:
        value = (_sin_small, _cos_small, _sin_small, _cos_small)[q](r)
        flip = q >= 2
    else:
        value = (_cos_small, _sin_small, _cos_small, _sin_small)[q](r)
        flip = q in (1, 2)
    if sine and math.copysign(1.0, x) < 0:
        flip = not flip
    return -value if flip else value


@_own_context
def sin(x: float) -> float:
    """``math.sin(x)``, rounded to the nearest double."""
    x = float(x)
    if not math.isfinite(x) or x == 0.0:
        return math.sin(x)  # not a number, an error, or 0 with its sign
    return _round_once(_sin_cos(x, True))


@_own_context
def cos(x: float) -> float:
    """``math.cos(x)``, rounded to the nearest double."""
    x = float(x)
    if not math.isfinite(x):
        return math.cos(x)
    return _round_once(_sin_cos(x, False))


def _asin_small(s: Decimal) -> Decimal:
    """asin ``s`` for ``|s|`` at most 1/2."""
    z = _SERIES.multiply(s, s)
    return _sum_series(
        s,
        lambda t, n: _SERIES.divide(t * z * (2 * n - 1) * (2 * n - 1), (2 * n) * (2 * n + 1)),
    )


@_own_context
def acos(x: float) -> float:
    """``math.acos(x)``, rounded to the nearest double."""
    x = float(x)
    if math.isnan(x) or not -1.0 <= x <= 1.0:
        return math.acos(x)
    ctx = _SERIES
    d = Decimal(x)
    if abs(x) <= 0.5:
        value = ctx.subtract(ctx.divide(_pi(110), 2), _asin_small(d))
    elif x > 0.0:
        value = 2 * _asin_small(ctx.sqrt((1 - d) / 2))
    else:
        value = ctx.subtract(_pi(110), 2 * _asin_small(ctx.sqrt((1 + d) / 2)))
    return _round_once(ctx.plus(value))


def _sinh_cosh(x: float, plus: bool) -> Decimal:
    ctx = _SERIES
    d = Decimal(x)
    if not plus and abs(x) < 1.0:
        # (e^x - e^-x)/2 would cancel near 0: the series instead.
        z = ctx.multiply(d, d)
        return _sum_series(d, lambda t, n: ctx.divide(t * z, (2 * n) * (2 * n + 1)))
    up, down = ctx.exp(d), ctx.exp(-d)
    return ctx.divide(ctx.add(up, down) if plus else ctx.subtract(up, down), 2)


@_own_context
def sinh(x: float) -> float:
    """``math.sinh(x)``, rounded to the nearest double."""
    x = float(x)
    if not math.isfinite(x) or x == 0.0:
        return math.sinh(x)
    if abs(x) > 711.0:
        raise OverflowError("math range error")
    result = _round_once(_sinh_cosh(x, False))
    if math.isinf(result):
        raise OverflowError("math range error")
    return result


@_own_context
def cosh(x: float) -> float:
    """``math.cosh(x)``, rounded to the nearest double."""
    x = float(x)
    if not math.isfinite(x):
        return math.cosh(x)
    if abs(x) > 711.0:
        raise OverflowError("math range error")
    result = _round_once(_sinh_cosh(x, True))
    if math.isinf(result):
        raise OverflowError("math range error")
    return result


# ---------------------------------------------------------------------------
# The same for 32-bit floats (the sound mark works in them): worked out the
# same way and rounded once to the nearest 32-bit float, never through a
# double first, which could round twice.
# ---------------------------------------------------------------------------


# Enough digits to hold any whole number below 2^64 times 2^-1300 exactly.
_EXACT = Context(prec=1400, Emax=999_999, Emin=-999_999, traps=[])


def _f32(x: float) -> float:
    """``x``, a double, rounded to the nearest 32-bit float (ties to even)."""
    return struct.unpack("<f", struct.pack("<f", x))[0]


def _next_f32(f: float, up: bool) -> float:
    """The 32-bit float next to ``f``, toward plus infinity when ``up``."""
    if f == 0.0:
        tiny = struct.unpack("<f", struct.pack("<I", 1))[0]
        return tiny if up else -tiny
    bits = struct.unpack("<I", struct.pack("<f", f))[0]
    bits += 1 if up == (f > 0.0) else -1
    return struct.unpack("<f", struct.pack("<I", bits))[0]


def _round_f32(value: Decimal) -> float:
    """``value`` rounded once to the nearest 32-bit float."""
    near = float(value)
    if abs(near) >= 2.0**128 - 2.0**103:
        return math.copysign(math.inf, near)
    f = _f32(near)
    if f == near or Decimal(near) == value:
        return f
    other = _next_f32(f, near > f)
    if (f + other) / 2 != near:
        return f
    # ``near`` is exactly halfway: the true value decides the side.
    return other if (value > Decimal(near)) == (near > f) else f


def _check_f32(x: float) -> float:
    x = float(x)
    if math.isfinite(x) and _f32(x) != x:
        raise ValueError("not a 32-bit float")
    return x


@_own_context
def sin_f32(x: float) -> float:
    """sin of a 32-bit float, rounded once to the nearest 32-bit float."""
    x = _check_f32(x)
    if not math.isfinite(x):
        return math.nan
    if x == 0.0:
        return x  # 0 with its sign
    return _round_f32(_sin_cos(x, True))


@_own_context
def cos_f32(x: float) -> float:
    """cos of a 32-bit float, rounded once to the nearest 32-bit float."""
    x = _check_f32(x)
    if not math.isfinite(x):
        return math.nan
    return _round_f32(_sin_cos(x, False))


@_own_context
def pow_f32(x: float, y: float) -> float:
    """``x`` to the power ``y`` for 32-bit floats, rounded once to the
    nearest 32-bit float, with C99's special cases (``powf``)."""
    x, y = _check_f32(x), _check_f32(y)
    if not (0.0 < x < math.inf and x != 1.0 and math.isfinite(y) and y != 0.0):
        if x < 0.0 and math.isfinite(x) and math.isfinite(y) and y == math.trunc(y):
            magnitude = pow_f32(-x, y)
            return -magnitude if y % 2.0 != 0.0 else magnitude
        try:
            return _f32(math.pow(x, y))
        except (OverflowError, ValueError):
            if x == 0.0 and y < 0.0:
                odd = y == math.trunc(y) and y % 2.0 != 0.0
                return math.copysign(math.inf, x) if odd else math.inf
            return math.nan
    exact = _exact_pow(x, y)
    if exact is not None:
        return _round_f32(_EXACT.divide(Decimal(exact.numerator), Decimal(exact.denominator)))
    guess = math.log(x) * y
    if guess > 89.0:
        return math.inf
    if guess < -104.0:
        return 0.0
    return _round_f32(_SERIES.power(Decimal(x), Decimal(y)))


__all__ = [
    "acos",
    "cos",
    "cos_f32",
    "cosh",
    "exp",
    "log",
    "pow",
    "pow_f32",
    "sin",
    "sin_f32",
    "sinh",
    "total",
]
