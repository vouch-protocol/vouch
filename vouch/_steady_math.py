"""
``exp``, ``log`` and ``pow`` that give the same bits on every machine.

``math.exp``, ``math.log`` and ``x ** y`` call the system's C library, and
each system may get the last digit of a double wrong now and then (Windows'
C library can be several steps off). When such a value meets a threshold,
one machine can say yes and another no.

So these work each answer out with 80 digits in :mod:`decimal` and round it
once to the nearest double. That is the nearest double to the true value.
The Rust core's ``steady_math`` gives the same bits, so every language
decides the same way.
"""

from __future__ import annotations

import math
from decimal import Context, Decimal

# Room for the smallest and the largest double, and nothing trapped: an
# answer too small for a double comes out as 0, as C's would.
_CONTEXT = Context(prec=80, Emax=999_999, Emin=-999_999, traps=[])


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


__all__ = ["exp", "log", "pow"]
