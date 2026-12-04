"""
One strict grammar for every protocol time in Vouch Protocol.

Credentials, status lists, receipts and every other signed object carry their
times as strings. If two modules read the same string differently, a time that
one module refuses can quietly pass in another. So every module that parses a
protocol time goes through this one module.

The grammar (the same in every language):

    YYYY-MM-DDTHH:MM:SS[.fraction](Z | +HH:MM | -HH:MM)

* ``T`` and ``Z`` are upper case. Nothing else is allowed in the string: no
  spaces, no trailing newline, no lower-case letters, no week dates, no
  missing offset.
* Years run from 0001 to 9999, months and days are real calendar days
  (2026-02-29 is refused, 2024-02-29 is fine), hours 00-23, minutes and
  seconds 00-59 (a leap second ``:60`` is refused).
* The fraction has 1 to 9 digits and is kept at full precision. Use
  :func:`parse_protocol_time_ns` (or :func:`window_state`) when the
  comparison has to see every digit; a Python ``datetime`` only holds
  microseconds.
* The offset is at most 23:59 either way. The instant it names, moved to
  UTC, must still fall in the years 0001-9999.

A caller-supplied ``now`` without a timezone is refused: a naive datetime
means "local time" to Python, so the same value would name a different moment
on every host. Clock skew is a whole number of seconds from 0 to 120; anything
else (0.5 included) is refused.

The grammar, the clock-skew rule and the window check run in the Rust core
(``time_rules``), the one copy every SDK uses. This module keeps the
conversions between Python ``datetime`` values and protocol times.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional, Union

__all__ = [
    "MAX_CLOCK_SKEW_SECONDS",
    "ProtocolTimeError",
    "parse_protocol_time",
    "parse_protocol_time_ns",
    "is_protocol_time",
    "datetime_to_ns",
    "require_aware",
    "resolve_now",
    "check_clock_skew",
    "window_state",
    "format_protocol_time",
    "utc_now",
]

MAX_CLOCK_SKEW_SECONDS = 120

_NS_PER_SECOND = 1_000_000_000

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class ProtocolTimeError(ValueError):
    """A protocol time, ``now`` value or clock skew is not acceptable."""


def _time_rules(request: dict) -> dict:
    """Run one time rule in the core; a refusal is a ProtocolTimeError."""
    from vouch import _corecall

    try:
        return _corecall.call("time_rules", request)
    except _corecall.CoreError as exc:
        raise ProtocolTimeError(_corecall.message(exc)) from None


def parse_protocol_time_ns(value: str) -> int:
    """Parse a protocol time into exact nanoseconds since 1970-01-01T00:00:00Z.

    Args:
        value: The time string.

    Returns:
        The instant as an integer count of nanoseconds (negative before 1970).

    Raises:
        ProtocolTimeError: The value is not a string or does not follow the
            grammar in the module docstring.
    """
    if not isinstance(value, str):
        raise ProtocolTimeError(f"a protocol time is a string, not {type(value).__name__}")
    if not value.isascii():
        # The grammar is ASCII only; text that is not (a lone surrogate
        # included, which has no UTF-8 form to hand over) never matches.
        raise ProtocolTimeError(f"not a protocol time: {value[:64]!r}")
    return int(_time_rules({"op": "parse", "value": value})["ns"])


def parse_protocol_time(value: str) -> datetime:
    """Parse a protocol time into an aware UTC ``datetime``.

    A ``datetime`` holds microseconds, so digits past the sixth are dropped
    from the returned value (they are still checked by the grammar). Use
    :func:`parse_protocol_time_ns` or :func:`window_state` when the
    comparison must see them.

    Raises:
        ProtocolTimeError: The value does not follow the grammar.
    """
    total = parse_protocol_time_ns(value)
    seconds, nanos = divmod(total, 1_000_000_000)
    return _EPOCH + timedelta(seconds=seconds, microseconds=nanos // 1000)


def is_protocol_time(value: object) -> bool:
    """True when ``value`` is a string that follows the grammar."""
    try:
        parse_protocol_time_ns(value)  # type: ignore[arg-type]
    except ProtocolTimeError:
        return False
    return True


def require_aware(dt: datetime, name: str = "now") -> datetime:
    """Return ``dt`` in UTC, refusing a naive or non-datetime value.

    Raises:
        ProtocolTimeError: ``dt`` is not a ``datetime`` or has no timezone.
    """
    if not isinstance(dt, datetime):
        raise ProtocolTimeError(f"{name} must be a datetime, not {type(dt).__name__}")
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        raise ProtocolTimeError(
            f"{name} must be timezone-aware (for example datetime.now(timezone.utc))"
        )
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError:
        # Year 1 with a positive offset, or year 9999 with a negative one.
        raise ProtocolTimeError(f"{name} is outside the years 0001-9999 in UTC") from None


def resolve_now(now: Optional[datetime] = None, name: str = "now") -> datetime:
    """Return the caller's ``now`` in UTC, or the current UTC time when None.

    Raises:
        ProtocolTimeError: ``now`` is given but naive.
    """
    if now is None:
        return datetime.now(timezone.utc)
    return require_aware(now, name)


def datetime_to_ns(dt: datetime) -> int:
    """Exact nanoseconds since the epoch for an aware ``datetime``."""
    aware = require_aware(dt, "datetime")
    delta = aware - _EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000


def check_clock_skew(seconds: Union[int, float]) -> int:
    """Return ``seconds`` as an int when it is an allowed clock skew.

    The skew is a whole number of seconds from 0 to 120. A float is accepted
    only when it holds a whole number (``30.0``), since JSON readers in other
    languages cannot tell ``30.0`` from ``30``.

    Raises:
        ProtocolTimeError: Not a number (``bool`` counts as not a number), not
            finite, not a whole number of seconds, negative, or above 120.
    """
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise ProtocolTimeError(
            f"clock skew must be a number of seconds, not {type(seconds).__name__}"
        )
    if isinstance(seconds, float) and seconds != seconds:
        raise ProtocolTimeError("clock skew must be finite")
    if isinstance(seconds, float) and seconds in (float("inf"), float("-inf")):
        raise ProtocolTimeError("clock skew must be finite")
    if isinstance(seconds, int) and not 0 <= seconds <= MAX_CLOCK_SKEW_SECONDS:
        # Out of range whatever its size (the core reads numbers only as wide
        # as 64 bits).
        raise ProtocolTimeError(
            f"clock skew must be between 0 and {MAX_CLOCK_SKEW_SECONDS} seconds"
        )
    return int(_time_rules({"op": "checkSkew", "seconds": seconds})["seconds"])


def _as_protocol_time(value: Union[str, datetime], name: str) -> str:
    """A bound or ``now`` as protocol-time text: text as it is (the core
    checks it), an aware datetime at its full microsecond precision."""
    if isinstance(value, datetime):
        u = require_aware(value, name)
        return (
            f"{u.year:04d}-{u.month:02d}-{u.day:02d}T{u.hour:02d}:{u.minute:02d}:"
            f"{u.second:02d}.{u.microsecond:06d}Z"
        )
    if not isinstance(value, str):
        if isinstance(value, (int, float, list, dict)) and not isinstance(value, bool):
            # The core refuses it in its turn, after the times before it, with
            # the reference's text, which names only its type: a value the
            # core cannot read (a NaN, a lone surrogate, nesting too deep)
            # goes over as an empty one of the same type.
            from vouch import _corecall

            if not _corecall.readable(value, _corecall._RULE_DEPTH):
                return type(value)() if type(value) in (int, float, list, dict) else 0
            return value
        raise ProtocolTimeError(f"a protocol time is a string, not {type(value).__name__}")
    if not value.isascii():
        raise ProtocolTimeError(f"not a protocol time: {value[:64]!r}")
    return value


def window_state(
    now: Union[str, datetime],
    valid_from: Optional[Union[str, datetime]],
    valid_until: Optional[Union[str, datetime]],
    clock_skew_seconds: Union[int, float] = 0,
) -> str:
    """Place ``now`` against a validity window at full precision.

    ``now`` and the bounds may be aware datetimes or protocol-time strings
    (parsed with the strict grammar); a missing bound (None) is open on that
    side.

    Returns:
        ``"ok"``, ``"not_yet_valid"`` (``valid_from`` is more than the skew
        ahead of ``now``), ``"expired"`` (``now`` is more than the skew past
        ``valid_until``) or ``"inverted"`` (``valid_from`` is after
        ``valid_until``).

    Raises:
        ProtocolTimeError: ``now`` is naive, a bound is malformed, or the skew
            is out of range.
    """
    skew = check_clock_skew(clock_skew_seconds)
    request = {"op": "window", "clockSkewSeconds": skew, "now": _as_protocol_time(now, "now")}
    if valid_from is not None:
        request["validFrom"] = _as_protocol_time(valid_from, "valid_from")
    if valid_until is not None:
        request["validUntil"] = _as_protocol_time(valid_until, "valid_until")
    return str(_time_rules(request)["state"])


def format_protocol_time(dt: datetime) -> str:
    """Render an aware ``datetime`` as ``YYYY-MM-DDTHH:MM:SSZ`` (whole seconds, UTC)."""
    u = require_aware(dt, "datetime")
    return f"{u.year:04d}-{u.month:02d}-{u.day:02d}T{u.hour:02d}:{u.minute:02d}:{u.second:02d}Z"


def utc_now() -> datetime:
    """The current time as an aware UTC ``datetime``."""
    return datetime.now(timezone.utc)
