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
"""

from __future__ import annotations

import math
import re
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

# re.ASCII keeps \d to the ten ASCII digits (no full-width or other Unicode
# digits). fullmatch is used everywhere, so nothing may follow the offset
# (Python's "$" would let a trailing newline through).
_GRAMMAR = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",
    re.ASCII,
)

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
# Smallest and largest instants the grammar allows once moved to UTC.
_MIN_NS = -62135596800 * _NS_PER_SECOND  # 0001-01-01T00:00:00Z
_MAX_NS = 253402300799 * _NS_PER_SECOND + 999_999_999  # 9999-12-31T23:59:59.999999999Z


class ProtocolTimeError(ValueError):
    """A protocol time, ``now`` value or clock skew is not acceptable."""


def _days_in_month(year: int, month: int) -> int:
    if month == 2:
        leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
        return 29 if leap else 28
    if month in (4, 6, 9, 11):
        return 30
    return 31


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Days since 1970-01-01 for a proleptic Gregorian date (no range limits)."""
    y = year - (1 if month <= 2 else 0)
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    mp = (month + 9) % 12
    doy = (153 * mp + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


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
    m = _GRAMMAR.fullmatch(value)
    if m is None:
        raise ProtocolTimeError(f"not a protocol time: {value[:64]!r}")
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    fraction = m.group(7) or ""
    offset = m.group(8)
    if not 1 <= year <= 9999:
        raise ProtocolTimeError(f"year out of range: {value[:64]!r}")
    if not 1 <= month <= 12:
        raise ProtocolTimeError(f"month out of range: {value[:64]!r}")
    if not 1 <= day <= _days_in_month(year, month):
        raise ProtocolTimeError(f"no such calendar day: {value[:64]!r}")
    if hour > 23 or minute > 59 or second > 59:
        raise ProtocolTimeError(f"time of day out of range: {value[:64]!r}")
    offset_seconds = 0
    if offset != "Z":
        off_h = int(offset[1:3])
        off_m = int(offset[4:6])
        if off_h > 23 or off_m > 59:
            raise ProtocolTimeError(f"offset out of range: {value[:64]!r}")
        offset_seconds = (off_h * 3600 + off_m * 60) * (1 if offset[0] == "+" else -1)
    nanos = int(fraction.ljust(9, "0")) if fraction else 0
    seconds = (
        _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second
    ) - offset_seconds
    total = seconds * _NS_PER_SECOND + nanos
    if not _MIN_NS <= total <= _MAX_NS:
        raise ProtocolTimeError(f"instant out of range once moved to UTC: {value[:64]!r}")
    return total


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
    seconds, nanos = divmod(total, _NS_PER_SECOND)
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
    return (delta.days * 86400 + delta.seconds) * _NS_PER_SECOND + delta.microseconds * 1000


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
    if isinstance(seconds, float):
        if not math.isfinite(seconds):
            raise ProtocolTimeError("clock skew must be finite")
        if not seconds.is_integer():
            raise ProtocolTimeError("clock skew must be a whole number of seconds")
    if seconds < 0 or seconds > MAX_CLOCK_SKEW_SECONDS:
        raise ProtocolTimeError(
            f"clock skew must be between 0 and {MAX_CLOCK_SKEW_SECONDS} seconds"
        )
    return int(seconds)


def _skew_ns(seconds: Union[int, float]) -> int:
    return check_clock_skew(seconds) * _NS_PER_SECOND


def _to_ns(value: Union[str, datetime], name: str) -> int:
    if isinstance(value, datetime):
        return datetime_to_ns(require_aware(value, name))
    return parse_protocol_time_ns(value)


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
    skew = _skew_ns(clock_skew_seconds)
    now_ns = _to_ns(now, "now")
    from_ns = None if valid_from is None else _to_ns(valid_from, "valid_from")
    until_ns = None if valid_until is None else _to_ns(valid_until, "valid_until")
    if from_ns is not None and until_ns is not None and from_ns > until_ns:
        return "inverted"
    if from_ns is not None and from_ns - now_ns > skew:
        return "not_yet_valid"
    if until_ns is not None and now_ns - until_ns > skew:
        return "expired"
    return "ok"


def format_protocol_time(dt: datetime) -> str:
    """Render an aware ``datetime`` as ``YYYY-MM-DDTHH:MM:SSZ`` (whole seconds, UTC)."""
    u = require_aware(dt, "datetime")
    return f"{u.year:04d}-{u.month:02d}-{u.day:02d}T{u.hour:02d}:{u.minute:02d}:{u.second:02d}Z"


def utc_now() -> datetime:
    """The current time as an aware UTC ``datetime``."""
    return datetime.now(timezone.utc)
