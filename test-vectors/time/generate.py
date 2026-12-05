"""
Generate the shared protocol-time vector (test-vectors/time/vector.json).

Every language parses protocol times with one strict grammar:

    YYYY-MM-DDTHH:MM:SS[.1-9 digit fraction](Z | +HH:MM | -HH:MM)

with real calendar days, hours 00-23, minutes and seconds 00-59, years
0001-9999, offsets up to 23:59, and the instant (moved to UTC) still inside
the years 0001-9999. Fractions are kept at full precision.

The expected values come from vouch.timefmt and are cross-checked here
against Python's datetime for every case datetime can represent, so the
vector does not only repeat what the implementation says.

Run from the repository root:

    PYTHONPATH=. python test-vectors/time/generate.py
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from vouch import timefmt

PARSE_CASES = [
    # (input, note)
    ("2026-04-26T10:00:00Z", "canonical"),
    ("2026-04-26T10:00:00+00:00", "zero offset"),
    ("2026-04-26T10:00:00-00:00", "negative zero offset names the same instant"),
    ("2026-04-26T10:00:00.5Z", "one fraction digit"),
    ("2026-04-26T10:00:00.123Z", "milliseconds"),
    ("2026-04-26T10:00:00.123456Z", "microseconds"),
    ("2026-04-26T10:00:00.123456789Z", "nanoseconds, all nine digits kept"),
    ("2026-04-26T10:00:00.000000001Z", "one nanosecond"),
    ("2026-04-26T10:00:00.1234567890Z", "ten fraction digits"),
    ("2026-04-26T10:00:00.Z", "empty fraction"),
    ("2026-04-26T10:00:00,5Z", "comma fraction"),
    ("2026-04-26T10:00:00z", "lower-case z"),
    ("2026-04-26t10:00:00Z", "lower-case t"),
    ("2026-04-26 10:00:00Z", "space separator"),
    ("2026-04-26T10:00:00", "no offset"),
    ("2026-04-26T10:00Z", "no seconds"),
    ("2026-04-26T10:00", "no seconds, no offset"),
    ("2026-04-26", "date only"),
    ("20260426T100000Z", "basic format"),
    ("2026-W17-7T10:00:00Z", "week date"),
    ("2026-116T10:00:00Z", "ordinal date"),
    ("2026-04-26T12:00:00+02:00", "positive offset"),
    ("2026-04-26T05:30:00-04:30", "negative offset"),
    ("2026-04-26T12:00:00+0200", "offset without colon"),
    ("2026-04-26T12:00:00+02", "offset hours only"),
    ("2026-04-26T10:00:00+23:59", "largest offset"),
    ("2026-04-26T10:00:00-23:59", "largest negative offset"),
    ("2026-04-26T10:00:00+24:00", "offset hour 24"),
    ("2026-04-26T10:00:00+05:60", "offset minute 60"),
    ("2026-04-26T10:00:00+05:30:15", "offset with seconds"),
    ("2026-04-26T10:00:00Zjunk", "text after Z"),
    ("2026-04-26T10:00:00Z ", "trailing space"),
    (" 2026-04-26T10:00:00Z", "leading space"),
    ("2026-04-26T10:00:00Z\n", "trailing newline"),
    ("2026-04-26T10:00:00Z\u0000", "trailing NUL"),
    ("2026-04-26T10:00:00+02:00junk", "text after offset"),
    ("2026-04-26T10:00:00ZZ", "double Z"),
    ("2026-02-31T10:00:00Z", "February 31"),
    ("2026-02-29T10:00:00Z", "February 29 in a common year"),
    ("2024-02-29T10:00:00Z", "February 29 in a leap year"),
    ("2100-02-29T10:00:00Z", "February 29 in a century common year"),
    ("2000-02-29T10:00:00Z", "February 29 in a 400-year leap year"),
    ("2026-04-31T10:00:00Z", "April 31"),
    ("2026-00-10T10:00:00Z", "month 00"),
    ("2026-13-10T10:00:00Z", "month 13"),
    ("2026-04-00T10:00:00Z", "day 00"),
    ("2016-12-31T23:59:60Z", "leap second"),
    ("2026-04-26T24:00:00Z", "hour 24"),
    ("2026-04-26T23:60:00Z", "minute 60"),
    ("2026-04-26T23:59:59Z", "last second of a day"),
    ("0000-01-01T00:00:00Z", "year 0000"),
    ("0001-01-01T00:00:00Z", "first instant"),
    ("9999-12-31T23:59:59Z", "last whole second"),
    ("9999-12-31T23:59:59.999999999Z", "last instant"),
    ("0001-01-01T00:00:00+00:01", "moves before year 0001 in UTC"),
    ("0001-01-01T00:59:00+00:59", "year 0001 midnight once moved to UTC"),
    ("9999-12-31T23:59:59-00:01", "moves past year 9999 in UTC"),
    ("+10000-01-01T00:00:00Z", "expanded year"),
    ("10000-01-01T00:00:00Z", "five-digit year"),
    ("-0001-01-01T00:00:00Z", "negative year"),
    ("1969-12-31T23:59:59Z", "before the epoch"),
    ("1969-12-31T23:59:59.5Z", "fraction before the epoch"),
    ("1970-01-01T00:00:00Z", "the epoch"),
    ("2026-4-26T10:00:00Z", "one-digit month"),
    ("2026-04-26T1:00:00Z", "one-digit hour"),
    ("２０２６-04-26T10:00:00Z", "full-width digits"),
    ("٢٠٢٦-04-26T10:00:00Z", "Arabic-Indic digits"),
    ("2026-04-26T10:00:00 Z", "space before Z"),
    ("Sun, 26 Apr 2026 10:00:00 GMT", "RFC 1123"),
    ("April 26, 2026 10:00:00 UTC", "prose"),
    ("2026-04-26T10:00:00 UTC", "UTC word"),
    ("2026-04-26T10:00:00GMT", "GMT word"),
    ("1777197600", "epoch number as a string"),
    ("", "empty string"),
]

# Inputs that are not strings at all (JSON values). Every one is refused.
NON_STRING_CASES = [1777197600, None, True, ["2026-04-26T10:00:00Z"], {"t": "2026-04-26T10:00:00Z"}]

COMPARE_CASES = [
    # (a, b, note): expected is sign(a - b) at full precision
    ("2026-04-26T10:00:00Z", "2026-04-26T10:00:00+00:00", "same instant, two spellings"),
    ("2026-04-26T12:00:00+02:00", "2026-04-26T10:00:00Z", "offset moves to UTC"),
    ("2026-04-26T10:00:00.000000001Z", "2026-04-26T10:00:00Z", "one nanosecond later"),
    ("2026-04-26T10:00:00.0000005Z", "2026-04-26T10:00:00.000000Z", "below a microsecond"),
    ("2026-04-26T10:00:00.1Z", "2026-04-26T10:00:00.100000000Z", "trailing zeros do not matter"),
    ("2026-04-26T10:00:00.999999999Z", "2026-04-26T10:00:01Z", "just before the next second"),
    ("2026-04-27T00:30:00+01:00", "2026-04-26T23:45:00Z", "offset crosses midnight"),
]

WINDOW_CASES = [
    # (now, validFrom, validUntil, skew, expected, note)
    ("2026-04-26T10:00:00Z", "2026-04-26T09:00:00Z", "2026-04-26T11:00:00Z", 0, "ok", "inside"),
    (
        "2026-04-26T11:00:00Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T11:00:00Z",
        0,
        "ok",
        "at validUntil",
    ),
    (
        "2026-04-26T11:00:00.000000001Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T11:00:00Z",
        0,
        "expired",
        "one nanosecond past validUntil",
    ),
    (
        "2026-04-26T11:00:00Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T10:59:59.9999999Z",
        0,
        "expired",
        "validUntil below a microsecond before now",
    ),
    (
        "2026-04-26T09:00:00Z",
        "2026-04-26T09:00:00.000000001Z",
        "2026-04-26T11:00:00Z",
        0,
        "not_yet_valid",
        "validFrom one nanosecond after now",
    ),
    (
        "2026-04-26T09:00:00Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T11:00:00Z",
        0,
        "ok",
        "at validFrom",
    ),
    (
        "2026-04-26T11:00:30Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T11:00:00Z",
        30,
        "ok",
        "inside the skew",
    ),
    (
        "2026-04-26T11:00:30.000000001Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T11:00:00Z",
        30,
        "expired",
        "one nanosecond past the skew",
    ),
    (
        "2026-04-26T08:58:00Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T11:00:00Z",
        120,
        "ok",
        "largest skew",
    ),
    (
        "2026-04-26T08:57:59Z",
        "2026-04-26T09:00:00Z",
        "2026-04-26T11:00:00Z",
        120,
        "not_yet_valid",
        "past the largest skew",
    ),
    (
        "2026-04-26T10:00:00Z",
        "2026-04-26T11:00:00Z",
        "2026-04-26T09:00:00Z",
        0,
        "inverted",
        "validFrom after validUntil",
    ),
    (
        "2026-04-26T10:00:00Z",
        "2026-04-26T11:00:00.000000001Z",
        "2026-04-26T11:00:00Z",
        120,
        "inverted",
        "inverted by one nanosecond",
    ),
    (
        "2026-04-26T10:00:00+05:30",
        "2026-04-26T04:00:00Z",
        "2026-04-26T04:40:00Z",
        0,
        "ok",
        "now with an offset",
    ),
]

# Clock skew values (seconds). Accepted: whole numbers 0..120.
SKEW_CASES = [0, 1, 30, 120, -1, 121, 3600, 2**63, -(2**63), "30", None, True, False, 0.5, 119.5]


# The grammar, written here independently of the SDK (which runs it in the
# Rust core), so the vector's answers are checked a second way.
_GRAMMAR = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",
    re.ASCII,
)


def _independent_ns(value):
    """Nanoseconds via Python's datetime, for the cases datetime can hold."""
    m = _GRAMMAR.fullmatch(value)
    if m is None:
        return None
    frac = (m.group(7) or "").ljust(9, "0")
    base = value[: m.start(7) - 1] if m.group(7) else value[: m.start(8)]
    off = m.group(8)
    try:
        dt = datetime.fromisoformat(base + ("+00:00" if off == "Z" else off))
        delta = dt.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + int(frac)


def _sign(x: int) -> int:
    return (x > 0) - (x < 0)


def main() -> None:
    parse = []
    for value, note in PARSE_CASES:
        case = {"input": value, "note": note}
        try:
            ns = timefmt.parse_protocol_time_ns(value)
        except timefmt.ProtocolTimeError:
            case["valid"] = False
        else:
            seconds, nanos = divmod(ns, 1_000_000_000)
            check = _independent_ns(value)
            if check is not None and check != ns:
                raise SystemExit(f"cross-check failed for {value!r}: {ns} != {check}")
            case.update({"valid": True, "epoch_seconds": seconds, "nanos": nanos})
        parse.append(case)

    for value in NON_STRING_CASES:
        try:
            timefmt.parse_protocol_time_ns(value)
        except timefmt.ProtocolTimeError:
            pass
        else:
            raise SystemExit(f"non-string accepted: {value!r}")

    compare = []
    for a, b, note in COMPARE_CASES:
        diff = timefmt.parse_protocol_time_ns(a) - timefmt.parse_protocol_time_ns(b)
        compare.append({"a": a, "b": b, "expected": _sign(diff), "note": note})

    window = []
    for now, vf, vu, skew, expected, note in WINDOW_CASES:
        got = timefmt.window_state(now, vf, vu, skew)
        if got != expected:
            raise SystemExit(f"window case {note!r}: got {got}, expected {expected}")
        window.append(
            {
                "now": now,
                "validFrom": vf,
                "validUntil": vu,
                "clockSkewSeconds": skew,
                "expected": expected,
                "note": note,
            }
        )

    skew_cases = []
    for value in SKEW_CASES:
        try:
            timefmt.check_clock_skew(value)
            ok = True
        except timefmt.ProtocolTimeError:
            ok = False
        skew_cases.append({"input": value, "valid": ok})

    vector = {
        "description": (
            "Protocol time grammar shared by every Vouch Protocol implementation. "
            "parse: valid inputs give epoch_seconds (floor, may be negative) and nanos "
            "(0..999999999) of the UTC instant; every other input is refused. "
            "non_string: JSON values that are not strings; all refused. "
            "compare: expected is the sign of a - b at full fraction precision. "
            "window: place now against [validFrom - skew, validUntil + skew]; "
            "'inverted' when validFrom is after validUntil (checked first). "
            "clock_skew: accepted only for whole seconds 0..120 (fractions such as 0.5, "
            "booleans, strings and null refused)."
        ),
        "module": "vouch.timefmt",
        "version": "1.0",
        "grammar": (
            "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,9})?(Z|[+-]\\d{2}:\\d{2})$ "
            "(ASCII digits only, nothing before or after), real calendar days, hours 00-23, "
            "minutes and seconds 00-59, years 0001-9999, offsets up to 23:59, and the UTC "
            "instant inside 0001-01-01T00:00:00Z..9999-12-31T23:59:59.999999999Z"
        ),
        "parse": parse,
        "non_string": NON_STRING_CASES,
        "compare": compare,
        "window": window,
        "clock_skew": skew_cases,
    }
    out = Path(__file__).parent / "vector.json"
    out.write_text(json.dumps(vector, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(parse)} parse, {len(compare)} compare, {len(window)} window cases)")


if __name__ == "__main__":
    main()
