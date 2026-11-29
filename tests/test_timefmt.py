"""Tests for vouch.timefmt: the one strict grammar for protocol times."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from vouch import timefmt
from vouch.timefmt import ProtocolTimeError

VECTOR = json.loads(
    (Path(__file__).resolve().parent.parent / "test-vectors" / "time" / "vector.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("case", VECTOR["parse"], ids=lambda c: c["note"])
def test_parse_vector(case):
    if case["valid"]:
        ns = timefmt.parse_protocol_time_ns(case["input"])
        assert divmod(ns, 1_000_000_000) == (case["epoch_seconds"], case["nanos"])
        dt = timefmt.parse_protocol_time(case["input"])
        assert dt.tzinfo is timezone.utc
        assert timefmt.datetime_to_ns(dt) == ns - (case["nanos"] % 1000)
        assert timefmt.is_protocol_time(case["input"])
    else:
        with pytest.raises(ProtocolTimeError):
            timefmt.parse_protocol_time_ns(case["input"])
        with pytest.raises(ProtocolTimeError):
            timefmt.parse_protocol_time(case["input"])
        assert not timefmt.is_protocol_time(case["input"])


@pytest.mark.parametrize("value", VECTOR["non_string"], ids=repr)
def test_non_string_vector(value):
    with pytest.raises(ProtocolTimeError):
        timefmt.parse_protocol_time(value)
    assert not timefmt.is_protocol_time(value)


@pytest.mark.parametrize("case", VECTOR["compare"], ids=lambda c: c["note"])
def test_compare_vector(case):
    a = timefmt.parse_protocol_time_ns(case["a"])
    b = timefmt.parse_protocol_time_ns(case["b"])
    assert (a > b) - (a < b) == case["expected"]


@pytest.mark.parametrize("case", VECTOR["window"], ids=lambda c: c["note"])
def test_window_vector(case):
    got = timefmt.window_state(
        case["now"], case["validFrom"], case["validUntil"], case["clockSkewSeconds"]
    )
    assert got == case["expected"]


@pytest.mark.parametrize("case", VECTOR["clock_skew"], ids=lambda c: repr(c["input"]))
def test_clock_skew_vector(case):
    if case["valid"]:
        assert timefmt.check_clock_skew(case["input"]) == case["input"]
    else:
        with pytest.raises(ProtocolTimeError):
            timefmt.check_clock_skew(case["input"])


def test_error_is_a_value_error():
    # Existing callers catch ValueError; the new error keeps working with them.
    assert issubclass(ProtocolTimeError, ValueError)


def test_naive_now_refused():
    naive = datetime(2026, 4, 26, 10, 0, 0)
    with pytest.raises(ProtocolTimeError, match="timezone-aware"):
        timefmt.require_aware(naive)
    with pytest.raises(ProtocolTimeError):
        timefmt.resolve_now(naive)
    with pytest.raises(ProtocolTimeError):
        timefmt.window_state(naive, None, None)
    with pytest.raises(ProtocolTimeError):
        timefmt.datetime_to_ns(naive)
    with pytest.raises(ProtocolTimeError):
        timefmt.format_protocol_time(naive)


def test_now_must_be_a_datetime():
    with pytest.raises(ProtocolTimeError):
        timefmt.require_aware("2026-04-26T10:00:00Z")  # type: ignore[arg-type]
    with pytest.raises(ProtocolTimeError):
        timefmt.require_aware(1777197600)  # type: ignore[arg-type]


def test_aware_now_moves_to_utc():
    ist = timezone(timedelta(hours=5, minutes=30))
    dt = datetime(2026, 4, 26, 15, 30, tzinfo=ist)
    out = timefmt.require_aware(dt)
    assert out.tzinfo is timezone.utc
    assert out == datetime(2026, 4, 26, 10, 0, tzinfo=timezone.utc)


def test_resolve_now_default_is_aware_utc():
    now = timefmt.resolve_now(None)
    assert now.tzinfo is timezone.utc
    assert abs((now - datetime.now(timezone.utc)).total_seconds()) < 5


def test_skew_is_whole_seconds():
    assert timefmt.check_clock_skew(30.0) == 30
    assert isinstance(timefmt.check_clock_skew(30.0), int)
    for bad in (0.5, 119.5, float("nan"), float("inf"), -0.1, 120.0001, -1.0):
        with pytest.raises(ProtocolTimeError):
            timefmt.check_clock_skew(bad)


def test_year_edges_do_not_overflow():
    plus_one = timezone(timedelta(hours=1))
    minus_one = timezone(timedelta(hours=-1))
    edges = [
        datetime(1, 1, 1, 0, 30, tzinfo=plus_one),
        datetime(9999, 12, 31, 23, 30, tzinfo=minus_one),
    ]
    for dt in edges:
        with pytest.raises(ProtocolTimeError):
            timefmt.require_aware(dt)
        with pytest.raises(ProtocolTimeError):
            timefmt.resolve_now(dt)
        with pytest.raises(ProtocolTimeError):
            timefmt.window_state(dt, None, None)
        with pytest.raises(ProtocolTimeError):
            timefmt.format_protocol_time(dt)
    # The edges themselves, in UTC, are fine.
    assert timefmt.datetime_to_ns(datetime(1, 1, 1, tzinfo=timezone.utc)) == -62135596800 * 10**9
    top = datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc)
    assert timefmt.format_protocol_time(top) == "9999-12-31T23:59:59Z"


def test_window_bounds_can_be_datetimes_and_open():
    now = datetime(2026, 4, 26, 10, tzinfo=timezone.utc)
    assert timefmt.window_state(now, None, None) == "ok"
    assert timefmt.window_state(now, now + timedelta(seconds=1), None) == "not_yet_valid"
    assert timefmt.window_state(now, None, now - timedelta(seconds=1)) == "expired"
    assert timefmt.window_state(now, None, now - timedelta(seconds=1), 1) == "ok"
    with pytest.raises(ProtocolTimeError):
        timefmt.window_state(now, "2026-04-26T10:00:00", None)
    with pytest.raises(ProtocolTimeError):
        timefmt.window_state(now, None, None, 121)
    with pytest.raises(ProtocolTimeError):
        timefmt.window_state(now, datetime(2026, 4, 26), None)


def test_sub_microsecond_digits_drop_from_the_datetime_only():
    dt = timefmt.parse_protocol_time("2026-04-26T10:00:00.123456789Z")
    assert dt.microsecond == 123456
    assert timefmt.parse_protocol_time_ns("2026-04-26T10:00:00.123456789Z") % 1000 == 789


def test_format_round_trip_and_four_digit_year():
    dt = datetime(1, 1, 1, tzinfo=timezone.utc)
    assert timefmt.format_protocol_time(dt) == "0001-01-01T00:00:00Z"
    s = "2026-04-26T10:00:00Z"
    assert timefmt.format_protocol_time(timefmt.parse_protocol_time(s)) == s


def test_long_input_error_message_is_bounded():
    with pytest.raises(ProtocolTimeError) as exc:
        timefmt.parse_protocol_time("9" * 100_000)
    assert len(str(exc.value)) < 200


def test_vector_grammar_regex_admits_every_valid_case():
    import re

    regex = re.compile(VECTOR["grammar"].split(" ")[0], re.ASCII)
    for case in VECTOR["parse"]:
        matched = regex.fullmatch(case["input"]) is not None and not case["input"].endswith("\n")
        if case["valid"]:
            assert matched, case["input"]
        elif not matched:
            assert not timefmt.is_protocol_time(case["input"])
