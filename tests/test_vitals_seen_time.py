"""When a heartbeat came is kept to the microsecond, for the lapse clock."""

from datetime import datetime, timedelta, timezone

from vouch.heartbeat.vitals import _seen_iso
from vouch.timefmt import parse_protocol_time

T = datetime(2026, 3, 1, 12, 0, 1, tzinfo=timezone.utc)


def test_a_whole_second_is_written_as_before():
    assert _seen_iso(T) == "2026-03-01T12:00:01Z"


def test_a_fraction_is_kept_with_no_trailing_zeros():
    assert _seen_iso(T + timedelta(milliseconds=250)) == "2026-03-01T12:00:01.25Z"
    assert _seen_iso(T + timedelta(microseconds=1)) == "2026-03-01T12:00:01.000001Z"


def test_another_offset_is_written_in_utc():
    ist = timezone(timedelta(hours=5, minutes=30))
    moment = (T + timedelta(milliseconds=950)).astimezone(ist)
    assert _seen_iso(moment) == "2026-03-01T12:00:01.95Z"


def test_the_text_reads_back_to_the_same_instant():
    moment = T + timedelta(microseconds=123456)
    assert parse_protocol_time(_seen_iso(moment)) == moment


def test_a_later_time_with_a_fraction_replaces_a_whole_second():
    """As text, "12:00:01Z" sorts after "12:00:01.5Z". Compared as times, the
    fraction is later, so it is kept."""
    from vouch.heartbeat.lineage import LineageRegistry

    did, session = "did:key:z6MkexampleAgent", "urn:uuid:00000000-0000-4000-8000-000000000001"
    registry = LineageRegistry()
    registry._heads[did] = {"session": session, "seen": "2026-03-01T12:00:01Z"}  # noqa: SLF001
    registry.touch_head(did, session, "2026-03-01T12:00:01.5Z")
    assert registry.head(did)["seen"] == "2026-03-01T12:00:01.5Z"
    # An older time is left out, whole second or fraction.
    registry.touch_head(did, session, "2026-03-01T12:00:01.25Z")
    registry.touch_head(did, session, "2026-03-01T12:00:01Z")
    assert registry.head(did)["seen"] == "2026-03-01T12:00:01.5Z"
    registry.touch_head(did, session, "2026-03-01T12:00:02Z")
    assert registry.head(did)["seen"] == "2026-03-01T12:00:02Z"
