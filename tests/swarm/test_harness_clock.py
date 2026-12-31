"""The harness's test clock never outlives the test that uses it."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import vouch.job as job
import vouch.timefmt as timefmt

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import FakeClock, signers_on  # noqa: E402


def test_the_real_clock_comes_back_when_uses_overlap():
    real, real_text = timefmt.resolve_now, job._now_text
    start = datetime(2030, 1, 1, tzinfo=timezone.utc)
    first, second = FakeClock(start), FakeClock(start + timedelta(days=1))
    one, two = signers_on(first), signers_on(second)

    # Two threads can do exactly this: the first to start leaves first.
    one.__enter__()
    assert timefmt.resolve_now() == start
    two.__enter__()
    one.__exit__(None, None, None)
    assert timefmt.resolve_now() == start + timedelta(days=1)
    two.__exit__(None, None, None)

    assert timefmt.resolve_now is real
    assert job._now_text is real_text
    assert abs(timefmt.resolve_now() - datetime.now(timezone.utc)) < timedelta(minutes=1)


def test_the_same_clock_used_inside_itself_stays_on_until_the_end():
    real = timefmt.resolve_now
    clock = FakeClock(datetime(2030, 1, 1, tzinfo=timezone.utc))
    with signers_on(clock):
        with signers_on(clock):
            pass
        assert timefmt.resolve_now() == clock()
    assert timefmt.resolve_now is real
