"""Does work grow in step with its size? Measured on the machine it runs on.

A limit in seconds says as much about the machine as about the code: a shared
one can be several times slower than a quiet one. So the same work is timed
here at two sizes, one after the other, and only the two are compared.
"""

from __future__ import annotations

import time
from typing import Callable

#: How many times larger the large size is.
TIMES = 8


def _seconds(work: Callable[[], object], runs: int) -> float:
    # The time this process worked. Waiting for a busy machine is not counted.
    began = time.process_time()
    for _ in range(runs):
        work()
    return time.process_time() - began


def assert_grows_in_step(
    small: Callable[[], object], large: Callable[[], object], what: str = "", limit: float = 3
) -> None:
    """``large`` is the work of ``small`` at ``TIMES`` the size. Doing it takes
    about as long as doing ``small`` ``TIMES`` times over when the work grows
    in step with the size, and about ``TIMES`` times that when it grows with
    the square. ``limit`` sits between the two: nearer 1 for steady work, where
    a small slowdown should show too."""
    # Long enough to measure, however quick one run is.
    runs = 1
    while _seconds(small, runs * TIMES) < 0.05:
        runs *= 2
    pairs = [(_seconds(small, runs * TIMES), _seconds(large, runs)) for _ in range(5)]
    before, after = min(p[0] for p in pairs), min(p[1] for p in pairs)
    assert after < limit * before, f"{what}: {after / before:.1f} times the work in step"
