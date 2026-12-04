"""check_no_fork: same answers as the pairwise scan, at any size."""

import json
import os
import random
import time
from datetime import datetime, timedelta, timezone

from vouch.profiles.robotics import check_no_fork

VECTOR = os.path.join(
    os.path.dirname(__file__), "..", "test-vectors", "robotics", "fork_vector.json"
)
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _iso(offset):
    return (BASE + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _emb(body, start, end):
    e = {"credentialSubject": {"body": body}, "validFrom": _iso(start)}
    if end is not None:
        e["validUntil"] = _iso(end)
    return e


def _pairwise(windows):
    for i, (bi, si, ei) in enumerate(windows):
        for bj, sj, ej in windows[i + 1 :]:
            if bi == bj:
                continue
            if not ((ei is not None and ei <= sj) or (ej is not None and ej <= si)):
                return False, {"bodyA": bi, "bodyB": bj}
    return True, None


def test_shared_vector():
    with open(VECTOR, encoding="utf-8") as f:
        vector = json.load(f)
    assert len(vector["cases"]) > 40
    for case in vector["cases"]:
        ok, conflict = check_no_fork(case["embodiments"])
        assert ok == case["expected"]["ok"], case["name"]
        assert conflict == case["expected"].get("conflict"), case["name"]


def test_matches_pairwise_scan_on_random_lists():
    rng = random.Random(7)
    for _ in range(3000):
        windows = []
        for _ in range(rng.randint(0, 14)):
            start = rng.randint(0, 40)
            end = None if rng.random() < 0.15 else start + rng.randint(-4, 20)
            windows.append((rng.choice("abcde"[: rng.randint(1, 5)]), start, end))
        assert check_no_fork([_emb(*w) for w in windows]) == _pairwise(windows), windows


def test_large_chain_without_a_fork_is_fast():
    n = 20000
    chain = [_emb(f"body-{i}", i * 10, i * 10 + 10) for i in range(n - 1)]
    chain.append(_emb(f"body-{n - 1}", (n - 1) * 10, None))
    began = time.perf_counter()
    assert check_no_fork(chain) == (True, None)
    assert time.perf_counter() - began < 10  # the pairwise scan needs 2e8 steps


def test_large_list_with_a_late_fork_names_the_right_pair():
    # Many overlapping windows on one body (each a no-op for the pairwise scan),
    # then one other body overlapping only the last of them.
    n = 20000
    windows = [("body-a", i, n + 5) for i in range(n)]
    windows.append(("body-b", n + 4, n + 6))
    began = time.perf_counter()
    ok, conflict = check_no_fork([_emb(*w) for w in windows])
    assert time.perf_counter() - began < 10
    assert not ok and conflict == {"bodyA": "body-a", "bodyB": "body-b"}


def test_malformed_entries_still_refuse():
    good = _emb("a", 0, 10)
    assert check_no_fork([good, {"validFrom": _iso(0)}]) == (False, None)
    assert check_no_fork([good, {"credentialSubject": {"body": "b"}}]) == (False, None)
    bad_end = dict(_emb("b", 0, None), validUntil="not a time")
    assert check_no_fork([good, bad_end]) == (False, None)
    assert check_no_fork("not a list") == (False, None)
