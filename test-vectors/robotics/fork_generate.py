#!/usr/bin/env python3
"""
Generate the embodiment fork-check vector.

check_no_fork reports the first pair of embodiments, in list order, that put
the agent in two bodies at once. Every language must report the same pair. The
expected answers here come from the plain pairwise scan (the definition), so a
faster implementation is checked against it case by case.

Deterministic (fixed seed). Only the fields check_no_fork reads are present.

Run:  python test-vectors/robotics/fork_generate.py
"""

import json
import os
import random
from datetime import datetime, timedelta, timezone

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _iso(offset: int) -> str:
    return (BASE + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _embodiment(body, start, end):
    e = {"credentialSubject": {"body": body}, "validFrom": _iso(start)}
    if end is not None:
        e["validUntil"] = _iso(end)
    return e


def _reference(windows):
    """The pairwise scan: the first (i, j), i < j, on different bodies whose
    half-open windows [start, end) overlap; a missing end is open."""
    for i, (bi, si, ei) in enumerate(windows):
        for bj, sj, ej in windows[i + 1 :]:
            if bi == bj:
                continue
            a_before_b = ei is not None and ei <= sj
            b_before_a = ej is not None and ej <= si
            if not (a_before_b or b_before_a):
                return {"ok": False, "conflict": {"bodyA": bi, "bodyB": bj}}
    return {"ok": True}


def _case(name, windows):
    return {
        "name": name,
        "embodiments": [_embodiment(*w) for w in windows],
        "expected": _reference(windows),
    }


def main():
    rng = random.Random(20261204)
    cases = [
        _case("empty", []),
        _case("one open window", [("a", 0, None)]),
        _case("clean handover", [("a", 0, 10), ("b", 10, 20), ("c", 20, None)]),
        _case("overlap by one second", [("a", 0, 11), ("b", 10, 20)]),
        _case("same body overlapping is no fork", [("a", 0, 30), ("a", 10, 40), ("a", 20, None)]),
        _case("two open windows", [("a", 0, None), ("b", 100, None)]),
        _case("later window starts first", [("a", 50, 60), ("b", 0, 55)]),
        _case("inverted window", [("a", 20, 5), ("b", 10, 15)]),
        _case("empty window", [("a", 10, 10), ("b", 0, 20)]),
        _case(
            "first pair is reported, not the earliest in time",
            [("a", 100, 200), ("b", 0, 10), ("c", 5, 20), ("d", 150, 160)],
        ),
        _case(
            "partner is the first later window that overlaps",
            [("a", 0, 100), ("a", 10, 20), ("b", 90, 95), ("c", 50, 60)],
        ),
        _case(
            "same body hides the latest end",
            [("x", 0, 5), ("a", 0, 1000), ("a", 0, 900), ("b", 0, 3)],
        ),
    ]
    for n in range(40):
        size = rng.randint(2, 12)
        bodies = "abcd"[: rng.randint(1, 4)]
        windows = []
        for _ in range(size):
            start = rng.randint(0, 60)
            end = None if rng.random() < 0.2 else start + rng.randint(-5, 25)
            windows.append((rng.choice(bodies), start, end))
        cases.append(_case(f"random {n}", windows))

    out = {
        "description": (
            "check_no_fork cases with the pair the pairwise scan reports first. "
            "Every implementation must return the same ok and conflict."
        ),
        "cases": cases,
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fork_vector.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(f"wrote {path} ({len(cases)} cases)")


if __name__ == "__main__":
    main()
