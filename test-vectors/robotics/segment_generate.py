#!/usr/bin/env python3
"""
Generate the segmented-verification vector (segment_vector.json).

A long log (black box, safety ledger, perception log) or a long embodiment
history is checked one segment at a time: each call takes the next segment
and the state the previous call returned. Every language and binding runs
these cases through the core's segment entry points by name:

* ``verify_log_segment`` ``{entries, state?, genesisPrevHash?, stateKey?}``
  answers ``{ok, reason, state}``;
* ``finish_log_segments`` ``{state, head, count, stateKey?}`` answers
  ``{ok, reason}``;
* ``check_no_fork_segment`` ``{embodiments, state?, stateKey?}`` answers
  ``{ok, conflict, reason, state}``.

Each case lists its segments in the order they are fed, an optional change
made to the state before a given segment (``tamper``), the verdict expected
after every segment, and (for a log) the finish against a head. ``whole`` is
the verdict of the one-call check over the same entries in order, which the
last segment's verdict must equal when the segments are fed in order. The
state's ``check`` value is pinned too, so every language seals the same
bytes. ``stateKey`` is standard base64. Every case carries one: without a
``stateKey`` the core seals under a random key made once per process, so a
check value made that way is not the same in two runs.

Run:  PYTHONPATH=<repo> python test-vectors/robotics/segment_generate.py
"""

import base64
import copy
import json
import os

from vouch import _corecall
from vouch.profiles.robotics import PerceptionLog, SafetyEventLog

TS = "2026-01-01T00:00:00Z"
KEY = base64.b64encode(bytes(range(32))).decode()


def call(name, req):
    return _corecall.robotics(name, req)


def safety_entries(n):
    log = SafetyEventLog()
    kinds = ["incident", "near_miss", "manual_override", "kill_switch", "maintenance"]
    for i in range(n):
        log.append(
            kinds[i % len(kinds)],
            severity=["info", "low", "medium", "high"][i % 4],
            details={"i": i},
            timestamp=TS,
        )
    return log.entries(), log.head()


def perception_entries(n):
    log = PerceptionLog()
    for i in range(n):
        log.record(sensor_id="cam0", modality="camera", frame=f"frame {i}".encode(), timestamp=TS)
    return log.entries(), log.head()


def run_log(case, segments, tamper=None, key=KEY, finish=None):
    state = None
    expected = []
    for k, seg in enumerate(segments):
        if tamper and tamper["before"] == k and state is not None:
            state = {**state, **tamper["set"]}
        req = {"entries": seg}
        if state is not None:
            req["state"] = state
        if key:
            req["stateKey"] = key
        out = call("verify_log_segment", req)
        step = {"ok": out["ok"], "reason": out["reason"]}
        if out["state"] is not None:
            step["nextSeq"] = out["state"]["nextSeq"]
            step["lastHash"] = out["state"]["lastHash"]
            step["check"] = out["state"]["check"]
        else:
            step["state"] = None
        expected.append(step)
        state = out["state"]
    case["segments"] = segments
    if tamper:
        case["tamper"] = tamper
    if key:
        case["stateKey"] = key
    case["expected"] = expected
    if finish is not None and state is not None:
        req = {"state": state, "head": finish["head"], "count": finish["count"]}
        if key:
            req["stateKey"] = key
        case["finish"] = {**finish, "expected": call("finish_log_segments", req)}
    return case


def run_fork(case, segments, tamper=None, key=KEY):
    state = None
    expected = []
    for k, seg in enumerate(segments):
        if tamper and tamper["before"] == k and state is not None:
            state = {**state, **tamper["set"]}
        req = {"embodiments": seg}
        if state is not None:
            req["state"] = state
        if key:
            req["stateKey"] = key
        out = call("check_no_fork_segment", req)
        step = {"ok": out["ok"], "conflict": out["conflict"], "reason": out["reason"]}
        if out["state"] is not None:
            step["count"] = out["state"]["count"]
            step["digest"] = out["state"]["digest"]
            step["check"] = out["state"]["check"]
        else:
            step["state"] = None
        expected.append(step)
        state = out["state"]
    case["segments"] = segments
    if tamper:
        case["tamper"] = tamper
    if key:
        case["stateKey"] = key
    case["expected"] = expected
    return case


def whole_log(entries, head=None, count=None):
    v = call("verify_safety_log", {"entries": entries})
    out = {"ok": v["ok"], "reason": v["reason"]}
    if head is not None:
        out["againstHead"] = call(
            "verify_chain_against_head",
            {"params": {"entries": entries, "head": head, "count": count}},
        )
    return out


def emb(body, start, end=None):
    e = {
        "credentialSubject": {"body": body},
        "validFrom": f"2026-01-01T00:{start // 60:02d}:{start % 60:02d}Z",
    }
    if end is not None:
        e["validUntil"] = f"2026-01-01T00:{end // 60:02d}:{end % 60:02d}Z"
    return e


def whole_fork(embodiments):
    return call("check_no_fork", {"params": {"embodiments": embodiments}})


def main():
    cases = []
    s, head = safety_entries(12)
    p, phead = perception_entries(9)

    c = {"name": "safety log in three segments", "kind": "log", "whole": whole_log(s, head, 12)}
    cases.append(run_log(c, [s[:5], s[5:9], s[9:]], finish={"head": head, "count": 12}))

    c = {"name": "an empty segment changes nothing", "kind": "log", "whole": whole_log(s, head, 12)}
    cases.append(run_log(c, [s[:6], [], s[6:]], finish={"head": head, "count": 12}))

    c = {
        "name": "perception log one entry at a time",
        "kind": "log",
        "whole": whole_log(p, phead, 9),
    }
    cases.append(run_log(c, [[e] for e in p], finish={"head": phead, "count": 9}))

    c = {"name": "state sealed under a stateKey", "kind": "log", "whole": whole_log(s, head, 12)}
    cases.append(run_log(c, [s[:4], s[4:]], key=KEY, finish={"head": head, "count": 12}))

    c = {"name": "segments reordered", "kind": "log"}
    cases.append(run_log(c, [s[:4], s[8:], s[4:8]]))

    c = {"name": "middle segment dropped", "kind": "log"}
    cases.append(run_log(c, [s[:4], s[8:]]))

    c = {"name": "last segment dropped, caught at the signed head", "kind": "log"}
    cases.append(run_log(c, [s[:4], s[4:8]], finish={"head": head, "count": 12}))

    c = {"name": "stale head at the finish", "kind": "log"}
    cases.append(run_log(c, [s[:6], s[6:]], finish={"head": s[10]["entryHash"], "count": 12}))

    broken = copy.deepcopy(s)
    broken[6]["prevHash"] = s[4]["entryHash"]
    c = {
        "name": "hash link broken at a segment boundary",
        "kind": "log",
        "whole": whole_log(broken),
    }
    cases.append(run_log(c, [broken[:6], broken[6:9], broken[9:]]))

    edited = copy.deepcopy(s)
    edited[2]["severity"] = "critical"
    c = {"name": "an edit in the first segment sticks", "kind": "log", "whole": whole_log(edited)}
    cases.append(run_log(c, [edited[:5], edited[5:]]))

    c = {"name": "state rewritten to skip entries", "kind": "log"}
    cases.append(
        run_log(
            c,
            [s[:4], s[8:]],
            tamper={"before": 1, "set": {"nextSeq": 8, "lastHash": s[7]["entryHash"]}},
        )
    )

    c = {"name": "state from another stateKey", "kind": "log"}
    case = run_log(c, [s[:4]], key=KEY)
    # Feed the keyed state without the key.
    first = call("verify_log_segment", {"entries": s[:4], "stateKey": KEY})["state"]
    out = call("verify_log_segment", {"entries": s[4:], "state": first})
    case["segments"].append(s[4:])
    case["dropKeyBefore"] = 1
    case["expected"].append({"ok": out["ok"], "reason": out["reason"], "state": None})
    cases.append(case)

    history = [emb("a", 0, 100), emb("a", 10, 20), emb("b", 50, 60), emb("c", 200)]
    c = {"name": "fork across a segment boundary", "kind": "fork", "whole": whole_fork(history)}
    cases.append(run_fork(c, [history[:2], history[2:]]))

    clean = [emb("a", 0, 10), emb("b", 10, 20), emb("c", 20, 30), emb("d", 30)]
    c = {"name": "clean handovers", "kind": "fork", "whole": whole_fork(clean)}
    cases.append(run_fork(c, [clean[:1], clean[1:3], clean[3:]]))

    c = {
        "name": "the same history cut elsewhere ends at the same digest",
        "kind": "fork",
        "whole": whole_fork(clean),
    }
    cases.append(run_fork(c, [clean[:3], clean[3:]]))

    inverted = [emb("a", 0, 100), emb("b", 50, 40)]
    c = {
        "name": "an inverted window inside an open one",
        "kind": "fork",
        "whole": whole_fork(inverted),
    }
    cases.append(run_fork(c, [inverted[:1], inverted[1:]]))

    bad = history + [{"credentialSubject": {}, "validFrom": "2026-01-01T00:05:00Z"}]
    c = {"name": "a malformed entry after a fork", "kind": "fork", "whole": whole_fork(bad)}
    cases.append(run_fork(c, [bad[:3], bad[3:]]))

    c = {"name": "fork segments reordered", "kind": "fork"}
    cases.append(run_fork(c, [clean[2:], clean[:2]]))

    c = {"name": "fork state rewritten to hide a fork", "kind": "fork"}
    cases.append(
        run_fork(c, [history[:3], history[3:]], tamper={"before": 1, "set": {"conflict": None}})
    )

    out = {
        "description": (
            "Segmented verification: each case's segments fed in order through the "
            "core's segment entry points, the verdict and state expected after each, "
            "and the finish against a signed head. Every language must give the same."
        ),
        "cases": cases,
    }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "segment_vector.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(f"wrote {path} ({len(cases)} cases)")


if __name__ == "__main__":
    main()
