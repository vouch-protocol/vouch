"""Segmented verification of long robotics logs and embodiment histories, and
the operator's input limits for the log checks.

The verdict after the last segment must equal the whole-log verdict, however
the log is cut; a reordered, dropped or tampered segment or state must fail.
"""

import base64
import copy
import io
import json
import os
import random
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, _corecall
from vouch.exceptions import PolicyError
from vouch.identity.root_of_trust import generate_did_key_identity
from vouch.policy import Policy, RoboticsPolicy
from vouch.profiles.robotics import (
    ForkSegmentChecker,
    LogSegmentVerifier,
    PerceptionLog,
    SafetyEventLog,
    build_blackbox_head,
    check_no_fork,
    check_no_fork_stream,
    verify_blackbox_chain,
    verify_chain_against_head,
    verify_log_stream,
    verify_perception_log,
    verify_safety_log,
)
from vouch.profiles.robotics.blackbox import GENESIS_PREV_HASH, BlackBoxLog

HERE = os.path.dirname(os.path.abspath(__file__))
VECTOR = os.path.join(HERE, "..", "test-vectors", "robotics", "segment_vector.json")
TS = "2026-01-01T00:00:00Z"


def safety_log(n, rng):
    log = SafetyEventLog()
    kinds = ["incident", "near_miss", "manual_override", "kill_switch", "maintenance"]
    for i in range(n):
        log.append(
            rng.choice(kinds),
            severity=rng.choice(["info", "low", "high"]),
            details={"i": i},
            timestamp=TS,
        )
    return log


def cuts(n, rng):
    points = sorted({0, n, *(rng.randint(0, n) for _ in range(rng.randint(0, 4)))})
    return list(zip(points, points[1:])) or [(0, 0)]


def damage(entries, rng):
    if not entries:
        return
    i = rng.randrange(len(entries))
    choice = rng.randrange(6)
    if choice == 2:
        entries[i]["timestamp"] = "2027-01-01T00:00:00Z"
    elif choice == 3:
        del entries[i]
    elif choice == 4:
        j = rng.randrange(len(entries))
        entries[i], entries[j] = entries[j], entries[i]
    elif choice == 5:
        entries[i]["prevHash"] = "zbroken"


# ---- the shared vector ------------------------------------------------------


def _vector_cases():
    with open(VECTOR, encoding="utf-8") as handle:
        return json.load(handle)["cases"]


@pytest.mark.parametrize("case", _vector_cases(), ids=lambda c: c["name"])
def test_segment_vector(case):
    log = case["kind"] == "log"
    state = None
    everything = []
    for k, seg in enumerate(case["segments"]):
        everything.extend(seg)
        tamper = case.get("tamper")
        if tamper and tamper["before"] == k and state is not None:
            state = {**state, **tamper["set"]}
        req = {"entries" if log else "embodiments": seg}
        if state is not None:
            req["state"] = state
        drop = case.get("dropKeyBefore")
        if case.get("stateKey") and (drop is None or k < drop):
            req["stateKey"] = case["stateKey"]
        out = _corecall.robotics("verify_log_segment" if log else "check_no_fork_segment", req)
        exp = case["expected"][k]
        assert out["ok"] == exp["ok"]
        assert out["reason"] == exp["reason"]
        if not log:
            assert out["conflict"] == exp["conflict"]
        if "state" in exp:
            assert out["state"] is None
        else:
            for f in ("nextSeq", "lastHash", "check") if log else ("count", "digest", "check"):
                assert out["state"][f] == exp[f], f
        state = out["state"]
    if "finish" in case:
        fin = case["finish"]
        req = {"state": state, "head": fin["head"], "count": fin["count"]}
        if case.get("stateKey"):
            req["stateKey"] = case["stateKey"]
        assert _corecall.robotics("finish_log_segments", req) == fin["expected"]
    if "whole" in case:
        whole = case["whole"]
        if log:
            assert verify_safety_log(everything) == (whole["ok"], whole["reason"])
        else:
            assert check_no_fork(everything) == (whole["ok"], whole["conflict"])
        last = case["expected"][-1]
        assert last["ok"] == whole["ok"]


# ---- property: any cut gives the whole-log verdict ---------------------------


def test_random_cuts_give_the_whole_log_verdict():
    rng = random.Random(20261204)
    for _ in range(120):
        log = safety_log(rng.randint(0, 25), rng)
        entries = log.entries()
        damage(entries, rng)
        whole = verify_safety_log(entries)
        v = LogSegmentVerifier()
        for a, b in cuts(len(entries), rng):
            v.feed(entries[a:b])
        assert v.verdict == whole
        head = entries[-1]["entryHash"] if entries else GENESIS_PREV_HASH
        assert v.finish(head=head, count=len(entries)) == verify_chain_against_head(
            entries, head=head, count=len(entries)
        )
        assert v.finish(head=head, count=len(entries) + 1) == verify_chain_against_head(
            entries, head=head, count=len(entries) + 1
        )


def _history(rng):
    out = []
    for start in sorted(rng.randint(0, 60) for _ in range(rng.randint(0, 12))):
        e = {
            "credentialSubject": {"body": rng.choice("abc")},
            "validFrom": (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=start))
            .isoformat()
            .replace("+00:00", "Z"),
        }
        r = rng.randrange(8)
        if r:
            end = start + (0 if r == 1 else -rng.randint(1, 5) if r == 2 else rng.randint(1, 20))
            e["validUntil"] = (
                (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=end))
                .isoformat()
                .replace("+00:00", "Z")
            )
        out.append(e)
    return out


def test_random_cuts_give_the_whole_fork_verdict():
    rng = random.Random(7)
    forks = 0
    for _ in range(300):
        h = _history(rng)
        whole = check_no_fork(h)
        c = ForkSegmentChecker()
        for a, b in cuts(len(h), rng):
            c.feed(h[a:b])
        if not h:
            c.feed([])
        assert c.verdict == whole, h
        forks += whole[1] is not None
    assert forks > 30


# ---- adversarial ------------------------------------------------------------


def test_reordered_dropped_and_broken_segments_fail():
    entries = safety_log(30, random.Random(1)).entries()
    good = LogSegmentVerifier()
    for seg in (entries[:10], entries[10:20], entries[20:]):
        good.feed(seg)
    assert good.verdict == (True, None)

    reordered = LogSegmentVerifier()
    reordered.feed(entries[:10])
    assert reordered.feed(entries[20:]) == (False, "entry 10 seq mismatch")
    # Once failed, the right segment does not repair it.
    assert reordered.feed(entries[10:20])[0] is False

    dropped_tail = LogSegmentVerifier()
    dropped_tail.feed(entries[:20])
    assert dropped_tail.finish(head=entries[-1]["entryHash"], count=30) == (
        False,
        "log has 20 entries, the signed head says 30",
    )

    broken = copy.deepcopy(entries)
    broken[20]["prevHash"] = broken[18]["entryHash"]
    v = LogSegmentVerifier()
    v.feed(broken[:20])
    assert v.feed(broken[20:]) == (False, "entry 20 prevHash does not link")


def test_a_tampered_state_is_refused():
    entries = safety_log(20, random.Random(2)).entries()
    v = LogSegmentVerifier()
    v.feed(entries[:5])
    forged = {**v.state, "nextSeq": 15, "lastHash": entries[14]["entryHash"]}
    resumed = LogSegmentVerifier(state=forged)
    ok, reason = resumed.feed(entries[15:])
    assert ok is False and "segment state was changed" in reason

    key = bytes(range(32))
    keyed = LogSegmentVerifier(state_key=key)
    keyed.feed(entries[:5])
    assert LogSegmentVerifier(state=keyed.state).feed(entries[5:])[0] is False
    assert LogSegmentVerifier(state=keyed.state, state_key=bytes(32)).feed(entries[5:])[0] is False
    assert LogSegmentVerifier(state=keyed.state, state_key=key).feed(entries[5:]) == (True, None)
    # A saved state survives a JSON round trip.
    saved = json.loads(json.dumps(keyed.state))
    assert LogSegmentVerifier(state=saved, state_key=key).feed(entries[5:]) == (True, None)
    assert LogSegmentVerifier(state_key=b"short").feed(entries)[0] is False


def test_fork_across_a_segment_boundary_and_hidden_forks():
    def e(body, start, end=None):
        d = {"credentialSubject": {"body": body}, "validFrom": f"2026-01-01T00:00:{start:02d}Z"}
        if end is not None:
            d["validUntil"] = f"2026-01-01T00:00:{end:02d}Z"
        return d

    h = [e("a", 0, 50), e("a", 5, 10), e("b", 30, 40), e("c", 55)]
    c = ForkSegmentChecker()
    c.feed(h[:2])
    assert c.feed(h[2:]) == (False, {"bodyA": "a", "bodyB": "b"})
    assert c.verdict == check_no_fork(h)
    hidden = ForkSegmentChecker(state={**c.state, "conflict": None})
    assert hidden.feed([])[0] is False
    assert "changed" in hidden.reason
    # Segments in the wrong order are refused, not passed.
    clean = [e("a", 0, 10), e("b", 10, 20), e("c", 20, 30), e("d", 30)]
    late = ForkSegmentChecker()
    late.feed(clean[2:])
    assert late.feed(clean[:2])[0] is False
    assert "validFrom order" in late.reason
    # A dropped segment shows in the count and the digest.
    full, part = ForkSegmentChecker(), ForkSegmentChecker()
    full.feed(clean[:2]), full.feed(clean[2:])
    part.feed(clean[:2]), part.feed(clean[3:])
    assert (full.count, part.count) == (4, 3)
    assert full.digest != part.digest


# ---- streaming helpers ------------------------------------------------------


def test_streams_from_a_file_and_an_iterator(tmp_path):
    log = PerceptionLog()
    for i in range(57):
        log.record(sensor_id="cam0", modality="camera", frame=f"f{i}".encode(), timestamp=TS)
    entries = log.entries()
    path = tmp_path / "perception.jsonl"
    path.write_text("".join(json.dumps(x) + "\n" for x in entries) + "\n", encoding="utf-8")
    assert verify_perception_log(entries) == (True, None)
    assert verify_log_stream(str(path), segment_size=10, head=log.head(), count=57) == (True, None)
    assert verify_log_stream(path, segment_size=7, head=log.head(), count=58)[0] is False
    assert verify_log_stream(iter(entries), segment_size=1000) == (True, None)
    with open(path, "rb") as handle:
        assert verify_log_stream(handle, segment_size=3) == (True, None)
    assert verify_log_stream(io.StringIO("{not json}\n"))[0] is False

    fork_path = tmp_path / "embodiments.jsonl"
    hist = [
        {
            "credentialSubject": {"body": "a"},
            "validFrom": "2026-01-01T00:00:00Z",
            "validUntil": "2026-01-01T00:01:00Z",
        },
        {"credentialSubject": {"body": "b"}, "validFrom": "2026-01-01T00:00:30Z"},
    ]
    fork_path.write_text("\n".join(json.dumps(x) for x in hist), encoding="utf-8")
    assert check_no_fork_stream(fork_path, segment_size=1) == check_no_fork(hist)
    assert check_no_fork_stream(iter([])) == (True, None)


def test_a_blackbox_log_finishes_against_its_signed_head():
    kp = generate_did_key_identity()
    robot = Signer(private_key=kp.private_key_jwk, did=kp.did)
    log = BlackBoxLog(os.urandom(32))
    for i in range(40):
        log.append("tick", {"i": i}, timestamp=TS)
    head = build_blackbox_head(robot, log, valid_from=datetime(2026, 1, 1, tzinfo=timezone.utc))
    entries = log.entries()
    assert verify_blackbox_chain(entries) == (True, None)
    ok = verify_log_stream(
        iter(entries), segment_size=9, head_credential=head, robot_public_key=kp.public_key_jwk
    )
    assert ok == (True, None)
    short = verify_log_stream(
        iter(entries[:30]), segment_size=9, head_credential=head, robot_public_key=kp.public_key_jwk
    )
    assert short[0] is False


# ---- the operator's limits ---------------------------------------------------


def test_policy_limits_load_and_reach_the_core():
    p = Policy.from_dict(
        {"version": 1, "robotics": {"maxInputBytes": 1 << 30, "maxItems": 2_000_000}}
    )
    assert p.robotics == RoboticsPolicy(max_input_bytes=1 << 30, max_items=2_000_000)
    assert Policy.from_dict({"version": 1}).robotics == RoboticsPolicy(64 * 1024 * 1024, 1_000_000)
    with pytest.raises(PolicyError, match="hard ceiling of 1073741824 bytes"):
        Policy.from_dict({"version": 1, "robotics": {"maxInputBytes": (1 << 30) + 1}})

    many = [0] * 1_000_001
    assert verify_safety_log(many)[1] == "json: a list holds more than 1000000 items"
    assert verify_safety_log(many, limits=p) == (False, "entry 0 is not an object")
    assert verify_safety_log(many, limits=p.robotics) == (False, "entry 0 is not an object")

    # The core refuses limits above its ceiling whatever the host passes.
    with pytest.raises(_corecall.CoreError, match="hard ceiling"):
        _corecall.robotics(
            "verify_safety_log", {"entries": []}, RoboticsPolicy(max_input_bytes=(1 << 30) + 1)
        )
    small = RoboticsPolicy(max_input_bytes=4096)
    entries = safety_log(40, random.Random(3)).entries()
    assert verify_safety_log(entries) == (True, None)
    assert verify_safety_log(entries, limits=small)[0] is False
    assert check_no_fork([], limits=p) == (True, None)
