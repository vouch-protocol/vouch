"""A segment state is bound to the history it came from.

A long fork check or log check runs one segment at a time, carrying a small
sealed state between segments. These tests are the ways around that seal:
a genuine state from another history, and a state written by hand when no
``stateKey`` was given.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys

from vouch import _corecall

KEY = base64.b64encode(b"K" * 32).decode()


def _emb(body, valid_from, valid_until):
    return {"credentialSubject": {"body": body}, "validFrom": valid_from, "validUntil": valid_until}


A = _emb("body-A", "2026-01-01T00:00:00Z", "2026-12-31T00:00:00Z")
B = _emb("body-B", "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z")
OTHER = _emb("body-B", "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")


def _seg(embodiments, state=None, history=None, key=KEY):
    req = {"embodiments": embodiments}
    if state is not None:
        req["state"] = state
    if key is not None:
        req["stateKey"] = key
    if history is not None:
        req["historyId"] = history
    return _corecall.robotics("check_no_fork_segment", req)


def test_honest_segments_find_the_fork():
    assert _seg([A, B])["ok"] is False
    assert (
        _seg([B], _seg([A], history="robot-1/run-1")["state"], history="robot-1/run-1")["ok"]
        is False
    )


def test_a_state_from_another_history_is_refused():
    mine = _seg([A], history="robot-1/run-1")["state"]
    other = _seg([OTHER], history="robot-1/run-2")["state"]
    out = _seg([B], other, history="robot-1/run-1")
    assert out["ok"] is False
    assert out["state"] is None
    assert "another history" in out["reason"]
    # The honest state still finds the fork.
    assert _seg([B], mine, history="robot-1/run-1")["ok"] is False


def test_a_state_with_a_history_is_refused_when_none_is_named():
    mine = _seg([A], history="robot-1/run-1")["state"]
    assert _seg([B], mine)["state"] is None
    assert _seg([B], _seg([A])["state"], history="robot-1/run-1")["state"] is None


def test_the_history_id_cannot_be_edited():
    mine = _seg([A], history="robot-1/run-1")["state"]
    edited = dict(mine, history="robot-1/run-2")
    out = _seg([B], edited, history="robot-1/run-2")
    assert out["ok"] is False and out["state"] is None


def test_a_log_state_is_bound_to_its_history_through_the_finish():
    from vouch.profiles.robotics import SafetyEventLog

    log = SafetyEventLog()
    for i in range(4):
        log.append("incident", severity="info", details={"i": i}, timestamp="2026-01-01T00:00:00Z")
    entries = log.entries()
    first = _corecall.robotics(
        "verify_log_segment", {"entries": entries[:2], "stateKey": KEY, "historyId": "h1"}
    )
    assert first["ok"] is True
    refused = _corecall.robotics(
        "verify_log_segment",
        {"entries": entries[2:], "state": first["state"], "stateKey": KEY, "historyId": "h2"},
    )
    assert refused["ok"] is False and refused["state"] is None
    finish = _corecall.robotics(
        "finish_log_segments",
        {
            "state": first["state"],
            "head": log.head(),
            "count": 4,
            "stateKey": KEY,
            "historyId": "h2",
        },
    )
    assert finish["ok"] is False


def test_without_a_state_key_a_state_resumes_only_in_this_process(tmp_path):
    state = _seg([A], key=None)["state"]
    # The same process accepts its own state.
    assert _seg([B], state, key=None)["ok"] is False
    # Another process has another random key, so it refuses the state.
    script = (
        "import json,sys; from vouch import _corecall; "
        "s=json.loads(sys.argv[1]); "
        "out=_corecall.robotics('check_no_fork_segment', {'embodiments': [], 'state': s}); "
        "print(json.dumps(out['state'] is None))"
    )
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(sys.path))
    result = subprocess.run(
        [sys.executable, "-c", script, json.dumps(state)],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    assert result.stdout.strip() == "true"


def test_a_state_written_by_hand_under_the_old_fixed_key_is_refused():
    import hashlib
    import hmac

    from vouch.crypto.jcs import canonicalize

    old_key = hashlib.sha256(b"vouch-protocol robotics segment state v1").digest()
    body = {
        "v": 1,
        "kind": "log",
        "genesis": "uAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "nextSeq": 1000,
        "lastHash": "sha256:anything",
        "failure": None,
    }
    mac = hmac.new(old_key, canonicalize(body), hashlib.sha256).digest()
    forged = dict(body, check="u" + base64.urlsafe_b64encode(mac).decode().rstrip("="))
    out = _corecall.robotics(
        "finish_log_segments", {"state": forged, "head": "sha256:anything", "count": 1000}
    )
    assert out["ok"] is False


def test_the_python_checker_carries_the_history_id():
    from vouch.profiles.robotics.segments import ForkSegmentChecker

    first = ForkSegmentChecker(history_id="robot-1/run-1")
    first.feed([A])
    other = ForkSegmentChecker(state=first.state, history_id="robot-1/run-2")
    other.feed([B])
    assert other.verdict[0] is False
    same = ForkSegmentChecker(state=first.state, history_id="robot-1/run-1")
    same.feed([B])
    assert same.verdict[0] is False
    assert same.verdict[1] != other.verdict[1]
