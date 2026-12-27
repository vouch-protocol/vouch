"""The ROS 2 action gate's request rules: every accepted request is accepted
once, the action comes from the text the gate received, a planner's
post-quantum key is honoured, and the black-box file check reads entries
strictly."""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

import pytest

ROS2_PKG_DIR = Path(__file__).resolve().parents[1] / "integrations" / "ros2"
if str(ROS2_PKG_DIR) not in sys.path:
    sys.path.insert(0, str(ROS2_PKG_DIR))

from vouch import Signer, generate_identity  # noqa: E402
from vouch_ros2 import core as g  # noqa: E402


@pytest.fixture(autouse=True)
def _quiet_logs():
    """Silence logging for these tests only; a module-level disable would
    hide log records from every test that runs after collection."""
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


ACT = {"action_id": "a1", "task": "pick", "speed_mps": 0.1}


def _parties():
    rk = generate_identity()
    pk = generate_identity()
    return rk, Signer.from_keypair(rk), pk, Signer.from_keypair(pk)


def _gate(rk, rs, verifier):
    return g.ActionGateCore(
        signer=rs,
        robot_did=rk.did,
        scope={"maxSpeedMps": 0.5},
        model_name="m",
        weights_hash="sha256:" + "0" * 64,
        safety_policy="p",
        request_verifier=verifier,
        clock=lambda: "10:00",
    )


def test_a_request_lifetime_above_the_replay_window_is_refused_at_start():
    rk, _rs, pk, _ps = _parties()
    with pytest.raises(g.ActionGateError, match="at most 43200"):
        g.RequestVerifier(
            trusted_planners={pk.did: ""}, robot_did=rk.did, max_valid_seconds=14 * 3600
        )
    g.RequestVerifier(trusted_planners={pk.did: ""}, robot_did=rk.did, max_valid_seconds=12 * 3600)


def test_a_long_lived_request_is_accepted_once():
    rk, rs, pk, ps = _parties()
    v = g.RequestVerifier(
        trusted_planners={pk.did: ""}, robot_did=rk.did, max_valid_seconds=12 * 3600
    )
    gate = _gate(rk, rs, v)
    req = json.dumps(
        g.sign_action_request(ps, robot_did=rk.did, action=ACT, valid_seconds=12 * 3600 - 100)
    )
    assert gate.evaluate(req).allowed is True
    assert gate.evaluate(req).allowed is False


@pytest.mark.parametrize("first", ["0.1", "9.0"])
def test_a_member_named_twice_is_refused(first):
    rk, rs, pk, ps = _parties()
    gate = _gate(rk, rs, g.RequestVerifier(trusted_planners={pk.did: ""}, robot_did=rk.did))
    text = json.dumps(g.sign_action_request(ps, robot_did=rk.did, action=ACT))
    doubled = text.replace('"speed_mps": 0.1', f'"speed_mps": {first}, "speed_mps": 0.1')
    assert doubled != text
    assert gate.evaluate(doubled).allowed is False


def test_bytes_that_are_not_utf8_are_refused():
    rk, rs, pk, ps = _parties()
    gate = _gate(rk, rs, g.RequestVerifier(trusted_planners={pk.did: ""}, robot_did=rk.did))
    text = json.dumps(g.sign_action_request(ps, robot_did=rk.did, action=ACT))
    assert gate.evaluate(text.encode()).allowed is True
    bad = json.dumps(g.sign_action_request(ps, robot_did=rk.did, action=ACT)).encode() + b"\xff"
    assert gate.evaluate(bad).allowed is False


def test_a_planners_post_quantum_key_is_required_and_checked():
    rk = generate_identity()
    rs = Signer.from_keypair(rk)
    pqk = generate_identity(post_quantum=True)
    pqs = Signer.from_keypair(pqk)
    intent = {
        "action": "actuate",
        "target": rk.did,
        "resource": g.DEFAULT_REQUEST_RESOURCE,
        "physicalAction": ACT,
    }
    # No ML-DSA-44 key configured: a hybrid request gets the fixed reason.
    plain = _gate(rk, rs, g.RequestVerifier(trusted_planners={pqk.did: ""}, robot_did=rk.did))
    d = plain.evaluate(json.dumps(pqs.sign_post_quantum(intent=intent, valid_seconds=30)))
    assert d.allowed is False and d.reasons == [g.REQUEST_NO_PQ_KEY]
    # With the key: the proof set verifies, a corrupted or stripped one does not.
    keys = {pqk.did: pqk.mldsa44_keypair()[0]}

    def fresh_gate():
        v = g.RequestVerifier(
            trusted_planners={pqk.did: ""}, robot_did=rk.did, post_quantum_keys=keys
        )
        return _gate(rk, rs, v)

    assert (
        fresh_gate()
        .evaluate(json.dumps(pqs.sign_post_quantum(intent=intent, valid_seconds=30)))
        .allowed
    )
    bad = pqs.sign_post_quantum(intent=intent, valid_seconds=30)
    for p in bad["proof"]:
        if p["cryptosuite"] != "eddsa-jcs-2022":
            p["proofValue"] = p["proofValue"][:-8] + "AAAAAAAA"
    assert fresh_gate().evaluate(json.dumps(bad)).allowed is False
    stripped = pqs.sign_post_quantum(intent=intent, valid_seconds=30)
    stripped["proof"] = [p for p in stripped["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"][0]
    assert fresh_gate().evaluate(json.dumps(stripped)).allowed is False


def _file(tmp_path, entries, name="log.jsonl"):
    path = tmp_path / name
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries))
    return str(path)


def _rehash(entries, start):
    for i in range(start, len(entries)):
        if i:
            entries[i]["prevHash"] = entries[i - 1]["entryHash"]
        entries[i]["entryHash"] = g._blackbox_entry_hash(entries[i])


@pytest.mark.parametrize("index, value", [(1, True), (1, 1.0), (0, False)])
def test_the_blackbox_file_check_compares_seq_as_a_whole_number(tmp_path, index, value):
    from vouch.profiles.robotics import BlackBoxLog

    log = BlackBoxLog(key=os.urandom(32))
    for i in range(3):
        log.append(f"ev{i}", {"i": i})
    entries = log.entries()
    assert g.verify_blackbox_file(_file(tmp_path, entries))[0] is True
    entries[index]["seq"] = value
    _rehash(entries, index)
    ok, problem, _, _ = g.verify_blackbox_file(_file(tmp_path, entries))
    assert ok is False and "sequence" in problem


def test_the_blackbox_file_check_refuses_a_member_named_twice(tmp_path):
    from vouch.profiles.robotics import BlackBoxLog

    log = BlackBoxLog(key=os.urandom(32))
    log.append("ev0", {"i": 0})
    line = json.dumps(log.entries()[0], sort_keys=True)
    path = tmp_path / "dup.jsonl"
    path.write_text('{"event":"actuation_allowed",' + line[1:] + "\n")
    assert g.verify_blackbox_file(str(path))[0] is False
    path.write_bytes(line.encode() + b"\xff\n")
    assert g.verify_blackbox_file(str(path))[0] is False
