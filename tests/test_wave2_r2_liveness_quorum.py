"""Quorum mode: vitals services run apart (separate instances, separate processes,
separate servers) each build the same live pass body for one heartbeat, so the
copies they sign on their own pass the quorum check, 2-of-2 and 2-of-3."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

import vouch
from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.heartbeat.session import HeartbeatError, HeartbeatSession
from vouch.heartbeat.vitals import HeartbeatVitals
from _agent_call import agent_call as verify_agent_call  # noqa: E402
from vouch.heartbeat.live_pass import verify_live_pass, verify_live_pass_quorum
from vouch.credential import sign_live_pass

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)


def did_key_identity():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    did = "did:key:" + multikey.encode_ed25519_public(raw)
    return Signer(private_key=kp.private_key_jwk, did=did), kp.private_key_jwk


def did_key_signer() -> Signer:
    return did_key_identity()[0]


def member(signer, members, offset=0.0, **kw):
    """A vitals service of the quorum with its own clock (they never agree)."""
    return HeartbeatVitals(
        vitals_did=signer.did,
        quorum_members=[m.did for m in members],
        clock=lambda: T0 + timedelta(seconds=offset),
        **kw,
    )


def heartbeat(agent, vitals_services, at=T0):
    session = HeartbeatSession(
        subject_did=agent.did, signer=agent, audience=[v.did for v in vitals_services]
    )
    return session, session.build_request(now=at).to_dict()


def copy_from(vitals, signer, hb):
    result = vitals.validate(hb)
    assert result.ok, result.reasons
    return sign_live_pass(result.live_pass, signer)


def test_two_vitals_run_apart_make_a_2_of_2_quorum():
    agent, a, b = did_key_signer(), did_key_signer(), did_key_signer()
    va, vb = member(a, [a, b]), member(b, [a, b], offset=7)
    _, hb = heartbeat(agent, [a, b])
    ca, cb = copy_from(va, a, hb), copy_from(vb, b, hb)
    at = T0 + timedelta(seconds=10)
    assert verify_live_pass_quorum([ca, cb], [a.did, b.did], 2, at_time=at) == (
        True,
        "live_pass_ok",
    )
    # Each copy also verifies alone, under its own vitals service's key.
    assert verify_live_pass(ca, a.did, at_time=at)[0]
    assert verify_live_pass(cb, b.did, at_time=at)[0]
    cred = agent.sign(action="read", target="t", resource="https://x.example/r", valid_from=T0)
    verdict = verify_agent_call(
        cred,
        live_pass=[ca, cb],
        expected_vitals=[a.did, b.did],
        at_time=at,
        replay_store=False,
    )
    assert verdict.ok, verdict.reasons


def test_two_of_three_vitals_make_the_quorum_when_one_is_down():
    agent, a, b, c = (did_key_signer() for _ in range(4))
    trio = [a, b, c]
    va, vc = member(a, trio, offset=-1), member(c, trio, offset=11)
    _, hb = heartbeat(agent, trio)
    copies = [copy_from(va, a, hb), copy_from(vc, c, hb)]
    at = T0 + timedelta(seconds=12)
    expected = [x.did for x in trio]
    assert verify_live_pass_quorum(copies, expected, 2, at_time=at)[0]
    assert verify_live_pass_quorum(copies, expected, 3, at_time=at) == (
        False,
        "live_pass_quorum_not_met:2<3",
    )
    assert verify_live_pass_quorum(copies[:1], expected, 2, at_time=at) == (
        False,
        "live_pass_quorum_not_met:1<2",
    )


def test_a_resend_gets_the_same_live_pass_body():
    agent, a, b = did_key_signer(), did_key_signer(), did_key_signer()
    va = member(a, [a, b], offset=5)
    session, hb = heartbeat(agent, [a, b])
    first = va.validate(hb).live_pass
    resend = session.retry_request(now=T0 + timedelta(seconds=5)).to_dict()
    again = va.validate(resend).live_pass
    assert again == first
    # A vitals service that only ever saw the resend is a different send: its copy
    # differs, so the quorum refuses rather than mixes them.
    vb = member(b, [a, b], offset=5)
    late = sign_live_pass(vb.validate(resend).live_pass, b)
    early = sign_live_pass(first, a)
    at = T0 + timedelta(seconds=10)
    assert verify_live_pass_quorum([early, late], [a.did, b.did], 2, at_time=at) == (
        False,
        "live_pass_copies_differ",
    )


def test_vitals_set_up_differently_never_combine():
    agent, a, b = did_key_signer(), did_key_signer(), did_key_signer()
    va = member(a, [a, b])
    vb = member(b, [a, b], initial_trust=0.9)
    _, hb = heartbeat(agent, [a, b])
    copies = [copy_from(va, a, hb), copy_from(vb, b, hb)]
    at = T0 + timedelta(seconds=5)
    assert verify_live_pass_quorum(copies, [a.did, b.did], 2, at_time=at) == (
        False,
        "live_pass_copies_differ",
    )


def test_quorum_members_must_name_this_vitals_and_another():
    a, b = did_key_signer(), did_key_signer()
    with pytest.raises(HeartbeatError):
        HeartbeatVitals(vitals_did=a.did, quorum_members=[b.did, "did:web:c.example"])
    with pytest.raises(HeartbeatError):
        HeartbeatVitals(vitals_did=a.did, quorum_members=[a.did])
    with pytest.raises(HeartbeatError):
        HeartbeatVitals(vitals_did=a.did, quorum_members=[a.did, ""])


_CHILD = r"""
import json, sys
from datetime import datetime, timedelta, timezone
from vouch import Signer
from vouch.heartbeat.vitals import HeartbeatVitals
from vouch.credential import sign_live_pass
job = json.loads(sys.stdin.read())
now = datetime.fromisoformat(job["now"])
vitals = HeartbeatVitals(
    vitals_did=job["did"], quorum_members=job["members"], clock=lambda: now,
    require_post_quantum=False,
)
result = vitals.validate(job["heartbeat"])
if not result.ok:
    print(json.dumps({"error": result.reasons}))
    sys.exit(3)
signer = Signer(private_key=job["jwk"], did=job["did"])
print(json.dumps(sign_live_pass(result.live_pass, signer, post_quantum=False)))
"""


def _run_vitals_process(did, jwk, members, hb, now):
    package_root = os.path.dirname(os.path.dirname(os.path.abspath(vouch.__file__)))
    env = dict(os.environ)
    env["PYTHONPATH"] = package_root + os.pathsep + env.get("PYTHONPATH", "")
    job = {"did": did, "jwk": jwk, "members": members, "heartbeat": hb, "now": now.isoformat()}
    done = subprocess.run(
        [sys.executable, "-c", _CHILD],
        input=json.dumps(job),
        capture_output=True,
        text=True,
        env=env,
        cwd=package_root,
        timeout=120,
    )
    assert done.returncode == 0, done.stderr[-2000:] + done.stdout[-500:]
    return json.loads(done.stdout)


def test_separate_processes_make_a_2_of_3_quorum():
    agent = did_key_signer()
    ids = [did_key_identity() for _ in range(3)]
    members = [s.did for s, _ in ids]
    session = HeartbeatSession(subject_did=agent.did, signer=agent, audience=members)
    hb = session.build_request(now=T0).to_dict()
    copies = [
        _run_vitals_process(ids[0][0].did, ids[0][1], members, hb, T0 + timedelta(seconds=2)),
        _run_vitals_process(ids[2][0].did, ids[2][1], members, hb, T0 + timedelta(seconds=9)),
    ]
    at = T0 + timedelta(seconds=15)
    assert verify_live_pass_quorum(copies, members, 2, at_time=at) == (True, "live_pass_ok")
    cred = agent.sign(action="read", target="t", resource="https://x.example/r", valid_from=T0)
    verdict = verify_agent_call(
        cred,
        live_pass=copies,
        expected_vitals=members,
        live_pass_threshold=2,
        at_time=at,
        replay_store=False,
    )
    assert verdict.ok, verdict.reasons


def test_two_vitals_services_run_apart_make_a_2_of_2_quorum(tmp_path):
    pytest.importorskip("fastapi", reason="fastapi not installed")
    from fastapi.testclient import TestClient

    from vouch.servers.vitals.server import create_vitals_app

    agent, a, b = did_key_signer(), did_key_signer(), did_key_signer()
    apps = [
        create_vitals_app(member(a, [a, b]), a),
        create_vitals_app(member(b, [a, b], offset=4), b),
    ]
    clients = [TestClient(app, base_url="http://127.0.0.1:8088") for app in apps]
    assert clients[0].get("/healthz").json()["quorum"] == sorted([a.did, b.did])
    _, hb = heartbeat(agent, [a, b])
    copies = []
    for client in clients:
        answer = client.post("/heartbeat", json=hb)
        assert answer.status_code == 200, answer.json()
        copies.append(answer.json()["livePass"])
    at = T0 + timedelta(seconds=6)
    assert verify_live_pass_quorum(copies, [a.did, b.did], 2, at_time=at) == (
        True,
        "live_pass_ok",
    )
