"""Tests for the reference vitals service HTTP transport (vouch/servers/vitals/server.py)."""

import pytest
from _heartbeat_keys import resolve, signed_session  # noqa: E402

pytest.importorskip("fastapi", reason="fastapi not installed")
from fastapi.testclient import TestClient

from vouch import Signer, generate_identity
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.vitals import HeartbeatVitals
from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumVitals
from vouch.crypto import data_integrity
from vouch.profiles.media.attribution import _pub_from_jwk  # reuse the Ed25519 JWK -> pubkey helper
from vouch.servers.vitals.server import create_vitals_app

AGENT_DID = "did:web:agent.example.com"
# The server's own vitals service: the signer_identity fixture's DID. A server signs
# only live passes its own vitals service issues, so it is one of the quorum.
SERVER_DID = "did:web:vitals.example.com"


@pytest.fixture
def signer_identity():
    ident = generate_identity(domain="vitals.example.com")
    return ident, Signer(private_key=ident.private_key_jwk, did=ident.did)


def _quorum():
    dids = [SERVER_DID, "did:web:v2.example.com", "did:web:v3.example.com"]
    vitals_services = [
        QuorumVitals(vitals=HeartbeatVitals(key_resolver=resolve, vitals_did=did)) for did in dids
    ]
    return HeartbeatQuorum(vitals_services=vitals_services, threshold=2)  # 2-of-3


@pytest.fixture
def client(signer_identity):
    _, signer = signer_identity
    app = create_vitals_app(coordinator=_quorum(), signer=signer)
    return TestClient(app)


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["ok"] is True


def test_heartbeat_issues_signed_live_pass(client, signer_identity):
    ident, _ = signer_identity
    req = signed_session(AGENT_DID).build_request().to_dict()
    r = client.post("/heartbeat", json=req)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    live_pass = body["live_pass"]
    assert "proof" in live_pass
    # The live pass proof verifies against the vitals service server's public key.
    assert data_integrity.verify_proof(live_pass, _pub_from_jwk(ident.public_key_jwk))
    assert len(body["approving_dids"]) >= 2  # 2-of-3 quorum met


def test_live_pass_published_with_cache_headers(client):
    req = signed_session(AGENT_DID).build_request().to_dict()
    client.post("/heartbeat", json=req)
    r = client.get(f"/live-passes/{AGENT_DID}/{req['session_id']}")
    assert r.status_code == 200
    assert "ETag" in r.headers
    assert "max-age" in r.headers.get("Cache-Control", "")
    # Conditional GET returns 304.
    etag = r.headers["ETag"]
    r2 = client.get(
        f"/live-passes/{AGENT_DID}/{req['session_id']}",
        headers={"If-None-Match": etag},
    )
    assert r2.status_code == 304


def test_live_pass_404_when_absent(client):
    r = client.get(f"/live-passes/{AGENT_DID}/no-such-session")
    assert r.status_code == 404


def test_session_status_reflects_live_pass(client):
    req = signed_session(AGENT_DID).build_request().to_dict()
    sid = req["session_id"]
    before = client.get(f"/sessions/{AGENT_DID}/{sid}").json()
    assert before["has_active_live_pass"] is False
    client.post("/heartbeat", json=req)
    after = client.get(f"/sessions/{AGENT_DID}/{sid}").json()
    assert after["has_active_live_pass"] is True
    assert after["revoked"] is False


def test_revoked_did_is_blocked(authed_client):
    client = authed_client
    sess = signed_session(AGENT_DID)
    # First heartbeat works.
    assert client.post("/heartbeat", json=sess.build_request().to_dict()).json()["ok"]
    # Revoke the agent (an authorized revocation).
    rv = client.post(
        "/revoke",
        json={"did": AGENT_DID, "reason": "key leaked"},
        headers={"Authorization": f"Bearer {REVOKE_TOKEN}"},
    )
    assert rv.status_code == 200 and rv.json()["revoked"] is True
    # Next heartbeat is refused with 403.
    r = client.post("/heartbeat", json=sess.build_request().to_dict())
    assert r.status_code == 403 and r.json()["revoked"] is True


def test_missing_fields_rejected(client):
    r = client.post("/heartbeat", json={"foo": "bar"})
    assert r.status_code == 400


def test_replayed_heartbeat_rejected(client):
    req = signed_session(AGENT_DID).build_request().to_dict()
    assert client.post("/heartbeat", json=req).json()["ok"] is True
    # Replaying the exact same request is stale; quorum should not approve.
    # The refusal is a 4xx with its reasons.
    replay = client.post("/heartbeat", json=req)
    assert replay.status_code == 422
    assert replay.json()["ok"] is False


def test_single_vitals_coordinator(signer_identity):
    _, signer = signer_identity
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=resolve, vitals_did=SERVER_DID),
        signer=signer,
    )
    c = TestClient(app)
    req = signed_session(AGENT_DID).build_request().to_dict()
    body = c.post("/heartbeat", json=req).json()
    assert body["ok"] is True
    assert "reasons" in body  # single-vitals result shape


# ---------------------------------------------------------------------------
# /revoke requires authentication
# ---------------------------------------------------------------------------

REVOKE_TOKEN = "test-only-revoke-token"  # test value, not a secret


@pytest.fixture
def authed_client(signer_identity):
    _, signer = signer_identity
    app = create_vitals_app(coordinator=_quorum(), signer=signer, revoke_token=REVOKE_TOKEN)
    return TestClient(app)


def test_unauthenticated_revoke_is_refused(authed_client):
    r = authed_client.post("/revoke", json={"did": AGENT_DID, "reason": "prank"})
    assert r.status_code == 401
    status = authed_client.get(f"/sessions/{AGENT_DID}/any").json()
    assert status["revoked"] is False


def test_revoke_with_wrong_token_is_refused(authed_client):
    r = authed_client.post(
        "/revoke",
        json={"did": AGENT_DID},
        headers={"Authorization": "Bearer not-the-token"},
    )
    assert r.status_code == 401
    assert authed_client.get(f"/sessions/{AGENT_DID}/any").json()["revoked"] is False


def test_revoke_with_token_succeeds(authed_client):
    r = authed_client.post(
        "/revoke",
        json={"did": AGENT_DID, "reason": "key leaked"},
        headers={"Authorization": f"Bearer {REVOKE_TOKEN}"},
    )
    assert r.status_code == 200 and r.json()["revoked"] is True


def test_revoke_is_disabled_when_no_credential_is_configured(client):
    r = client.post("/revoke", json={"did": AGENT_DID})
    assert r.status_code == 403
    assert r.json()["error"] == "revocation_not_enabled"
    assert client.get(f"/sessions/{AGENT_DID}/any").json()["revoked"] is False


# ---------------------------------------------------------------------------
# Request limits
# ---------------------------------------------------------------------------


def _small_app(signer, **kwargs):
    return TestClient(create_vitals_app(coordinator=_quorum(), signer=signer, **kwargs))


def test_body_over_the_limit_gets_413(signer_identity):
    _, signer = signer_identity
    client = _small_app(signer, max_body_bytes=2048)
    r = client.post(
        "/heartbeat",
        content=b"{" + b" " * 4096 + b"}",
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 413 and r.json()["reasons"] == ["body_too_large"]
    r = client.post(
        "/heartbeat",
        content=iter([b"{" + b" " * 1500, b" " * 1500 + b"}"]),
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 413
    # A normal heartbeat is well under the limit.
    req = signed_session(AGENT_DID).build_request().to_dict()
    assert client.post("/heartbeat", json=req).json()["ok"] is True


def test_too_many_action_leaf_hashes_gets_400(signer_identity):
    _, signer = signer_identity
    client = _small_app(signer, max_action_leaf_hashes=3)
    session = signed_session(AGENT_DID)
    for i in range(4):
        session.record_action(b"act %d" % i)
    r = client.post("/heartbeat", json=session.build_request().to_dict())
    assert r.status_code == 400 and r.json()["reasons"] == ["too_many_action_leaf_hashes"]


@pytest.mark.parametrize(
    "body",
    [
        {"subject_did": ["x"], "session_id": "s"},
        {"subject_did": {"a": 1}, "session_id": "s"},
        {"subject_did": AGENT_DID, "session_id": 12},
        {"subject_did": AGENT_DID, "session_id": "s" * 257},
        {"subject_did": AGENT_DID, "session_id": "s", "canaryCommitment": "u" + "A" * 200},
    ],
)
def test_bad_fields_get_400_not_500(client, body):
    assert client.post("/heartbeat", json=body).status_code == 400


@pytest.mark.parametrize("raw", [b"[1, 2]", b'"text"', b"{not json", b"[" * 100000])
def test_bodies_that_are_not_objects_get_400(client, raw):
    r = client.post("/heartbeat", content=raw, headers={"content-type": "application/json"})
    assert r.status_code == 400


@pytest.mark.parametrize("body", [[AGENT_DID], {"did": ["x"]}, {"did": AGENT_DID, "reason": 5}])
def test_malformed_revoke_bodies_get_400(authed_client, body):
    r = authed_client.post(
        "/revoke", json=body, headers={"Authorization": f"Bearer {REVOKE_TOKEN}"}
    )
    assert r.status_code == 400


def test_large_revoke_body_gets_413(authed_client):
    r = authed_client.post(
        "/revoke",
        content=b'{"did":"' + b"x" * 20000 + b'"}',
        headers={"Authorization": f"Bearer {REVOKE_TOKEN}", "content-type": "application/json"},
    )
    assert r.status_code == 413


# ---------------------------------------------------------------------------
# Live pass lifetime
# ---------------------------------------------------------------------------


def _clocked_client(signer):
    from datetime import datetime, timezone

    now = [datetime.now(timezone.utc).replace(microsecond=0)]
    vitals = HeartbeatVitals(
        key_resolver=resolve,
        vitals_did=SERVER_DID,
        live_pass_valid_seconds=120,
        clock=lambda: now[0],
    )
    return TestClient(create_vitals_app(coordinator=vitals, signer=signer)), now


def test_expired_live_pass_is_inactive_and_not_served(signer_identity):
    from datetime import timedelta

    _, signer = signer_identity
    client, now = _clocked_client(signer)
    session = signed_session(AGENT_DID)
    req = session.build_request(now=now[0]).to_dict()
    assert client.post("/heartbeat", json=req).json()["ok"] is True
    path = f"{AGENT_DID}/{req['session_id']}"
    assert client.get(f"/sessions/{path}").json()["has_active_live_pass"] is True
    now[0] += timedelta(seconds=110)
    r = client.get(f"/live-passes/{path}")
    # Caches may keep it only for the 10 seconds it has left.
    assert r.status_code == 200 and "max-age=10," in r.headers["Cache-Control"]
    now[0] += timedelta(seconds=11)
    assert client.get(f"/sessions/{path}").json()["has_active_live_pass"] is False
    assert client.get(f"/live-passes/{path}").status_code == 404


def test_a_quorum_session_lapses_when_the_threshold_cannot_be_met(client):
    req = signed_session(AGENT_DID).build_request().to_dict()
    assert client.post("/heartbeat", json=req).json()["ok"] is True
    path = f"{AGENT_DID}/{req['session_id']}"
    quorum = client.app.state.coordinator
    first = quorum.vitals_services[0].vitals
    key = first._session_key(AGENT_DID, req["session_id"])
    first.store.put(key, {**first.store.get(key), "lapsed": True})
    assert client.get(f"/sessions/{path}").json()["lapsed"] is False  # 2 of 3 still hold it
    second = quorum.vitals_services[1].vitals
    second.store.put(key, {**second.store.get(key), "lapsed": True})
    status = client.get(f"/sessions/{path}").json()
    assert status["lapsed"] is True and status["has_active_live_pass"] is False
    assert client.get(f"/live-passes/{path}").status_code == 404


# ---------------------------------------------------------------------------
# Event loops and threads (Python 3.9 made asyncio locks at construction)
# ---------------------------------------------------------------------------


def _in_a_thread(work):
    import threading

    box = {}

    def run():
        try:
            box["value"] = work()
        except BaseException as e:  # noqa: BLE001 - handed back below
            box["error"] = e

    thread = threading.Thread(target=run)
    thread.start()
    thread.join(30)
    if "error" in box:
        raise box["error"]
    return box["value"]


def test_the_app_can_be_made_on_a_thread_with_no_event_loop(signer_identity):
    _, signer = signer_identity
    app = _in_a_thread(lambda: create_vitals_app(coordinator=_quorum(), signer=signer))
    client = TestClient(app)
    req = signed_session(AGENT_DID).build_request().to_dict()
    assert client.post("/heartbeat", json=req).json()["ok"] is True
    assert client.get(f"/sessions/{AGENT_DID}/{req['session_id']}").json()["revoked"] is False


def test_the_memory_stores_work_across_event_loops_and_threads():
    import asyncio

    from vouch.replay import MemoryNonceTracker
    from vouch.status.registry import HTTPRevocationStore, MemoryRevocationStore, RevocationRecord

    store = _in_a_thread(MemoryRevocationStore)
    record = RevocationRecord(did=AGENT_DID, revoked_at=1, reason="test")
    asyncio.run(store.add_revocation(record))
    assert asyncio.run(store.is_revoked(AGENT_DID)) is True
    assert _in_a_thread(lambda: asyncio.run(store.is_revoked(AGENT_DID))) is True
    assert asyncio.run(store.remove_revocation(AGENT_DID)) is True

    tracker = _in_a_thread(MemoryNonceTracker)
    asyncio.run(tracker.mark_used("jti-1", 2**40))
    assert asyncio.run(tracker.is_used("jti-1")) is True
    assert _in_a_thread(lambda: asyncio.run(tracker.is_used("jti-1"))) is True
    assert asyncio.run(tracker.cleanup_expired()) == 0

    remote = _in_a_thread(HTTPRevocationStore)

    def none(domain):
        return []

    remote._fetch_revocations = none
    assert asyncio.run(remote.is_revoked("did:web:x.example")) is False
    assert asyncio.run(remote.is_revoked("did:web:y.example")) is False


# ---------------------------------------------------------------------------
# Malformed heartbeats and revoke tokens
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("issued_at", [5, None, [], {}, True])
def test_an_issued_at_that_is_not_a_string_is_a_bad_request(signer_identity, issued_at):
    _, signer = signer_identity
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=resolve, vitals_did=SERVER_DID),
        signer=signer,
    )
    req = signed_session(AGENT_DID).build_request().to_dict()
    req["issued_at"] = issued_at
    r = TestClient(app, raise_server_exceptions=False).post("/heartbeat", json=req)
    assert r.status_code == 400
    assert r.json()["reasons"] == ["issued_at_must_be_a_string"]


@pytest.mark.parametrize("issued_at", ["0001-01-01T00:00:00+01:00", "not a time", ""])
def test_an_unreadable_issued_at_is_refused_not_a_500(signer_identity, issued_at):
    _, signer = signer_identity
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=resolve, vitals_did=SERVER_DID),
        signer=signer,
    )
    req = signed_session(AGENT_DID).build_request().to_dict()
    req["issued_at"] = issued_at
    r = TestClient(app, raise_server_exceptions=False).post("/heartbeat", json=req)
    assert r.status_code == 422
    body = r.json()
    assert body["ok"] is False and body["reasons"][0].startswith("schema_invalid:issued_at")


@pytest.mark.parametrize("issued_at", [5, None, [], {}, "0001-01-01T00:00:00+01:00"])
def test_the_vitals_itself_refuses_an_unreadable_issued_at(issued_at):
    """Library callers (and quorums) get a schema error, never an exception."""
    req = signed_session(AGENT_DID).build_request().to_dict()
    req["issued_at"] = issued_at
    result = HeartbeatVitals(key_resolver=resolve, vitals_did="did:web:v.example").validate(req)
    assert result.ok is False and result.reasons[0].startswith("schema_invalid:issued_at")


@pytest.mark.parametrize("token", ["töken", " padded", "padded ", "tab\there", "", "nl\n"])
def test_a_revoke_token_that_could_never_match_is_refused(signer_identity, token):
    _, signer = signer_identity
    with pytest.raises(ValueError, match="printable ASCII"):
        create_vitals_app(coordinator=_quorum(), signer=signer, revoke_token=token)


def test_a_revoke_token_with_an_inner_space_still_matches(signer_identity):
    _, signer = signer_identity
    client = TestClient(
        create_vitals_app(coordinator=_quorum(), signer=signer, revoke_token="two words")
    )
    r = client.post(
        "/revoke", json={"did": AGENT_DID}, headers={"Authorization": "Bearer two words"}
    )
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# A revocation registry that cannot answer refuses, with a plain JSON answer
# ---------------------------------------------------------------------------


class _DownRegistry:
    """A registry whose store is unreachable."""

    async def is_revoked(self, did):
        from vouch.status.registry import RevocationUnavailable

        raise RevocationUnavailable("revocation store unavailable")

    async def revoke(self, **kwargs):
        raise ConnectionError("store down")


@pytest.fixture
def down_client(signer_identity):
    _, signer = signer_identity
    app = create_vitals_app(
        coordinator=_quorum(),
        signer=signer,
        revocation=_DownRegistry(),
        revoke_token=REVOKE_TOKEN,
    )
    return TestClient(app, raise_server_exceptions=False)


def test_heartbeat_is_refused_when_revocation_is_unavailable(down_client):
    req = signed_session(AGENT_DID).build_request().to_dict()
    r = down_client.post("/heartbeat", json=req)
    assert r.status_code == 503
    assert r.json() == {"ok": False, "reasons": ["revocation_unavailable"]}


def test_session_status_reports_no_active_live_pass_when_unavailable(down_client):
    r = down_client.get(f"/sessions/{AGENT_DID}/any")
    assert r.status_code == 200
    body = r.json()
    assert body["has_active_live_pass"] is False
    assert body["revoked"] is None and body["error"] == "revocation_unavailable"


def test_live_pass_is_not_served_when_unavailable(signer_identity):
    _, signer = signer_identity
    registry = _FlakyRegistry()
    app = create_vitals_app(coordinator=_quorum(), signer=signer, revocation=registry)
    client = TestClient(app, raise_server_exceptions=False)
    req = signed_session(AGENT_DID).build_request().to_dict()
    assert client.post("/heartbeat", json=req).status_code == 200
    registry.down = True
    r = client.get(f"/live-passes/{AGENT_DID}/{req['session_id']}")
    assert r.status_code == 503 and r.json() == {"error": "revocation_unavailable"}
    assert "proof" not in r.text


def test_revoke_that_cannot_be_recorded_is_a_clean_answer(down_client):
    r = down_client.post(
        "/revoke",
        json={"did": AGENT_DID, "reason": "leak"},
        headers={"Authorization": f"Bearer {REVOKE_TOKEN}"},
    )
    assert r.status_code == 503 and r.json() == {"error": "revocation_unavailable"}


def test_unexpected_registry_error_also_refuses(signer_identity):
    _, signer = signer_identity

    class Broken:
        async def is_revoked(self, did):
            raise KeyError("boom")

    app = create_vitals_app(coordinator=_quorum(), signer=signer, revocation=Broken())
    client = TestClient(app, raise_server_exceptions=False)
    req = signed_session(AGENT_DID).build_request().to_dict()
    r = client.post("/heartbeat", json=req)
    assert r.status_code == 503 and r.json()["reasons"] == ["revocation_unavailable"]
    assert "boom" not in r.text


class _FlakyRegistry:
    def __init__(self):
        self.down = False

    async def is_revoked(self, did):
        from vouch.status.registry import RevocationUnavailable

        if self.down:
            raise RevocationUnavailable("revocation store unavailable")
        return False


def test_a_vitals_on_its_own_revoked_list_issues_nothing(signer_identity, tmp_path):
    import json

    from vouch.policy import Policy
    from vouch.policy._revoked import RevokedList

    _, signer = signer_identity
    listed = tmp_path / "vouch-revoked.json"

    def write(*dids):
        text = json.dumps({"version": 1, "revoked": [{"did": did} for did in dids]})
        listed.write_text(text)
        listed.chmod(0o600)

    write()
    held = RevokedList.of(Policy.from_dict({"version": 1, "checks": {"revokedList": str(listed)}}))
    app = create_vitals_app(coordinator=_quorum(), signer=signer, revoked_list=held)
    client = TestClient(app)

    def beat():
        return client.post("/heartbeat", json=signed_session(AGENT_DID).build_request().to_dict())

    assert beat().status_code == 200
    write(signer.did)
    refused = beat()
    assert refused.status_code == 503 and "live_pass" not in refused.json()
    write()
    assert beat().status_code == 200


def test_the_server_refuses_a_heartbeat_from_its_own_identity():
    # The HTTP service, like Vitals, never gives a live pass to its own
    # identity: not under its own DID, and not with its own key under another.
    import _heartbeat_keys
    from jwcrypto import jwk

    own = "did:web:own-vitals.example.com"
    alias = "did:web:alias.example.com"
    key = jwk.JWK.generate(kty="OKP", crv="Ed25519").export_private()
    signer = Signer(private_key=key, did=own)
    _heartbeat_keys._SIGNERS[own] = signer
    _heartbeat_keys._SIGNERS[alias] = Signer(private_key=key, did=alias)
    vitals = HeartbeatVitals(key_resolver=resolve, vitals_did=own)
    client = TestClient(create_vitals_app(coordinator=vitals, signer=signer))
    for subject in (own, alias):
        r = client.post("/heartbeat", json=signed_session(subject).build_request().to_dict())
        body = r.json()
        assert body["ok"] is False, body
        assert body["reasons"] == ["subject_is_vitals"]
    other = signed_session(AGENT_DID).build_request().to_dict()
    assert client.post("/heartbeat", json=other).json()["ok"] is True
