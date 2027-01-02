"""The Go sidecar's own heartbeats, end to end against the Python vitals service.

With ``heartbeat.client.vitals`` in its policy, the sidecar (``vouch sidecar``
runs the same binary) sends a signed heartbeat on a schedule. It carries facts
only: how many requests the sidecar signed, and when the last was. These tests
run the real binary against the reference vitals service:

* the heartbeats report exactly the requests it signed;
* a captured heartbeat sent again, or changed, is refused at the vitals service;
* a vitals service that is not up yet: the sidecar signs meanwhile, and gets
  its pass once the service starts;
* a sidecar that stops sending loses its live pass when the pass window ends;
* a sidecar that restarts follows its last session and shows that session's
  restart secret, so its new session gets job passes at once;
* a second copy of the sidecar's key, running elsewhere, stops job passes for
  that key.
"""

from __future__ import annotations

import base64
import copy
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Tuple

import pytest

from tests import _go_sidecar

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

# The Go sidecar binary runs with the real defaults (both signatures), so the
# reference vitals service here does too.
pytestmark = pytest.mark.post_quantum_default

from vouch import Signer, generate_identity  # noqa: E402
from vouch.crypto import multikey  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402


def _did_key_signer() -> Signer:
    """A did:key with both keys: its live passes carry both signatures."""
    pair = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(pair.public_key_jwk)["x"] + "==")
    assert pair.did == "did:key:" + multikey.encode_ed25519_public(raw)
    return Signer.from_keypair(pair)


# The vitals service is a did:key, pinned in the sidecar's policy
# (heartbeat.vitals): the sidecar never takes its identity from the service.
VITALS = _did_key_signer()
VITALS_DID = VITALS.did
INTENT = {"action": "read.file", "target": "report", "resource": "https://api.example.com/r/1"}
# The pass window the vitals service gives, in seconds.
PASS_SECONDS = 2


class _Recorder:
    """ASGI wrapper that keeps a copy of every heartbeat body the vitals service
    is sent, with the status it answered."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.seen: List[Tuple[Dict[str, Any], int]] = []
        self.lock = threading.Lock()

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("path") != "/heartbeat":
            await self.app(scope, receive, send)
            return
        chunks: List[bytes] = []
        more = True
        while more:
            message = await receive()
            chunks.append(message.get("body", b""))
            more = message.get("more_body", False)
        body = b"".join(chunks)
        given = False

        async def replay() -> Any:
            nonlocal given
            if given:
                return {"type": "http.disconnect"}
            given = True
            return {"type": "http.request", "body": body, "more_body": False}

        status: List[int] = []

        async def keep(message: Any) -> None:
            if message["type"] == "http.response.start":
                status.append(message["status"])
            await send(message)

        await self.app(scope, replay, keep)
        try:
            parsed = json.loads(body)
        except ValueError:
            return
        with self.lock:
            self.seen.append((parsed, status[0] if status else 0))

    def accepted(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [body for body, status in self.seen if status == 200]


class _Vitals:
    """The reference vitals service on 127.0.0.1, in a thread of this process."""

    def __init__(self, port: int, *keys: "_Key") -> None:
        import uvicorn

        signer = VITALS
        self.coordinator = coordinator = HeartbeatVitals(
            vitals_did=VITALS_DID,
            interval_seconds=1,
            max_missed_intervals=1000,
            live_pass_valid_seconds=PASS_SECONDS,
        )
        # The sidecar's second key: the service checks both signatures of
        # its heartbeats, with keys it knows.
        for key in keys or (_agent(),):
            coordinator.trust_agent(Signer.from_keypair(key.pair))
        self.recorder = _Recorder(create_vitals_app(coordinator=coordinator, signer=signer))
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        config = uvicorn.Config(
            self.recorder,
            host="127.0.0.1",
            port=port,
            log_level="critical",
            http="h11",
            lifespan="off",
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_Vitals":
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("the vitals service did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.should_exit = True
        self.thread.join(10)


def _until(what: str, cond: Callable[[], bool], within: float = 30.0) -> None:
    deadline = time.monotonic() + within
    while not cond():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(0.05)


def _counted(heartbeats: List[Dict[str, Any]]) -> int:
    """apiCalls over the accepted heartbeats, each interval once."""
    seen = set()
    total = 0
    for hb in heartbeats:
        key = (hb["session_id"], hb["interval_index"])
        if key in seen:
            continue
        seen.add(key)
        total += hb["behavioralDigest"]["apiCalls"]
    return total


def _post(url: str, body: Dict[str, Any]) -> Tuple[int, Any]:
    request = urllib.request.Request(
        url + "/heartbeat",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _sidecar(vitals_url: str, home: str, key: Any = None) -> Any:
    # A key file the vitals service knows both keys of (see _Vitals).
    env: Dict[str, str] = {"VOUCH_KEY": (key or _agent()).file(home)}
    return _go_sidecar.running(
        [],
        home,
        env=env,
        policy={
            "heartbeat": {
                "vitals": [VITALS_DID],
                "client": {"vitals": vitals_url, "interval": "1s"},
            },
            # The service's second key, which checks the second signature
            # of its live passes.
            "trust": {
                "keys": {
                    VITALS_DID: {
                        "ed25519": VITALS.get_public_key_multikey(),
                        "mldsa": VITALS.public_key_mldsa_multikey(),
                    }
                }
            },
        },
    )


def _sign(url: str, times: int) -> None:
    for _ in range(times):
        status, answer = _go_sidecar.post(url, "/sign", {"intent": INTENT})
        assert status == 200, answer


def test_the_heartbeats_report_exactly_what_the_sidecar_signed(tmp_path):
    _go_sidecar.require_binary()
    with _Vitals(_free_port()) as vitals:
        with _sidecar(vitals.url, str(tmp_path)) as url:
            _sign(url, 6)
            _until("six signatures reported", lambda: _counted(vitals.recorder.accepted()) >= 6)
            before = len(vitals.recorder.accepted())
            _until("two more heartbeats", lambda: len(vitals.recorder.accepted()) >= before + 2)
            accepted = vitals.recorder.accepted()
            assert _counted(accepted) == 6
            did = _go_sidecar.get(url, "/did")["did"]
            assert {hb["subject_did"] for hb in accepted} == {did}
            for hb in accepted:
                digest = hb["behavioralDigest"]
                # Facts only: counts and a time, never a score.
                assert set(digest) <= {
                    "apiCalls",
                    "tokensConsumed",
                    "resourcesAccessed",
                    "lastCallAt",
                }
                assert digest["tokensConsumed"] == 0 and digest["resourcesAccessed"] == []
                assert "score" not in json.dumps(hb).lower()
            health = _go_sidecar.get(url, "/health")["heartbeat"]
            assert health["vitals"] == VITALS_DID
            assert health["lastPassAt"] and health["waitingToReport"] == 0


def test_a_sidecar_heartbeat_sent_again_or_changed_is_refused(tmp_path):
    _go_sidecar.require_binary()
    with _Vitals(_free_port()) as vitals:
        with _sidecar(vitals.url, str(tmp_path)) as url:
            _sign(url, 1)
            _until("two heartbeats", lambda: len(vitals.recorder.accepted()) >= 2)
            first, latest = vitals.recorder.accepted()[0], vitals.recorder.accepted()[-1]

            status, answer = _post(vitals.url, first)
            assert status == 422 and not answer.get("ok"), answer
            assert any("stale_interval_index" in r for r in answer["reasons"]), answer

            forged = copy.deepcopy(latest)
            forged["behavioralDigest"]["apiCalls"] = 1000
            status, answer = _post(vitals.url, forged)
            assert status == 422 and not answer.get("ok"), answer
            assert any(r.startswith("signature_") for r in answer["reasons"]), answer


def test_the_sidecar_signs_while_vitals_is_away_and_beats_once_it_is_back(tmp_path):
    _go_sidecar.require_binary()
    port = _free_port()
    with _sidecar(f"http://127.0.0.1:{port}", str(tmp_path)) as url:
        started = time.monotonic()
        _sign(url, 3)
        assert time.monotonic() - started < 5, "signing waited for the heartbeats"
        _until("a failed try", lambda: _go_sidecar.get(url, "/health")["heartbeat"]["failed"] >= 1)
        assert _go_sidecar.get(url, "/health")["heartbeat"]["lastPassAt"] is None
        with _Vitals(port) as vitals:
            _until(
                "the three signatures reported", lambda: _counted(vitals.recorder.accepted()) >= 3
            )
            assert _go_sidecar.get(url, "/health")["heartbeat"]["lastPassAt"]
            assert _counted(vitals.recorder.accepted()) == 3


def test_a_sidecar_that_stops_loses_its_live_pass_within_the_window(tmp_path):
    _go_sidecar.require_binary()
    with _Vitals(_free_port()) as vitals:
        with _sidecar(vitals.url, str(tmp_path)):
            _until("a heartbeat", lambda: len(vitals.recorder.accepted()) >= 1)
            hb = vitals.recorder.accepted()[-1]
            path = f"/live-passes/{hb['subject_did']}/{hb['session_id']}"
            assert _go_sidecar.get(vitals.url, path)["validUntil"]
        stopped = time.monotonic()

        def gone() -> bool:
            try:
                _go_sidecar.get(vitals.url, path)
            except urllib.error.HTTPError as e:
                return e.code == 404
            return False

        _until("the live pass to end", gone, within=PASS_SECONDS + 5)
        # Within the window, rounded up to whole seconds.
        assert time.monotonic() - stopped <= PASS_SECONDS + 2


class _Key:
    """A did:key for the sidecar, the same across its restarts, given to it
    as a key file."""

    def __init__(self) -> None:
        from vouch.keys import keyfile

        # Both keys, Ed25519 and ML-DSA, as `vouch init` makes them: the
        # sidecar signs with both by default.
        self.pair = generate_identity(post_quantum=True)
        assert self.pair.did.startswith("did:key:")
        self.did = self.pair.did
        self._keyfile = keyfile

    def file(self, home: str) -> str:
        import os

        os.makedirs(home, exist_ok=True)
        path = os.path.join(home, "sidecar.key")
        if not os.path.exists(path):
            self._keyfile.save(path, self._keyfile.from_key_pair(self.pair))
        return path


_AGENT: List["_Key"] = []


def _agent() -> "_Key":
    """The sidecar key of the tests that need no key of their own."""
    if not _AGENT:
        _AGENT.append(_Key())
    return _AGENT[0]


def _openings(vitals: _Vitals, did: str) -> List[Dict[str, Any]]:
    return [
        hb
        for hb in vitals.recorder.accepted()
        if hb["subject_did"] == did and hb["interval_index"] == 0
    ]


def _restart_file(home: str) -> str:
    import glob
    import os

    found = glob.glob(os.path.join(home, ".vouch", "keys", "lineage", "*.restart"))
    assert len(found) == 1, found
    return found[0]


def test_a_restarted_sidecar_gets_job_passes_at_once(tmp_path):
    _go_sidecar.require_binary()
    key = _Key()
    home = str(tmp_path)
    with _Vitals(_free_port(), key) as vitals:
        with _sidecar(vitals.url, home, key):
            _until("a first session", lambda: len(_openings(vitals, key.did)) >= 1)
        first = _openings(vitals, key.did)[0]
        assert "sessionKey" in first and "restartCommitment" in first
        assert "predecessorReveal" not in first
        with _sidecar(vitals.url, home, key):
            _until("the restart's session", lambda: len(_openings(vitals, key.did)) >= 2)
            second = _openings(vitals, key.did)[1]
            assert second["predecessor"] == {"session": first["session_id"]}
            assert "predecessorReveal" in second
            # The old session was still live there, and the new one may
            # have job passes at once: it showed the old one's secret.
            opened, why = vitals.coordinator.job_session(key.did, second["session_id"])
            assert why == "" and opened == {
                "sessionKey": second["sessionKey"],
                "sessionMldsaKey": second["sessionMldsaKey"],
                "waitFor": None,
            }
            assert not vitals.coordinator.job_frozen(key.did)


def test_a_restart_without_its_secret_waits_for_the_last_session(tmp_path):
    _go_sidecar.require_binary()
    import os

    key = _Key()
    home = str(tmp_path)
    with _Vitals(_free_port(), key) as vitals:
        with _sidecar(vitals.url, home, key):
            _until("a first session", lambda: len(_openings(vitals, key.did)) >= 1)
        first = _openings(vitals, key.did)[0]
        os.remove(_restart_file(home))
        with _sidecar(vitals.url, home, key):
            _until("the restart's session", lambda: len(_openings(vitals, key.did)) >= 2)
            second = _openings(vitals, key.did)[1]
            assert second["predecessor"] == {"session": first["session_id"]}
            assert "predecessorReveal" not in second
            opened, why = vitals.coordinator.job_session(key.did, second["session_id"])
            assert why == "" and opened["waitFor"] == first["session_id"]


def test_a_second_copy_of_the_sidecar_key_stops_job_passes(tmp_path):
    _go_sidecar.require_binary()
    key = _Key()
    with _Vitals(_free_port(), key) as vitals:
        with _sidecar(vitals.url, str(tmp_path / "here"), key):
            _until("a first session", lambda: len(_openings(vitals, key.did)) >= 1)
            first = _openings(vitals, key.did)[0]["session_id"]
            assert vitals.coordinator.job_session(key.did, first)[0] is not None
            # The same key on another machine: no lineage, no secret.
            with _sidecar(vitals.url, str(tmp_path / "elsewhere"), key):
                _until("job passes to stop", lambda: vitals.coordinator.job_frozen(key.did))
            for hb in _openings(vitals, key.did):
                assert vitals.coordinator.job_session(key.did, hb["session_id"]) == (
                    None,
                    "job_session_key_conflict",
                )
