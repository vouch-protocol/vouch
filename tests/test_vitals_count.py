"""The vitals service as one job counter for guards on many servers.

Guards on different servers count a job card at one vitals service, through
``POST /count``. The vitals service checks each signed call again itself,
counts it with the core's ``job.takeStep`` in its one store, and signs its
answer. These tests run a real vitals service on a local port.
"""

from __future__ import annotations

import json
import contextlib
import copy
import http.server
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterator, List, Optional

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from vouch import AgentIdentity, Guard  # noqa: E402
from vouch.guard import Call  # noqa: E402
from vouch.heartbeat.vitals import HeartbeatVitals  # noqa: E402
from vouch.job import MemoryJobStore, sign_stop  # noqa: E402
from vouch.job._rules import call_resource, issue_card, new_ids, rule  # noqa: E402
from vouch.job.vitals import VitalsJobStore
import vouch.job.vitals as vitals_client  # noqa: E402
from vouch.policy import Rules  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402
from vouch.servers.vitals.count import VitalsCounter  # noqa: E402
from vouch.servers.vitals.server import create_vitals_app  # noqa: E402

TARGET = "acme-dev"
COUNT_TOKEN = "test-only-count-token"  # test value, not a secret

BODY: Dict[str, Any] = {
    "title": "Look up customers and email Asha",
    "endsIn": 3600,
    "lines": [
        {"action": "run_tests"},
        {"action": "crm_lookup", "different": "customer_id", "max": 20},
        {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
        {"action": "deploy", "ask": True},
    ],
}
ACTIONS = ("run_tests", "crm_lookup", "send_email", "deploy")


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    for name in ("VOUCH_GRANT", "VOUCH_KEY", "VOUCH_VITALS_COUNT_TOKEN"):
        monkeypatch.delenv(name, raising=False)


@contextlib.contextmanager
def serving(app: Any) -> Iterator[str]:
    """Run the app on a real local port; yields its base URL."""
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.05)
        yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Job:
    """One owner, one lead, one vitals service counting, and guards."""

    def __init__(
        self,
        *,
        owners: Optional[List[str]] = None,
        token: Optional[str] = None,
        owner: Any = None,
    ):
        self.owner = owner if owner is not None else AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.vitals = AgentIdentity(persist=False)
        self.store = MemoryJobStore()
        self.counter = VitalsCounter(
            self.store,
            signer=self.vitals._signer,
            owners=owners if owners is not None else [self.owner.did],
        )
        self.app = create_vitals_app(
            coordinator=HeartbeatVitals(key_resolver=lambda did: None, vitals_did=self.vitals.did),
            signer=self.vitals._signer,
            counter=self.counter,
            count_token=token,
        )
        self.card = issue_card(
            self.owner, self.lead.did, BODY, store_id=self.store.store_id, target=TARGET
        )
        self.card_id = self.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]

    def guard(self, url: str, *, roots: Optional[List[str]] = None, **store: Any) -> Guard:
        rules = Rules(target=TARGET, roots=roots or [self.owner.did])
        for action in ACTIONS:
            rules = rules.allow(action, resource="job:*/*")
        # A busy machine may take longer over one answer than the 2 seconds a
        # guard waits by default. A test of that wait gives its own.
        options = {"vitals": self.vitals.did, "store_id": self.store.store_id, "timeout": 20.0}
        options.update(store)
        # Each guard is a server of its own, with a replay store of its own.
        return Guard(
            rules,
            job_store=VitalsJobStore(url, **options),
            replay_store=MemoryReplayStore(),
            audit=False,
        )

    def sign(self, action: str, card: Any = None, **arguments: Any) -> Dict[str, Any]:
        card = card if card is not None else self.card
        card_id = card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
        return self.lead.sign(
            action=action,
            target=TARGET,
            resource=call_resource(card_id, arguments),
            parent_credential=card,
        )


def check(guard: Guard, credential: Dict[str, Any], action: str, **arguments: Any) -> Any:
    resource = credential["credentialSubject"]["intent"]["resource"]
    return guard.check(credential, Call(action=action, resource=resource, arguments=arguments))


def counted(job: Job) -> int:
    return sum(line["n"] for line in job.store.read()["lines"])


def post(url: str, body: Any, token: Optional[str] = None, path: str = "/count") -> Any:
    import json
    import urllib.error
    import urllib.request

    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        url + path, data=json.dumps(body).encode(), headers=headers, method="POST"
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def count_body(credential: Dict[str, Any], arguments: Dict[str, Any]) -> Dict[str, Any]:
    return rule("job.countRequest", credential=credential, arguments=arguments)["request"]


# ---------------------------------------------------------------------------
# One counter for every guard
# ---------------------------------------------------------------------------


def test_two_guards_on_one_counter_never_pass_the_limit_under_load():
    job = Job()
    with serving(job.app) as url:
        guards = [job.guard(url), job.guard(url)]
        calls = [
            (guards[n % 2], job.sign("crm_lookup", customer_id=f"C{n}"), f"C{n}") for n in range(60)
        ]

        def one(item: Any) -> bool:
            guard, credential, customer = item
            return check(guard, credential, "crm_lookup", customer_id=customer).allowed

        with ThreadPoolExecutor(max_workers=16) as pool:
            allowed = list(pool.map(one, calls))
    assert sum(allowed) == 20
    refused = [c for c, ok in zip(calls, allowed) if not ok]
    assert len(refused) == 40
    assert counted(job) == 20


def test_the_limit_refusal_is_the_cores_plain_text():
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        first = check(
            guard, job.sign("send_email", to="asha@acme.com"), "send_email", to="asha@acme.com"
        )
        assert first.allowed, first
        again = check(
            guard, job.sign("send_email", to="asha@acme.com"), "send_email", to="asha@acme.com"
        )
    assert again.code == "job_full"
    assert "Stopped: 1 of 1 calls to send_email used. Ask the owner for more." in str(again.detail)


def test_one_call_shown_at_two_guards_takes_one_slot():
    job = Job()
    with serving(job.app) as url:
        a, b = job.guard(url), job.guard(url)
        credential = job.sign("crm_lookup", customer_id="C1")
        assert check(a, credential, "crm_lookup", customer_id="C1").allowed
        second = check(b, credential, "crm_lookup", customer_id="C1")
    assert second.code == "job_already_used", second
    assert counted(job) == 1


def test_an_ask_first_line_files_one_request_at_the_counter():
    job = Job()
    with serving(job.app) as url:
        asked = check(job.guard(url), job.sign("deploy", env="prod"), "deploy", env="prod")
    assert asked.code == "job_ask"
    assert "Request 1 is waiting" in str(asked.detail)
    assert len(job.store.read()["requests"]) == 1


def test_free_lines_ask_the_counter_and_a_stop_reaches_them():
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        assert check(guard, job.sign("run_tests"), "run_tests").allowed
        job.store.stop()
        stopped = check(guard, job.sign("run_tests"), "run_tests")
        limited = check(
            guard, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1"
        )
    assert stopped.code == "job_stopped"
    assert limited.code == "job_stopped"


# ---------------------------------------------------------------------------
# Requests the counter must not count
# ---------------------------------------------------------------------------


def test_a_replayed_count_request_takes_nothing():
    job = Job()
    with serving(job.app) as url:
        credential = job.sign("crm_lookup", customer_id="C1")
        body = count_body(credential, {"customer_id": "C1"})
        status, first = post(url, body)
        assert status == 200 and first["decision"] == {"allowed": True}, first
        # The very same request again (a guard whose answer was lost): the
        # same signed answer, for that guard's nonce only, counted once.
        status, again = post(url, body)
        assert status == 200 and again == first
        # The same call with a fresh nonce is still the same call.
        status, fresh = post(url, count_body(credential, {"customer_id": "C1"}))
        assert fresh["answer"]["credentialSubject"]["answer"] == "already_used"
    assert counted(job) == 1


def test_a_copied_answer_is_no_answer_for_another_request():
    job = Job()
    with serving(job.app) as url:
        credential = job.sign("crm_lookup", customer_id="C1")
        body = count_body(credential, {"customer_id": "C1"})
        _, reply = post(url, body)
    other = rule("job.countRequest", credential=credential, arguments={"customer_id": "C1"})
    asked = dict(answer=reply["answer"], vitals=job.vitals.did, store=job.store.store_id)
    now = reply["answer"]["validFrom"]
    assert rule(
        "job.countVerify", requirePostQuantum=False, kind="count", request=body, now=now, **asked
    )["said"] == {"answer": "allowed"}
    with pytest.raises(ValueError, match="another request"):
        rule(
            "job.countVerify",
            requirePostQuantum=False,
            kind="count",
            request=other["request"],
            now=now,
            **asked,
        )
    with pytest.raises(ValueError, match="not an answer to a look"):
        rule(
            "job.countVerify", requirePostQuantum=False, kind="look", request=body, now=now, **asked
        )


def test_a_forged_signature_is_refused_and_counts_nothing():
    job = Job()
    with serving(job.app) as url:
        credential = job.sign("crm_lookup", customer_id="C1")
        forged = copy.deepcopy(credential)
        proof = forged["proof"]
        proof = proof[0] if isinstance(proof, list) else proof
        value = proof["proofValue"]
        proof["proofValue"] = value[:-4] + ("1111" if value[-4:] != "1111" else "2222")
        status, reply = post(url, count_body(forged, {"customer_id": "C1"}))
        assert status == 422, reply
        assert reply["decision"]["allowed"] is False
        # Arguments that are not the signed ones.
        status, reply = post(url, count_body(credential, {"customer_id": "C2"}))
        assert status == 422, reply
    assert counted(job) == 0


def test_an_answer_signed_by_another_vitals_is_no_answer():
    job = Job()
    stranger = AgentIdentity(persist=False)
    with serving(job.app) as url:
        guard = job.guard(url, vitals=stranger.did)
        decision = check(
            guard, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1"
        )
    assert decision.code == "job_store_unavailable", decision


def test_a_card_from_an_owner_the_counter_does_not_trust_is_refused():
    job = Job()
    stranger = AgentIdentity(persist=False)
    card = issue_card(stranger, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET)
    with serving(job.app) as url:
        credential = job.sign("crm_lookup", card=card, customer_id="C1")
        status, reply = post(url, count_body(credential, {"customer_id": "C1"}))
        assert status == 422, reply
        # A guard that trusts the stranger still cannot count at this vitals.
        guard = job.guard(url, roots=[stranger.did])
        decision = check(guard, credential, "crm_lookup", customer_id="C1")
    assert decision.code == "job_store_unavailable", decision
    assert counted(job) == 0


def test_a_card_counted_at_another_store_is_refused_at_the_counter():
    job = Job()
    elsewhere = issue_card(
        job.owner, job.lead.did, BODY, store_id=MemoryJobStore().store_id, target=TARGET
    )
    with serving(job.app) as url:
        credential = job.sign("crm_lookup", card=elsewhere, customer_id="C1")
        status, reply = post(url, count_body(credential, {"customer_id": "C1"}))
        assert status == 422
        assert reply["decision"]["code"] == "job_wrong_store", reply
        # The guard refuses it before it asks.
        decision = check(job.guard(url), credential, "crm_lookup", customer_id="C1")
    assert decision.code == "job_wrong_store"
    assert counted(job) == 0


def test_a_request_that_is_not_a_count_request_is_refused():
    job = Job()
    with serving(job.app) as url:
        assert post(url, {"credential": {}, "arguments": {}, "nonce": "x" * 22})[0] == 400
        body = count_body(job.sign("run_tests"), {})
        assert post(url, {**body, "extra": 1})[0] == 400
        assert post(url, {k: v for k, v in body.items() if k != "nonce"})[0] == 400


# ---------------------------------------------------------------------------
# A counter that cannot answer: refused
# ---------------------------------------------------------------------------


def test_a_guard_that_cannot_reach_the_counter_refuses_every_line():
    job = Job()
    guard = job.guard(f"http://127.0.0.1:{free_port()}")
    limited = check(guard, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1")
    asked = check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
    free = check(guard, job.sign("run_tests"), "run_tests")
    assert limited.code == "job_store_unavailable"
    # Nothing came back, so the guard cannot know whether the counter got the
    # call: it says the call may have used a slot, and here none was.
    assert "may have used one slot" in str(limited.detail)
    assert asked.code == "job_store_unavailable"
    assert free.code == "job_store_unavailable"
    assert counted(job) == 0
    assert job.store.read()["requests"] == []


class _Slow(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802 - the standard library's name
        time.sleep(3)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args: Any) -> None:
        pass


def test_a_slow_counter_times_out_into_a_refusal():
    job = Job()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        guard = job.guard(url, timeout=0.5)
        started = time.monotonic()
        decision = check(
            guard, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1"
        )
        took = time.monotonic() - started
    finally:
        server.shutdown()
        server.server_close()
    assert decision.code == "job_store_unavailable", decision
    # The caller is not told why. The owner's log is.
    assert decision.note == "the vitals service gave no answer within 0.5 seconds"
    assert "no answer within" not in decision.refusal_text("t")
    assert took < 2.5


def test_a_counter_that_does_not_hold_its_data_folder_refuses():
    job = Job()
    job.counter._held = lambda: False
    with serving(job.app) as url:
        status, reply = post(url, count_body(job.sign("run_tests"), {}))
        decision = check(
            job.guard(url), job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1"
        )
    assert status == 503 and reply["reasons"] == ["data_dir_not_held"]
    assert decision.code == "job_store_unavailable"


# ---------------------------------------------------------------------------
# The count token
# ---------------------------------------------------------------------------


def test_the_count_token_is_required_when_set():
    job = Job(token=COUNT_TOKEN)
    with serving(job.app) as url:
        assert post(url, count_body(job.sign("run_tests"), {}))[0] == 401
        assert post(url, count_body(job.sign("run_tests"), {}), token="wrong")[0] == 401
        without = job.guard(url)
        refused = check(
            without, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1"
        )
        with_token = job.guard(url, token=COUNT_TOKEN)
        allowed = check(
            with_token, job.sign("crm_lookup", customer_id="C2"), "crm_lookup", customer_id="C2"
        )
    assert refused.code == "job_store_unavailable"
    assert allowed.allowed
    assert counted(job) == 1


def test_a_counter_store_sends_signed_calls_only_where_it_is_safe():
    with pytest.raises(ValueError, match="plain http"):
        VitalsJobStore("http://vitals.example.com:8088", vitals="did:key:z6Mk", store_id="st_x")
    with pytest.raises(ValueError, match="did:key"):
        VitalsJobStore(
            "http://127.0.0.1:8088", vitals="did:web:vitals.example.com", store_id="st_x"
        )
    VitalsJobStore("https://vitals.example.com", vitals="did:key:z6Mk", store_id="st_x")


def test_no_counter_no_count_route():
    vitals = AgentIdentity(persist=False)
    app = create_vitals_app(
        coordinator=HeartbeatVitals(key_resolver=lambda did: None, vitals_did=vitals.did),
        signer=vitals._signer,
    )
    with serving(app) as url:
        assert post(url, {})[0] == 404


# ---------------------------------------------------------------------------
# `vouch vitals --counter`
# ---------------------------------------------------------------------------


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    from vouch.keys import KeyManager
    from vouch.servers.vitals import server as vitals_server

    keys = tmp_path / "keys"
    keys.mkdir()
    orig = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(keys): orig(self, str(keys))
    )
    for name in (
        "VOUCH_ED25519_SEED",
        "VOUCH_PRIVATE_KEY",
        "VOUCH_KEY_PASSPHRASE",
        "VOUCH_DID",
        vitals_server.VITALS_REVOKE_TOKEN_ENV,
        vitals_server.VITALS_COUNT_TOKEN_ENV,
        vitals_server.VITALS_HOST_ENV,
    ):
        monkeypatch.delenv(name, raising=False)
    return keys


def parse(*argv: str) -> Any:
    from _vitals_args import parse_vitals_args
    from vouch.servers.vitals import server as vitals_server

    return parse_vitals_args(vitals_server.add_arguments, list(argv))


@pytest.mark.post_quantum_default
def test_vouch_vitals_counter_counts_under_its_own_did(keystore, tmp_path):
    """The card names the service's DID (countedAt.vitals), and the counter
    counts under it; a card counted at a store of its own is refused. A
    card counted here end to end: tests/test_vitals_cli_card.py."""
    from vouch.servers.vitals import server as vitals_server

    owner = AgentIdentity(persist=False)
    lead = AgentIdentity(persist=False)
    data = tmp_path / "vitals-data"
    flags = ("--create-identity", "--no-passphrase", "--counter", "--trusted-authority", owner.did)
    app, did = vitals_server.build_vitals(parse(*flags, "--data-dir", str(data)))
    assert app.state.counter.store_id == did
    assert (data / "jobs" / ("vitals-" + did[len("did:key:") :])).is_dir()
    card = issue_card(owner, lead.did, BODY, store_id=new_ids()["storeId"], target=TARGET)
    with serving(app) as url:
        with pytest.raises(ValueError, match="job_counted_elsewhere"):
            VitalsJobStore(url, vitals=did, store_id=did).stop(sign_stop(owner, card), card)
    # A restart counts in the same store.
    for fd in vitals_server._HELD_DATA_DIRS.pop(str(data.resolve())):
        os.close(fd)
    again, same = vitals_server.build_vitals(parse(*flags, "--data-dir", str(data)))
    assert same == did and again.state.counter.store_id == did


@pytest.mark.post_quantum_default
def test_vouch_vitals_counter_needs_a_token_beyond_this_machine(keystore, tmp_path, monkeypatch):
    from vouch.servers.vitals import server as vitals_server

    owner = AgentIdentity(persist=False)
    flags = ["--create-identity", "--no-passphrase", "--counter", "--trusted-authority", owner.did]
    flags += ["--accept-any-did-key", "--host", "0.0.0.0", "--data-dir", str(tmp_path / "d")]
    with pytest.raises(vitals_server.VitalsSetupError, match="VOUCH_VITALS_COUNT_TOKEN"):
        vitals_server.build_vitals(parse(*flags))
    monkeypatch.setenv(vitals_server.VITALS_COUNT_TOKEN_ENV, COUNT_TOKEN)
    app, _ = vitals_server.build_vitals(parse(*flags))
    assert app.state.counter is not None
    assert vitals_server.VITALS_COUNT_TOKEN_ENV not in os.environ


def test_vouch_vitals_counter_needs_owners_and_a_did_key(keystore, tmp_path):
    from vouch.servers.vitals import server as vitals_server

    with pytest.raises(vitals_server.VitalsSetupError, match="--trusted-authority"):
        vitals_server.build_vitals(
            parse(
                "--create-identity",
                "--no-passphrase",
                "--counter",
                "--data-dir",
                str(tmp_path / "a"),
            )
        )
    owner = AgentIdentity(persist=False)
    with pytest.raises(vitals_server.VitalsSetupError, match="did:key"):
        vitals_server.build_vitals(
            parse(
                "--dev",
                "--did",
                "did:web:vitals.example.com",
                "--counter",
                "--trusted-authority",
                owner.did,
                "--data-dir",
                str(tmp_path / "b"),
            )
        )


def test_a_request_sent_again_while_it_is_counted_gets_the_one_answer():
    job = Job()
    with serving(job.app) as url:
        credential = job.sign("crm_lookup", customer_id="C1")
        body = count_body(credential, {"customer_id": "C1"})
        with ThreadPoolExecutor(max_workers=6) as pool:
            replies = list(pool.map(lambda _: post(url, body), range(6)))
    assert {json.dumps(r, sort_keys=True) for r in replies} == {
        json.dumps(replies[0], sort_keys=True)
    }
    assert replies[0][1]["decision"] == {"allowed": True}
    assert counted(job) == 1


def test_a_guard_whose_first_answer_is_lost_asks_again_and_counts_once(monkeypatch):
    job = Job()
    sent: List[str] = []
    with serving(job.app) as url:
        guard = job.guard(url)
        store = guard._job_store
        real = store._post

        def lose_first(path: str, body: Any) -> Any:
            reply = real(path, body)  # the counter counts it ...
            sent.append(path)
            if path == "/count" and sent.count("/count") == 1:
                raise vitals_client._NoReply("the answer was lost")  # ... and the answer is lost
            return reply

        monkeypatch.setattr(store, "_post", lose_first)
        decided = check(
            guard, job.sign("crm_lookup", customer_id="C1"), "crm_lookup", customer_id="C1"
        )
    assert decided.allowed, decided
    assert sent.count("/count") == 2
    assert counted(job) == 1


def test_a_copy_of_a_request_still_counted_waits_as_long_as_a_guard_may(monkeypatch):
    """A guard whose first try got no answer in time sends the same request
    again and waits up to its timeout, at most MOST_TIMEOUT. The copy waits
    at the vitals service that long for the first try's answer: given up on
    sooner, it is refused while the first is still counted, and that slot is
    used by a call that never runs."""
    from vouch.servers.vitals import count as count_mod

    owner, vitals = AgentIdentity(persist=False), AgentIdentity(persist=False)
    counter = VitalsCounter(
        MemoryJobStore(store_id=vitals.did), signer=vitals._signer, owners=[owner.did]
    )
    started, release = threading.Event(), threading.Event()
    waits: List[Optional[float]] = []

    def slow(name: str, body: Any) -> Any:
        started.set()
        assert release.wait(10)
        return 200, {"counted": name}

    class Done(threading.Event):
        def wait(self, timeout: Optional[float] = None) -> bool:
            waits.append(timeout)
            release.set()
            return super().wait(timeout)

    real_init = count_mod._Kept.__init__

    def kept(self: Any, until: float) -> None:
        real_init(self, until)
        self.done = Done()

    monkeypatch.setattr(counter, "answer", slow)
    monkeypatch.setattr(count_mod._Kept, "__init__", kept)
    with ThreadPoolExecutor(1) as pool:
        first = pool.submit(counter.count, {"request": "the same"})
        assert started.wait(10)
        assert counter.count({"request": "the same"}) == (200, {"counted": "count"})
        assert first.result(10) == (200, {"counted": "count"})
    assert waits == [vitals_client.MOST_TIMEOUT]
    # The longest a guard may wait, and no longer.
    url, did = "http://127.0.0.1:1", vitals.did
    VitalsJobStore(url, vitals=did, store_id=did, timeout=vitals_client.MOST_TIMEOUT)
    with pytest.raises(ValueError, match="at most 30 seconds"):
        VitalsJobStore(url, vitals=did, store_id=did, timeout=vitals_client.MOST_TIMEOUT + 1)


def test_only_a_few_copies_from_one_caller_wait_at_once(monkeypatch):
    """Each copy that waits holds a worker for as long as a guard may wait.
    A few copies from one caller, checked by its signature, and a few dozen
    over all, may wait; the rest are refused at once, and the waiting ones
    still get the answer. So one caller, or a copied body, cannot take every
    waiting place."""
    from vouch.servers.vitals import count as count_mod

    monkeypatch.setattr(count_mod, "MAX_COPIES_OF_ONE", 2)
    monkeypatch.setattr(count_mod, "MAX_COPIES_WAITING", 3)
    vitals = AgentIdentity(persist=False)
    counter = VitalsCounter(
        MemoryJobStore(store_id=vitals.did), signer=vitals._signer, owners=[vitals.did]
    )
    a, b = AgentIdentity(persist=False), AgentIdentity(persist=False)

    def body(agent: Any, name: str) -> Dict[str, Any]:
        signed = agent.sign(action="crm_lookup", target="t", resource=f"r/{name}")
        return {"credential": signed, "request": name}

    bodies = {"a1": body(a, "a1"), "a2": body(a, "a2"), "b1": body(b, "b1")}
    release = threading.Event()
    started: List[str] = []

    def slow(name: str, got: Any) -> Any:
        started.append(got["request"])
        assert release.wait(10)
        return 200, {"counted": got["request"]}

    def waiting() -> int:
        with counter._kept_lock:
            return counter._copies_waiting

    def until(n: int) -> None:
        deadline = time.monotonic() + 10
        while waiting() < n:
            assert time.monotonic() < deadline
            time.sleep(0.01)

    monkeypatch.setattr(counter, "answer", slow)
    busy = (503, {"ok": False, "reasons": ["counter_unavailable"]})
    with ThreadPoolExecutor(8) as pool:
        firsts = [pool.submit(counter.count, bodies[n]) for n in ("a1", "a2", "b1")]
        deadline = time.monotonic() + 10
        while len(started) < 3:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        # Two copies from a wait, of two different calls.
        copies = [pool.submit(counter.count, bodies[n]) for n in ("a1", "a2")]
        until(2)
        # A third from a is one too many for that caller, of any of its calls.
        assert counter.count(bodies["a1"]) == busy
        assert counter.count(bodies["a2"]) == busy
        # b has its own places: its copy waits.
        copies.append(pool.submit(counter.count, bodies["b1"]))
        until(3)
        # Three wait over all: a second copy from b is refused too.
        assert counter.count(bodies["b1"]) == busy
        release.set()
        assert [f.result(10)[1]["counted"] for f in firsts] == ["a1", "a2", "b1"]
        assert [f.result(10)[1]["counted"] for f in copies] == ["a1", "a2", "b1"]
    assert waiting() == 0 and counter._copies_of == {}
    # Once answered, a copy is answered from what was kept, with no wait.
    assert counter.count(bodies["a1"]) == (200, {"counted": "a1"})


def test_a_copy_is_put_to_its_caller_only_when_its_signature_checks_out():
    from vouch.servers.vitals.count import _signed_by

    agent = AgentIdentity(persist=False)
    signed = agent.sign(action="crm_lookup", target="t", resource="r/1")
    assert _signed_by(signed) == agent.did
    # Changed after it was signed: it is nobody's, and shares one allowance.
    bent = dict(signed, validUntil="2099-01-01T00:00:00Z")
    assert _signed_by(bent) == ""
    # Naming another caller as its issuer does not make it theirs.
    other = AgentIdentity(persist=False)
    assert _signed_by(dict(signed, issuer=other.did)) == ""
    assert _signed_by(None) == "" and _signed_by({"issuer": agent.did}) == ""
    # A value the check cannot even read (as a direct call may hold): nobody's,
    # not a failure of the service.
    assert _signed_by(dict(signed, validUntil=b"x")) == ""
    assert _signed_by(dict(signed, credentialSubject={1, 2})) == ""
