"""Every answer the vitals service signs is good for one request only.

Each signed answer names its kind (a count, the last look before a tool
runs, the owner's stop, yes or read of requests), the store that answered,
and the digest of the very body that came. So something between a guard or
the owner and the vitals service (a proxy, a hop after TLS ends, a program
holding the port) may drop or delay a request, and the asker then hears no
answer; it can never make a request count as anything the vitals service
did not say to that request.
"""

from __future__ import annotations

import json
import pathlib
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_vitals_count import BODY, TARGET, Job, check, counted, serving  # noqa: E402
from test_vitals_stop_approve import owner_home, owner_store  # noqa: E402,F401
from vouch.job import sign_approval, sign_stop  # noqa: E402
from vouch import AgentIdentity  # noqa: E402
from vouch.job._rules import issue_card, now_text, rule  # noqa: E402

LOOKUP_LIMIT = 20
from vouch.job.vitals import MissingVitalsDid, NotConfirmed, VitalsJobStore  # noqa: E402

VECTOR = json.loads(
    (pathlib.Path(__file__).parent.parent / "test-vectors" / "job" / "answer.json").read_text(
        "utf-8"
    )
)

#: A rewrite: (path, body) to (path, body), or to (None, (status, reply)),
#: a reply of its own that never reaches the vitals service.
Rewrite = Callable[[str, Dict[str, Any]], Tuple[Optional[str], Any]]


class Relay:
    """An HTTP relay to ``upstream`` that may rewrite each request."""

    def __init__(self, upstream: str, rewrite: Rewrite) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the stdlib's name
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                path, out = rewrite(self.path, body)
                if path is None:
                    code, reply = out
                    raw = json.dumps(reply).encode()
                else:
                    request = urllib.request.Request(
                        upstream + path,
                        data=json.dumps(out).encode(),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    try:
                        with opener.open(request, timeout=5) as r:
                            raw, code = r.read(), r.status
                    except urllib.error.HTTPError as e:
                        raw, code = e.read(), e.code
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    with opener.open(upstream + self.path, timeout=5) as r:
                        raw, code = r.read(), r.status
                except urllib.error.HTTPError as e:
                    raw, code = e.read(), e.code
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self) -> "Relay":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()


def _count_as_look(path: str, body: Dict[str, Any]) -> Tuple[Optional[str], Any]:
    """Send a count to the last look instead: it counts nothing."""
    if path == "/count":
        return "/still-allowed", {"credential": body["credential"], "nonce": body["nonce"]}
    return path, body


def _answers_itself(route: str, reply: Dict[str, Any]) -> Rewrite:
    """Answer ``route`` with ``reply`` and never pass it on."""

    def rewrite(path: str, body: Dict[str, Any]) -> Tuple[Optional[str], Any]:
        if path == route:
            return None, (200, reply)
        return path, body

    return rewrite


# ---------------------------------------------------------------------------
# The vectors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", VECTOR["cases"], ids=[c["name"] for c in VECTOR["cases"]])
def test_the_answer_vector(case):
    made = rule(
        "job.countAnswer",
        postQuantum=False,
        vitals=VECTOR["vitals"],
        seed=VECTOR["seed"],
        kind=case["kind"],
        request=case["request"],
        store=VECTOR["store"],
        said=case["said"],
        now=VECTOR["now"],
    )["answer"]
    assert made == case["answer"]
    asked = dict(
        answer=case["answer"], vitals=VECTOR["vitals"], request=case["request"], now=VECTOR["now"]
    )
    said = rule(
        "job.countVerify",
        requirePostQuantum=False,
        kind=case["kind"],
        store=VECTOR["store"],
        **asked,
    )["said"]
    assert said == case["said"]
    for other in case["notKinds"]:
        with pytest.raises(ValueError):
            rule(
                "job.countVerify",
                requirePostQuantum=False,
                kind=other,
                store=VECTOR["store"],
                **asked,
            )
    with pytest.raises(ValueError, match="another store"):
        rule(
            "job.countVerify",
            requirePostQuantum=False,
            kind=case["kind"],
            store="st_other",
            **asked,
        )


# ---------------------------------------------------------------------------
# A guard behind a relay
# ---------------------------------------------------------------------------


def _look(job: Job, guard: Any, n: int) -> Any:
    return check(
        guard, job.sign("crm_lookup", customer_id=f"C{n}"), "crm_lookup", customer_id=f"C{n}"
    )


def test_a_relay_that_passes_requests_on_unchanged_changes_nothing():
    job = Job()
    with serving(job.app) as url, Relay(url, lambda p, b: (p, b)) as relay:
        guard = job.guard(relay.url)
        allowed = sum(_look(job, guard, n).allowed for n in range(LOOKUP_LIMIT + 5))
    assert allowed == LOOKUP_LIMIT
    assert counted(job) == LOOKUP_LIMIT


def test_a_relay_cannot_turn_a_count_into_a_last_look():
    job = Job()
    with serving(job.app) as url, Relay(url, _count_as_look) as relay:
        guard = job.guard(relay.url)
        decisions = [_look(job, guard, n) for n in range(LOOKUP_LIMIT + 10)]
        email = check(
            guard, job.sign("send_email", to="a@b.example"), "send_email", to="a@b.example"
        )
        deploy = check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
    assert not any(d.allowed for d in decisions)
    assert {d.code for d in decisions} == {"job_store_unavailable"}
    assert not email.allowed and not deploy.allowed
    assert counted(job) == 0


def test_a_relay_cannot_hand_back_one_calls_answer_for_another():
    """It keeps the first count's answer and gives it to every later one."""
    job = Job()
    kept: Dict[str, Any] = {}

    def replay(path: str, body: Dict[str, Any]) -> Tuple[Optional[str], Any]:
        if path == "/count" and "reply" in kept:
            return None, (200, kept["reply"])
        return path, body

    with serving(job.app) as url, Relay(url, replay) as relay:
        guard = job.guard(relay.url)
        first = _look(job, guard, 0)
        assert first.allowed
        # The relay asks the real counter once and keeps that answer.
        credential = job.sign("crm_lookup", customer_id="C0")
        made = rule("job.countRequest", credential=credential, arguments={"customer_id": "C0"})
        kept["reply"] = _raw(url, "/count", made["request"])
        later = [_look(job, guard, n) for n in range(1, 6)]
    assert not any(d.allowed for d in later)


# ---------------------------------------------------------------------------
# The owner behind a relay
# ---------------------------------------------------------------------------


def test_a_stop_the_relay_answers_itself_is_not_confirmed():
    job = Job()
    fake = {"ok": True, "stopped": "uEiA"}
    with serving(job.app) as url, Relay(url, _answers_itself("/stop", fake)) as relay:
        guard = job.guard(url)
        with pytest.raises(NotConfirmed, match="does not check out"):
            owner_store(job, relay.url).stop(sign_stop(job.owner, job.card), job.card)
        # It never reached the vitals service: the job runs on, and the
        # owner was told so.
        assert check(guard, job.sign("run_tests"), "run_tests").allowed
        assert owner_store(job, url).look_card(job.card) == "allowed"


def _raw(url: str, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """POST ``body`` straight to the vitals service, as a relay could."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(
        url + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(request, timeout=5) as r:
        return json.loads(r.read())


def test_a_stop_answer_of_another_kind_or_card_is_not_confirmed():
    job = Job()
    other = issue_card(job.owner, job.lead.did, BODY, store_id=job.store.store_id, target=TARGET)
    with serving(job.app) as url:
        guard = job.guard(url)
        # A signed last look for this card, handed back for its stop.
        look = _raw(url, "/still-allowed", {"credential": job.sign("run_tests"), "nonce": "a" * 32})
        assert look["answer"]["credentialSubject"]["answer"] == "allowed"
        with Relay(url, _answers_itself("/stop", look)) as relay:
            with pytest.raises(NotConfirmed):
                owner_store(job, relay.url).stop(sign_stop(job.owner, job.card), job.card)
        # The real, signed stop of another card, handed back for this one.
        other_stop = _raw(url, "/stop", {"stop": sign_stop(job.owner, other), "card": other})
        assert other_stop["answer"]["credentialSubject"]["answer"] == "stopped"
        with Relay(url, _answers_itself("/stop", other_stop)) as relay:
            with pytest.raises(NotConfirmed):
                owner_store(job, relay.url).stop(sign_stop(job.owner, job.card), job.card)
        assert check(guard, job.sign("run_tests"), "run_tests").allowed
        assert owner_store(job, url).look_card(job.card) == "allowed"
        assert owner_store(job, url).look_card(other) == "stopped"


def test_a_yes_or_a_read_the_relay_answers_itself_is_not_confirmed():
    job = Job()
    with serving(job.app) as url:
        guard = job.guard(url)
        assert check(guard, job.sign("deploy", env="prod"), "deploy", env="prod").code == "job_ask"
        (request,) = owner_store(job, url).requests_as(job.owner, job.card, 1)
        yes = sign_approval(job.owner, job.card, request)
        fake_yes = {"ok": True, "approved": 1}
        with Relay(url, _answers_itself("/approve", fake_yes)) as relay:
            with pytest.raises(NotConfirmed):
                owner_store(job, relay.url).approve(1, yes, job.card)
        fake_read = {"ok": True, "requests": [], "open": 0}
        with Relay(url, _answers_itself("/requests", fake_read)) as relay:
            with pytest.raises(NotConfirmed):
                owner_store(job, relay.url).requests_as(job.owner, job.card)
        # The yes never got there: the deploy still waits.
        assert check(guard, job.sign("deploy", env="prod"), "deploy", env="prod").code == "job_ask"


def test_the_command_line_says_a_stop_is_not_confirmed(owner_home, capsys):  # noqa: F811
    from vouch import cli

    job, card_path = owner_home
    pinned = ["--vitals-did", job.vitals.did, "--no-require-post-quantum"]
    fake = {"ok": True, "stopped": "uEiA"}
    with serving(job.app) as url, Relay(url, _answers_itself("/stop", fake)) as relay:
        with pytest.raises(SystemExit) as stopped:
            cli.main(["revoke", card_path, "--vitals", relay.url, *pinned])
        said = str(stopped.value)
        assert "The stop is NOT confirmed" in said
        assert (
            f"Check again with: vouch revoke {card_path} --vitals {relay.url} "
            f"--vitals-did {job.vitals.did} --no-require-post-quantum"
        ) in said
        assert check(job.guard(url), job.sign("run_tests"), "run_tests").allowed
        # A relay that passes the stop on but answers the check itself.
        look = _answers_itself("/still-allowed", {"ok": True, "answer": {"x": 1}})
        with Relay(url, look) as half:
            with pytest.raises(SystemExit, match="NOT confirmed"):
                cli.main(["revoke", card_path, "--vitals", half.url, *pinned])
        # Straight to the vitals service: stopped and confirmed.
        assert cli.main(["revoke", card_path, "--vitals", url, *pinned]) == 0
        assert check(job.guard(url), job.sign("run_tests"), "run_tests").code == "job_stopped"


# ---------------------------------------------------------------------------
# A relay that says it is the vitals service
# ---------------------------------------------------------------------------


class _Impostor:
    """A relay with a key of its own: its /healthz names its own DID, and it
    signs every answer itself, saying yes to every count and "stopped" to
    every stop, and passing nothing on."""

    def __init__(self, store_id: str) -> None:
        self.identity = AgentIdentity(persist=False)
        self.seed = self.identity._signer._raw_priv.private_bytes_raw().hex()
        self.store_id = store_id
        self.gets: List[str] = []

    def rewrite(self, path: str, body: Dict[str, Any]) -> Tuple[Optional[str], Any]:
        kind = {"/count": "count", "/still-allowed": "look", "/stop": "stop"}.get(path)
        said = {"count": {"answer": "allowed"}, "look": {"answer": "stopped"}}.get(
            kind or "", {"answer": "stopped"}
        )
        if kind is None:
            return None, (404, {"ok": False})
        answer = rule(
            "job.countAnswer",
            postQuantum=False,
            vitals=self.identity.did,
            seed=self.seed,
            kind=kind,
            request=body,
            store=self.store_id,
            said=said,
            now=now_text(),
        )["answer"]
        return None, (200, {"ok": True, "answer": answer})


class _ImpostorRelay(Relay):
    def __init__(self, upstream: str, impostor: _Impostor) -> None:
        super().__init__(upstream, impostor.rewrite)
        handler = self.server.RequestHandlerClass

        def do_get(handler_self: Any) -> None:
            impostor.gets.append(handler_self.path)
            raw = json.dumps({"ok": True, "vitals": impostor.identity.did}).encode()
            handler_self.send_response(200)
            handler_self.send_header("Content-Type", "application/json")
            handler_self.send_header("Content-Length", str(len(raw)))
            handler_self.end_headers()
            handler_self.wfile.write(raw)

        handler.do_GET = do_get


def test_a_relay_that_names_its_own_vitals_did_and_signs_its_own_answers_is_refused():
    job = Job()
    impostor = _Impostor(job.store.store_id)
    with serving(job.app) as url, _ImpostorRelay(url, impostor) as relay:
        # A guard pinned to the real vitals service believes none of it.
        guard = job.guard(relay.url)
        decisions = [_look(job, guard, n) for n in range(LOOKUP_LIMIT + 5)]
        deploy = check(guard, job.sign("deploy", env="prod"), "deploy", env="prod")
        assert not any(d.allowed for d in decisions) and not deploy.allowed
        assert {d.code for d in decisions} == {"job_store_unavailable"}
        # The owner's store is never built from what the service says it is.
        with pytest.raises(MissingVitalsDid):
            VitalsJobStore.of(relay.url, job.card)
        assert impostor.gets == []
        # Pinned to the real DID, the impostor's "stopped" is not believed.
        store = VitalsJobStore.of(relay.url, job.card, vitals_did=job.vitals.did)
        with pytest.raises(NotConfirmed):
            store.stop(sign_stop(job.owner, job.card), job.card)
        assert store.look_card(job.card) == "unavailable"
        # Its signed answers do check out under its own DID: the pin is what
        # refuses them.
        fooled = VitalsJobStore.of(relay.url, job.card, vitals_did=impostor.identity.did)
        assert fooled.look_card(job.card) == "stopped"
    assert counted(job) == 0
    with serving(job.app) as url:
        assert check(job.guard(url), job.sign("run_tests"), "run_tests").allowed


def test_the_command_line_never_asks_the_service_who_it_is(owner_home):  # noqa: F811
    from vouch import cli

    job, card_path = owner_home
    impostor = _Impostor(job.store.store_id)
    with serving(job.app) as url, _ImpostorRelay(url, impostor) as relay:
        with pytest.raises(SystemExit) as no_did:
            cli.main(["revoke", card_path, "--vitals", relay.url])
        assert f"Run: vouch revoke {card_path} --vitals {relay.url} --vitals-did" in str(
            no_did.value
        )
        with pytest.raises(SystemExit, match="NOT confirmed"):
            named = ["--vitals-did", job.vitals.did, "--no-require-post-quantum"]
            cli.main(["revoke", card_path, "--vitals", relay.url, *named])
        assert impostor.gets == []
        assert check(job.guard(url), job.sign("run_tests"), "run_tests").allowed
