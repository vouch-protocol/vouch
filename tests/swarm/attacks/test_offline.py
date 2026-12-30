"""Attack: vitals or the counter offline, slow, broken or not in charge.

Nothing guesses. While the counter cannot give a signed answer, every call
under the card is refused at every guard (free ones too, until the job pass
bounds them) and nothing is counted. Under a vitals card, a guard with no
fresh pass refuses as the pass runs out.
"""

from __future__ import annotations

import socket
import threading
from datetime import timedelta

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import VitalsCardWorld, World, check, sign_call  # noqa: E402

CALLS = [
    ("read_file", {"path": "acme-app/src/login.py"}),
    ("run_tests", {}),
    ("crm_lookup", {"customer_id": "C1"}),
    ("send_email", {"to": "asha@acme.com"}),
    ("deploy", {"env": "prod"}),
]


def _all_refused(w, guard, code="job_store_unavailable"):
    for action, arguments in CALLS:
        decision = check(
            guard, sign_call(w.lead, [w.card], w.card, action, arguments), action, arguments
        )
        assert decision.code == code, (action, decision)


def test_with_the_counter_down_every_line_is_refused_and_nothing_counted():
    with World() as w:
        guard = w.guard()
        arguments = {"customer_id": "C0"}
        assert check(
            guard,
            sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments),
            "crm_lookup",
            arguments,
        ).allowed
        w.served.stop()
        _all_refused(w, guard)
        assert w.counts() == 1


def test_a_counter_that_does_not_hold_its_data_folder_refuses_everything():
    with World(held=lambda: False) as w:
        _all_refused(w, w.guard())
        assert w.counts() == 0


def test_a_counter_that_never_answers_is_refused_after_the_timeout():
    with World() as w:
        silent = socket.socket()
        silent.bind(("127.0.0.1", 0))
        silent.listen(64)  # takes the connection, never says a word
        try:
            port = silent.getsockname()[1]
            guard = w.guard(store=w.job_store(url=f"http://127.0.0.1:{port}", timeout=0.5))
            _all_refused(w, guard)
        finally:
            silent.close()
        assert w.counts() == 0


def test_a_counter_that_answers_rubbish_is_refused():
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Rubbish(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - the stdlib's name
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            body = b'{"ok": true, "answer": {"credentialSubject": {"answer": "allowed"}}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Rubbish)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with World() as w:
            guard = w.guard(store=w.job_store(url=f"http://127.0.0.1:{server.server_port}"))
            _all_refused(w, guard)
    finally:
        server.shutdown()


def test_a_counter_whose_store_breaks_refuses_everything():
    class Broken:
        """A store that fails on every use (a full disk, a lost lock)."""

        def __init__(self, store_id):
            self.store_id = store_id

        def __getattr__(self, name):
            def fail(*args, **kwargs):
                raise OSError("the disk is full")

            return fail

    with World() as w:
        w.counter._store._store = Broken(w.store.store_id)
        _all_refused(w, w.guard())


def test_the_counter_coming_back_does_not_forgive_what_it_counted():
    with World() as w:
        guard = w.guard()
        for n in range(20):
            arguments = {"customer_id": f"C{n}"}
            assert check(
                guard,
                sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments),
                "crm_lookup",
                arguments,
            ).allowed
        w.served.stop()
        w.served.start()
        guard = w.guard(store=w.job_store())
        arguments = {"customer_id": "C99"}
        decision = check(
            guard,
            sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments),
            "crm_lookup",
            arguments,
        )
        assert decision.code == "job_full", decision


def test_with_vitals_down_a_free_call_stops_when_its_pass_runs_out():
    """No new pass comes while vitals is down. The last one ended 6 s ago."""
    w = VitalsCardWorld()
    gone = w.pass_for(w.lead, start=w.now - timedelta(seconds=36), seconds=30)
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=gone)
    assert decision.code == "job_pass_stale", decision


def test_with_vitals_down_a_call_with_no_pass_is_refused():
    w = VitalsCardWorld()
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=None)
    assert decision.code == "job_pass_missing", decision
