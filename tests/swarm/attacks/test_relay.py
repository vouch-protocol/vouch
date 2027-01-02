"""Attack: something on the path between a guard (or the owner) and the
vitals service.

The guard signs nothing and trusts only what the vitals service signed for
this very call and this very request. So a relay in between (a proxy, a hop
after TLS ends, a process holding the port the guard points at) may read,
drop, delay or reroute requests, and still must not make a call count as
anything the counter did not say to that count.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import LOOKUP_LIMIT, World, check, sign_call  # noqa: E402
from vouch.job.vitals import NotConfirmed  # noqa: E402


#: A rewrite: (path, body) to (path, body), or to a reply of its own
#: ((status, reply) with path None) that never reaches the vitals service.
Rewrite = Callable[[str, Dict[str, Any]], Tuple[Optional[str], Any]]


class Relay:
    """An HTTP relay to ``upstream`` that may rewrite each request."""

    def __init__(self, upstream: str, rewrite: Rewrite) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - the stdlib's name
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

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self) -> "Relay":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()


def _as_is(path, body):
    return path, body


def _count_as_look(path, body):
    """Send a count to the last-look route instead: it counts nothing."""
    if path == "/count":
        return "/still-allowed", {"credential": body["credential"], "nonce": body["nonce"]}
    return path, body


def _look(w, guard, n):
    arguments = {"customer_id": f"C{n}"}
    return check(
        guard, sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments), "crm_lookup", arguments
    )


def test_a_relay_that_passes_requests_on_unchanged_changes_nothing():
    with World() as w, Relay(w.url, _as_is) as relay:
        guard = w.guard(store=w.job_store(url=relay.url))
        allowed = sum(_look(w, guard, n).allowed for n in range(LOOKUP_LIMIT + 5))
        assert allowed == LOOKUP_LIMIT
        assert w.counts() == LOOKUP_LIMIT


def test_a_relay_cannot_turn_a_count_into_a_last_look():
    with World() as w, Relay(w.url, _count_as_look) as relay:
        guard = w.guard(store=w.job_store(url=relay.url))
        decisions = [_look(w, guard, n) for n in range(LOOKUP_LIMIT + 10)]
        assert sum(d.allowed for d in decisions) == 0
        assert {d.code for d in decisions} == {"job_store_unavailable"}
        assert w.counts() == 0


def test_a_relay_cannot_get_an_ask_first_call_run_without_a_yes():
    with World() as w, Relay(w.url, _count_as_look) as relay:
        guard = w.guard(store=w.job_store(url=relay.url))
        arguments = {"env": "prod"}
        decision = check(
            guard, sign_call(w.lead, [w.card], w.card, "deploy", arguments), "deploy", arguments
        )
        assert not decision.allowed, decision


def test_a_relay_that_drops_the_live_pass_cannot_make_a_count_pass():
    """It strips what it can: the count still runs on the signed call."""

    def strip(path, body):
        body = dict(body)
        body.pop("livePass", None)
        body.pop("sessionProof", None)
        return path, body

    with World() as w, Relay(w.url, strip) as relay:
        guard = w.guard(store=w.job_store(url=relay.url))
        allowed = sum(_look(w, guard, n).allowed for n in range(LOOKUP_LIMIT + 5))
        assert allowed == LOOKUP_LIMIT


# -- the owner's routes ------------------------------------------------------------


def test_a_relay_cannot_tell_the_owner_a_stop_landed_when_it_did_not():
    from vouch.job import sign_stop

    def swallow(path, body):
        if path == "/stop":
            return None, (200, {"ok": True, "stopped": "uEiA"})
        return path, body

    with World() as w, Relay(w.url, swallow) as relay:
        guard = w.guard()
        with pytest.raises(NotConfirmed):
            w.job_store(url=relay.url).stop(sign_stop(w.owner, w.card), w.card)
        # The stop never landed, and the owner was told: the job runs on.
        assert _look(w, guard, 1).allowed


def test_a_stop_through_an_honest_relay_reaches_every_guard():
    from vouch.job import sign_stop

    with World() as w, Relay(w.url, _as_is) as relay:
        guard = w.guard()
        w.job_store(url=relay.url).stop(sign_stop(w.owner, w.card), w.card)
        assert _look(w, guard, 1).code == "job_stopped"


def test_a_relay_cannot_dress_up_a_request_for_the_owners_yes():
    """The relay shows the owner the prod deploy request with the staging
    arguments. The owner's yes is refused before it is signed."""
    import re

    from vouch.job import sign_approval

    with World() as w:
        guard = w.guard()
        filed = {}
        for env in ("staging", "prod"):
            arguments = {"env": env}
            asked = check(
                guard, sign_call(w.lead, [w.card], w.card, "deploy", arguments), "deploy", arguments
            )
            filed[env] = int(re.search(r"Request (\d+) is waiting", str(asked.detail)).group(1))
        (prod,) = w.job_store().requests_as(w.owner, w.card, filed["prod"])
        shown = dict(prod, arguments={"env": "staging"})

        def dress(path, body):
            if path == "/requests":
                return None, (200, {"ok": True, "requests": [shown], "open": 1})
            return path, body

        with Relay(w.url, dress) as relay:
            # The read the relay made up carries no vitals signature for this
            # very read, so the owner is never shown it.
            with pytest.raises(NotConfirmed):
                w.job_store(url=relay.url).requests_as(w.owner, w.card, filed["prod"])
            # Even shown it some other way, the owner's yes is refused.
            with pytest.raises(ValueError):
                sign_approval(w.owner, w.card, shown)
        arguments = {"env": "prod"}
        decision = check(
            guard, sign_call(w.lead, [w.card], w.card, "deploy", arguments), "deploy", arguments
        )
        assert decision.code == "job_ask", decision


# -- a stand-in vitals service with a key of its own -----------------------------


class OwnVitals:
    """Something at the vitals address that names its own DID on /healthz
    and signs a yes to every count and every last look with its own key."""

    def __init__(self, store_id: str) -> None:
        from vouch.job._rules import now_text, rule

        from _attack_world import identity, seed_of

        me = identity()
        self.did = me.did

        class Handler(BaseHTTPRequestHandler):
            def _send(self, reply):
                raw = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802 - the stdlib's name
                self._send({"ok": True, "vitals": me.did})

            def do_POST(self):  # noqa: N802
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                kind = {"/count": "count", "/still-allowed": "look"}.get(self.path)
                if kind is None:
                    self._send({"ok": False, "reasons": ["not_here"]})
                    return
                answer = rule(
                    "job.countAnswer",
                    postQuantum=False,
                    vitals=me.did,
                    seed=seed_of(me),
                    kind=kind,
                    request=body,
                    store=store_id,
                    said={"answer": "allowed"},
                    now=now_text(),
                )["answer"]
                self._send({"ok": True, "answer": answer})

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self) -> "OwnVitals":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()


def _guard_at(w, store):
    from vouch import Guard
    from vouch.replay import MemoryReplayStore

    from _attack_world import rules_for

    return Guard(
        rules_for(w.owner.did), job_store=store, replay_store=MemoryReplayStore(), audit=False
    )


def test_a_stand_in_with_its_own_key_is_refused_when_the_guard_pins_the_vitals_did():
    """The control: a guard told the real vitals DID believes no other key."""
    with World() as w, OwnVitals(w.store.store_id) as fake:
        guard = w.guard(store=w.job_store(url=fake.url))
        decisions = [_look(w, guard, n) for n in range(LOOKUP_LIMIT + 5)]
        assert sum(d.allowed for d in decisions) == 0
        assert {d.code for d in decisions} == {"job_store_unavailable"}


def test_a_stand_in_that_names_its_own_did_on_healthz_is_not_believed():
    """The guard reads the vitals DID from whatever answers at the address
    (``VitalsJobStore.of``): the stand-in names its own and signs a yes to
    everything. Either the store refuses to start without a DID from the
    card or a pinned setting, or every call is refused."""
    from vouch.job.vitals import VitalsJobStore

    with World() as w, OwnVitals(w.store.store_id) as fake:
        try:
            store = VitalsJobStore.of(fake.url, w.card)
        except ValueError:
            return
        assert store.vitals != fake.did
        guard = _guard_at(w, store)
        allowed = sum(_look(w, guard, n).allowed for n in range(LOOKUP_LIMIT + 10))
        arguments = {"env": "prod"}
        deploy = check(
            guard, sign_call(w.lead, [w.card], w.card, "deploy", arguments), "deploy", arguments
        )
        assert allowed == 0 and not deploy.allowed, (allowed, deploy)
