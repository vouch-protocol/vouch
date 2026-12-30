"""Attack: a copied agent, the same DID running in two places.

Two copies of the lead hold the same key and work through different guards
on different servers. They share one count: together they get no more than
one agent would. One signed call shown at two guards is one call.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import LOOKUP_LIMIT, Session, VitalsCardWorld, World, check, sign_call  # noqa: E402


def test_two_copies_at_two_guards_share_one_limit():
    with World() as w:
        guards = [w.guard(), w.guard()]
        start = threading.Barrier(40)

        def look(n: int) -> bool:
            arguments = {"customer_id": f"C{n}"}
            credential = sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments)
            start.wait(30)
            # Copy A takes even customers through guard 0, copy B odd ones
            # through guard 1.
            return check(guards[n % 2], credential, "crm_lookup", arguments).allowed

        with ThreadPoolExecutor(max_workers=40) as pool:
            allowed = sum(pool.map(look, range(40)))
        assert allowed == LOOKUP_LIMIT
        assert w.counts() == LOOKUP_LIMIT


def test_one_signed_call_shown_at_two_guards_counts_once():
    with World() as w:
        a, b = w.guard(), w.guard()
        arguments = {"to": "asha@acme.com"}
        credential = sign_call(w.lead, [w.card], w.card, "send_email", arguments)
        first = check(a, credential, "send_email", arguments)
        second = check(b, credential, "send_email", arguments)
        assert first.allowed, first
        assert not second.allowed, second
        assert w.counts() == 1


def test_the_same_call_shown_at_two_guards_at_once_runs_once():
    with World() as w:
        guards = [w.guard() for _ in range(4)]
        arguments = {"customer_id": "C7"}
        credential = sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments)
        start = threading.Barrier(len(guards))

        def show(guard):
            start.wait(30)
            return check(guard, credential, "crm_lookup", arguments).allowed

        with ThreadPoolExecutor(max_workers=len(guards)) as pool:
            ran = sum(pool.map(show, guards))
        assert ran == 1
        assert w.counts() == 1


def test_a_copy_with_its_own_session_cannot_use_the_first_copys_pass():
    """Under a vitals card a copy opens its own session, so it holds a
    session key the lead's pass does not name."""
    w = VitalsCardWorld()
    copy_session = Session()
    assert w.call(w.lead, [w.card], "run_tests", {}).allowed
    refused = w.call(w.lead, [w.card], "run_tests", {}, proof_by=copy_session)
    assert refused.code == "job_session_proof_invalid", refused
