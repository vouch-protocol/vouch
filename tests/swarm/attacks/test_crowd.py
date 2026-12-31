"""Attack: 100 helpers calling at once against a limit of 20.

Each helper is a fresh DID with its own grant under the card, and every
helper fires at the same moment, through four guards on four "servers",
at one vitals counter. The family limit holds exactly: never 21.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import LOOKUP_LIMIT, World, check, sign_call  # noqa: E402

HELPERS = 100


#: Seconds a guard waits for the counter. A hundred calls at once, with the
#: guards and the counter in one test process on a busy test machine, can take
#: longer than the 2 seconds a guard waits by default. A guard that gets no
#: answer refuses the call (tests/swarm/attacks/test_offline.py); here the
#: question is the shared limit, so the guards wait as long as the burst takes.
BURST_WAIT = 20


def _guards(w, n=4):
    return [w.guard(store=w.job_store(timeout=BURST_WAIT)) for _ in range(n)]


def _fire(w, guards, calls):
    """Every planned call at once: (agent, chain, action, arguments)."""
    signed = [(sign_call(a, c, w.card, action, args), action, args) for a, c, action, args in calls]
    start = threading.Barrier(len(signed))

    def one(n):
        credential, action, args = signed[n]
        start.wait(60)
        return check(guards[n % len(guards)], credential, action, args)

    with ThreadPoolExecutor(max_workers=len(signed)) as pool:
        return list(pool.map(one, range(len(signed))))


def test_a_hundred_helpers_looking_up_a_hundred_customers_get_twenty():
    with World() as w:
        guards = _guards(w)
        helpers = [w.helper() for _ in range(HELPERS)]
        calls = [(h, c, "crm_lookup", {"customer_id": f"C{n}"}) for n, (h, c) in enumerate(helpers)]
        decisions = _fire(w, guards, calls)
        allowed = [d for d in decisions if d.allowed]
        refused = {d.code for d in decisions if not d.allowed}
        assert len(allowed) == LOOKUP_LIMIT, (len(allowed), refused)
        assert refused == {"job_full"}, refused
        assert w.counts() == LOOKUP_LIMIT


def test_a_hundred_helpers_sending_an_email_get_one():
    with World() as w:
        guards = _guards(w)
        helpers = [w.helper(actions=("send_email",)) for _ in range(HELPERS)]
        calls = [(h, c, "send_email", {"to": "asha@acme.com"}) for h, c in helpers]
        decisions = _fire(w, guards, calls)
        assert sum(d.allowed for d in decisions) == 1
        assert w.counts() == 1


def test_a_hundred_showings_of_one_signed_call_count_once():
    with World() as w:
        guards = _guards(w)
        arguments = {"customer_id": "C1"}
        credential = sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments)
        start = threading.Barrier(HELPERS)

        def one(n):
            start.wait(60)
            return check(guards[n % 4], credential, "crm_lookup", arguments).allowed

        with ThreadPoolExecutor(max_workers=HELPERS) as pool:
            assert sum(pool.map(one, range(HELPERS))) == 1
        assert w.counts() == 1


def test_helpers_made_by_helpers_share_the_same_limit():
    """Twenty helpers each make five helpers of their own: still 20."""
    from vouch.delegation.grants import grant_chain

    from _attack_world import identity

    with World() as w:
        guards = _guards(w)
        calls = []
        for n in range(20):
            helper, chain = w.helper()
            for m in range(5):
                grandchild = identity()
                grant = helper.delegate(
                    to=grandchild.did,
                    action=["crm_lookup"],
                    parent_credential=chain,
                    valid_seconds=600,
                )
                calls.append(
                    (
                        grandchild,
                        grant_chain(chain, grant),
                        "crm_lookup",
                        {"customer_id": f"C{n}-{m}"},
                    )
                )
        decisions = _fire(w, guards, calls)
        assert sum(d.allowed for d in decisions) == LOOKUP_LIMIT
        assert w.counts() == LOOKUP_LIMIT
