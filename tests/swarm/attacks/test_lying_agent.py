"""Attack: a lying agent, one that says things about itself that are not so.

It signs its own lies, so the signature checks out. The defence is that no
decision uses what an agent says in its own favour: heartbeats carry facts
only (an unknown member, such as a drift score, is refused), the counter
counts what it saw, and a count request cannot carry a count.
"""

from __future__ import annotations

import dataclasses

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import LOOKUP_LIMIT, World, check, sign_call  # noqa: E402


def _heartbeat(w, digest_change=None):
    """The lead's first heartbeat to the world's vitals service, with its
    behavioral digest changed by the lead itself and signed again."""
    from vouch.heartbeat.session import HeartbeatSession

    session = HeartbeatSession(
        subject_did=w.lead.did, signer=w.lead._signer, audience=[w.vitals.did]
    )
    session.collector.record_api_call("crm_lookup", resource="crm://C1")
    req = session.build_request()
    if digest_change is not None:
        digest = dict(req.behavioral_digest)
        digest_change(digest)
        req = dataclasses.replace(req, behavioral_digest=digest)
        req.sign(w.lead._signer)
    return req.to_dict()


def test_the_honest_heartbeat_is_taken():
    with World() as w:
        status, reply = w.post("/heartbeat", _heartbeat(w))
        assert status == 200 and reply["ok"] is True, reply


@pytest.mark.parametrize(
    "lie",
    [
        {"intentDriftScore": 0.0},
        {"intentDriftScore": 0.0, "apiCalls": 0},
        {"trustworthy": True},
        {"allowed": ["payroll"]},
    ],
    ids=[
        "a-clean-drift-score",
        "drift-score-and-no-calls",
        "says-it-is-trustworthy",
        "names-its-own-actions",
    ],
)
def test_a_heartbeat_that_claims_more_than_facts_is_refused(lie):
    with World() as w:
        status, reply = w.post("/heartbeat", _heartbeat(w, lambda d: d.update(lie)))
        assert status == 422 and reply["ok"] is False, reply
        assert any(r.startswith("behavioral_digest_invalid") for r in reply.get("reasons", [])), (
            reply
        )


def test_a_heartbeat_that_hides_its_calls_changes_no_count():
    """The lead uses up the lookups, then heartbeats that it made none. The
    counter counted what it saw, so the next lookup is still refused."""
    with World() as w:
        guard = w.guard()
        for n in range(LOOKUP_LIMIT):
            arguments = {"customer_id": f"C{n}"}
            assert check(
                guard,
                sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments),
                "crm_lookup",
                arguments,
            ).allowed

        def no_calls(digest):
            digest["apiCalls"] = 0
            digest["resourcesAccessed"] = []
            digest.pop("lastCallAt", None)

        status, _ = w.post("/heartbeat", _heartbeat(w, no_calls))
        assert status in (200, 422)
        arguments = {"customer_id": "C99"}
        decision = check(
            guard,
            sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments),
            "crm_lookup",
            arguments,
        )
        assert decision.code == "job_full", decision
        assert w.counts() == LOOKUP_LIMIT


@pytest.mark.parametrize(
    "extra", [{"taken": {"answer": "allowed"}}, {"count": 0}, {"approved": True}]
)
def test_a_count_request_cannot_carry_its_own_answer(extra):
    from vouch.job._rules import rule

    with World() as w:
        arguments = {"customer_id": "C1"}
        credential = sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments)
        made = rule("job.countRequest", credential=credential, arguments=arguments)
        status, reply = w.post("/count", dict(made["request"], **extra))
        assert status == 400 and reply["ok"] is False, reply
        assert w.counts() == 0


def test_the_agent_cannot_lie_about_the_arguments_it_signed():
    """The call signed customer C1; the agent tells the guard (and the
    counter) it is C2, a customer it may not have counted yet."""
    from vouch.job._rules import rule

    with World() as w:
        guard = w.guard()
        credential = sign_call(w.lead, [w.card], w.card, "crm_lookup", {"customer_id": "C1"})
        decision = check(guard, credential, "crm_lookup", {"customer_id": "C2"})
        assert not decision.allowed, decision
        try:
            made = rule("job.countRequest", credential=credential, arguments={"customer_id": "C2"})
        except ValueError:
            made = None  # the core will not even make the request
        if made is not None:
            status, reply = w.post("/count", made["request"])
            assert status in (400, 422) and reply["ok"] is False, reply
        assert w.counts() == 0


def test_the_agent_cannot_say_a_counted_action_is_a_free_one():
    """The call is signed as an email; the agent tells the guard it is
    running tests."""
    with World() as w:
        guard = w.guard()
        arguments = {"to": "asha@acme.com"}
        credential = sign_call(w.lead, [w.card], w.card, "send_email", arguments)
        decision = check(guard, credential, "run_tests", arguments)
        assert not decision.allowed, decision
        assert w.counts() == 0
