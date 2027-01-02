"""Attack: forged or replayed heartbeats, owner yeses, stops and count
answers.

A forger signs with a key that is not the one the check wants; a replayer
resends something real, later, or for something else. Guard reports are in
test_reports_and_holds.py (they wait for B5).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import (  # noqa: E402
    BODY,
    TARGET,
    Served,
    World,
    check,
    identity,
    now_text,
    resign_doc,
    sign_call,
)

# -- heartbeats ---------------------------------------------------------------


def _session(w):
    from vouch.heartbeat.session import HeartbeatSession

    return HeartbeatSession(subject_did=w.lead.did, signer=w.lead._signer, audience=[w.vitals.did])


def test_a_heartbeat_signed_by_another_key_is_refused():
    with World() as w:
        req = _session(w).build_request()
        req.sign(identity()._signer)  # the forger's key, the lead's DID
        status, reply = w.post("/heartbeat", req.to_dict())
        assert status == 422 and reply["ok"] is False, reply
        assert not reply.get("livePass"), reply


def test_a_heartbeat_changed_after_signing_is_refused():
    with World() as w:
        body = _session(w).build_request().to_dict()
        body["behavioralDigest"] = dict(body["behavioralDigest"], apiCalls=7)
        status, reply = w.post("/heartbeat", body)
        assert status == 422 and reply["ok"] is False, reply


def test_a_replayed_heartbeat_gets_no_new_pass():
    with World() as w:
        body = _session(w).build_request().to_dict()
        status, first = w.post("/heartbeat", body)
        assert status == 200 and first["ok"] is True, first
        status, again = w.post("/heartbeat", body)
        # The same heartbeat seen again is answered with the pass it already
        # got, or refused; it never makes a newer pass.
        if status == 200:
            assert again["livePass"]["validFrom"] == first["livePass"]["validFrom"], again
        else:
            assert again["ok"] is False, again


def test_a_heartbeat_replayed_for_another_agent_is_refused():
    with World() as w:
        body = _session(w).build_request().to_dict()
        body["subject_did"] = identity().did
        status, reply = w.post("/heartbeat", body)
        assert status == 422 and reply["ok"] is False, reply


# -- the owner's yes -------------------------------------------------------------


def _ask(w, guard, env="prod"):
    arguments = {"env": env}
    credential = sign_call(w.lead, [w.card], w.card, "deploy", arguments)
    asked = check(guard, credential, "deploy", arguments)
    assert asked.code == "job_ask", asked
    n = int(re.search(r"Request (\d+) is waiting", str(asked.detail)).group(1))
    return n, credential, arguments


def _owner_yes(w, n):
    from vouch.job import sign_approval

    store = w.job_store()
    (request,) = store.requests_as(w.owner, w.card, n)
    return store, sign_approval(w.owner, w.card, request)


def test_a_yes_signed_by_the_agent_is_refused():
    from vouch.job import sign_approval

    with World() as w:
        guard = w.guard()
        n, credential, arguments = _ask(w, guard)
        store, real = _owner_yes(w, n)
        # The lead's own key cannot sign the owner's yes ...
        with pytest.raises(ValueError):
            sign_approval(w.lead, w.card, store.requests_as(w.owner, w.card, n)[0])
        # ... so it writes one by hand: the owner's yes, signed by the lead.
        forged = resign_doc(real, w.lead)
        with pytest.raises(ValueError):
            store.approve(n, forged, w.card)
        again = check(
            guard, sign_call(w.lead, [w.card], w.card, "deploy", arguments), "deploy", arguments
        )
        assert not again.allowed, again


def test_a_yes_is_used_once_and_kept_once():
    with World() as w:
        a, b = w.guard(), w.guard()
        n, _, arguments = _ask(w, a)
        store, yes = _owner_yes(w, n)
        store.approve(n, yes, w.card)
        with pytest.raises(ValueError):
            store.approve(n, yes, w.card)  # the same yes sent again
        ran = [
            check(
                g, sign_call(w.lead, [w.card], w.card, "deploy", arguments), "deploy", arguments
            ).allowed
            for g in (a, b, a)
        ]
        assert sum(ran) == 1, ran


def test_a_yes_for_one_request_does_not_approve_another():
    with World() as w:
        guard = w.guard()
        n_prod, _, _ = _ask(w, guard, env="prod")
        n_test, _, test_args = _ask(w, guard, env="staging")
        store, yes_prod = _owner_yes(w, n_prod)
        with pytest.raises(ValueError):
            store.approve(n_test, yes_prod, w.card)
        decision = check(
            guard, sign_call(w.lead, [w.card], w.card, "deploy", test_args), "deploy", test_args
        )
        assert decision.code == "job_ask", decision


def test_a_yes_for_another_card_is_refused():
    from vouch.job._rules import issue_card

    with World() as w:
        guard = w.guard()
        n, _, arguments = _ask(w, guard)
        store, yes = _owner_yes(w, n)
        other = issue_card(w.owner, w.lead.did, BODY, store_id=w.store.store_id, target=TARGET)
        with pytest.raises(ValueError):
            store.approve(n, yes, other)


# -- the stop ----------------------------------------------------------------------


def _works(w, guard, customer):
    arguments = {"customer_id": customer}
    return check(
        guard, sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments), "crm_lookup", arguments
    )


def test_a_stop_signed_by_the_agent_is_refused():
    from vouch.job import sign_stop
    from vouch.job._rules import rule

    with World() as w:
        guard = w.guard()
        with pytest.raises(ValueError):
            sign_stop(w.lead, w.card)
        forged = resign_doc(sign_stop(w.owner, w.card), w.lead)
        with pytest.raises(ValueError):
            w.job_store().stop(forged, w.card)
        # Hand-built with the core's own builder and the lead's seed.
        try:
            hand = rule(
                "job.stopBuild",
                card=dict(w.card),
                seed=w.lead._signer._raw_priv.private_bytes_raw().hex(),
            )["stop"]
        except ValueError:
            hand = None
        if hand is not None:
            with pytest.raises(ValueError):
                w.job_store().stop(hand, w.card)
        assert _works(w, guard, "C1").allowed


def test_a_stop_of_another_card_replayed_against_this_one_stops_nothing():
    from vouch.job import sign_stop
    from vouch.job._rules import issue_card

    with World() as w:
        guard = w.guard()
        other = issue_card(w.owner, w.lead.did, BODY, store_id=w.store.store_id, target=TARGET)
        stop_other = sign_stop(w.owner, other)
        w.job_store().stop(stop_other, other)
        with pytest.raises(ValueError):
            w.job_store().stop(stop_other, w.card)
        assert _works(w, guard, "C1").allowed


def test_a_stop_cannot_be_turned_into_a_start():
    """A stop that was sent cannot be undone by sending anything else: the
    card stays stopped at every guard."""
    from vouch.job import sign_stop

    with World() as w:
        a, b = w.guard(), w.guard()
        stop = sign_stop(w.owner, w.card)
        w.job_store().stop(stop, w.card)
        w.job_store().stop(stop, w.card)  # sent again: no change, no error
        # The stop changed by hand into something else no longer checks out.
        changed = {k: v for k, v in stop.items()}
        changed["decision"] = "continue"
        status, reply = w.post("/stop", {"stop": changed, "card": w.card})
        assert status == 422 and reply["ok"] is False, reply
        assert _works(w, a, "C1").code == "job_stopped"
        assert _works(w, b, "C2").code == "job_stopped"


# -- count answers --------------------------------------------------------------------


def test_a_fake_vitals_with_its_own_key_is_not_believed():
    """Someone stands up a counter of their own that says yes to everything,
    signed with its key. The guard pins the card's vitals DID."""
    from vouch.heartbeat.vitals import HeartbeatVitals
    from vouch.job import MemoryJobStore
    from vouch.servers.vitals.count import VitalsCounter
    from vouch.servers.vitals.server import create_vitals_app

    with World() as w:
        fake = identity()
        counter = VitalsCounter(
            MemoryJobStore(store_id=w.store.store_id), signer=fake._signer, owners=[w.owner.did]
        )
        app = create_vitals_app(
            coordinator=HeartbeatVitals(key_resolver=lambda d: None, vitals_did=fake.did),
            signer=fake._signer,
            counter=counter,
        )
        served = Served(app).start()
        try:
            guard = w.guard(store=w.job_store(url=served.url))
            for n in range(3):
                assert _works(w, guard, f"C{n}").code == "job_store_unavailable"
        finally:
            served.stop()


def _count_answer(w, credential, arguments):
    """What a guard sends for one count, and the vitals service's answer."""
    from vouch.job._rules import rule

    made = rule("job.countRequest", credential=credential, arguments=arguments)
    status, reply = w.post("/count", made["request"])
    assert status == 200, reply
    return made["request"], reply["answer"]


def _verify(w, answer, sent, now, kind="count", vitals=None, store=None):
    from vouch.job._rules import rule

    return rule(
        "job.countVerify",
        requirePostQuantum=False,
        answer=answer,
        vitals=vitals or w.vitals.did,
        kind=kind,
        request=sent,
        store=store or w.store.store_id,
        now=now,
    )["said"]


def test_a_count_answer_for_one_call_does_not_pass_for_another():
    from vouch.job._rules import rule

    with World() as w:
        a_args, b_args = {"customer_id": "C1"}, {"customer_id": "C2"}
        a = sign_call(w.lead, [w.card], w.card, "crm_lookup", a_args)
        b = sign_call(w.lead, [w.card], w.card, "crm_lookup", b_args)
        sent, answer = _count_answer(w, a, a_args)
        now = now_text()
        assert _verify(w, answer, sent, now) == {"answer": "allowed"}
        for_b = rule("job.countRequest", credential=b, arguments=b_args, nonce=sent["nonce"])
        with pytest.raises(ValueError, match="another request"):
            _verify(w, answer, for_b["request"], now)
        with pytest.raises(ValueError, match="another request"):
            _verify(w, answer, dict(sent, nonce="x" * 22), now)
        with pytest.raises(ValueError, match="not from the vitals service"):
            _verify(w, answer, sent, now, vitals=identity().did)
        with pytest.raises(ValueError, match="not an answer to a look"):
            _verify(w, answer, sent, now, kind="look")
        with pytest.raises(ValueError, match="another store"):
            _verify(w, answer, sent, now, store="st_other")


def test_an_old_count_answer_is_not_believed():
    with World() as w:
        args = {"customer_id": "C1"}
        a = sign_call(w.lead, [w.card], w.card, "crm_lookup", args)
        sent, answer = _count_answer(w, a, args)
        # Good for 30 seconds, with 5 seconds of skew.
        for seconds in (36, 60, 3600):
            later = now_text(datetime.now(timezone.utc) + timedelta(seconds=seconds))
            with pytest.raises(ValueError, match="not fresh"):
                _verify(w, answer, sent, later)


def test_a_changed_count_answer_is_not_believed():
    with World() as w:
        args = {"customer_id": "C1"}
        a = sign_call(w.lead, [w.card], w.card, "crm_lookup", args)
        sent, answer = _count_answer(w, a, args)
        changed = dict(answer)
        subject = dict(changed["credentialSubject"])
        subject["answer"] = "allowed" if subject.get("answer") != "allowed" else "full"
        changed["credentialSubject"] = subject
        with pytest.raises(ValueError, match="does not verify"):
            _verify(w, changed, sent, now_text())
