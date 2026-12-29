"""Attack: a borrowed live pass, another agent's or another card's.

A job pass names one subject, one session key, one card and one vitals
service, for at most 30 seconds. A helper that shows the lead's pass, or a
pass for another card, is refused by the guard (the core's session step).
The counter makes the same check again for itself (``job_pass_refusal`` in
vouch/servers/vitals/count.py), and is attacked the same way.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from _attack_world import (  # noqa: E402
    TARGET,
    Session,
    VitalsCardWorld,
    card_digest,
    identity,
    now_text,
    resign_doc,
    sign_call,
    vitals_body,
)


def _helper(w):
    from vouch.delegation.grants import grant_chain

    helper = identity()
    grant = w.lead.delegate(
        to=helper.did,
        action=["run_tests", "crm_lookup"],
        parent_credential=[w.card],
        valid_seconds=600,
    )
    return helper, grant_chain([w.card], grant)


def test_a_helper_with_its_own_pass_works():
    w = VitalsCardWorld()
    helper, chain = _helper(w)
    own = Session()
    decision = w.call(
        helper, chain, "run_tests", {}, live_pass=w.pass_for(helper, own), proof_by=own
    )
    assert decision.allowed, decision


def test_a_helper_showing_the_leads_pass_and_proof_key_is_refused():
    """The lead hands its pass over (or it is read off the wire). The helper
    signs its own call; the pass is the lead's."""
    w = VitalsCardWorld()
    helper, chain = _helper(w)
    lead_pass = w.pass_for(w.lead)
    # Even with the lead's session key (the lead gave it away in memory),
    # the pass names another subject.
    decision = w.call(helper, chain, "run_tests", {}, live_pass=lead_pass, proof_by=w.session)
    assert not decision.allowed, decision
    assert decision.note == "live_pass_subject_mismatch", decision


def test_a_helper_showing_the_leads_pass_with_its_own_session_key_is_refused():
    w = VitalsCardWorld()
    helper, chain = _helper(w)
    decision = w.call(
        helper, chain, "run_tests", {}, live_pass=w.pass_for(w.lead), proof_by=Session()
    )
    assert decision.code == "job_session_proof_invalid", decision


def test_a_pass_for_another_card_is_refused():
    from vouch.job._rules import issue_card, new_ids

    w = VitalsCardWorld()
    other = issue_card(
        w.owner, w.lead.did, vitals_body(w.vitals.did), store_id=new_ids()["storeId"], target=TARGET
    )
    other_pass = w.pass_for(w.lead, digest=card_digest(other))
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=other_pass)
    # The core has no code of its own for this: the pass is not a job pass
    # for this card (the same code as the shared vector).
    assert decision.code == "job_pass_missing", decision


def test_a_pass_from_another_vitals_the_guard_also_trusts_is_refused():
    """A second vitals service signs a pass for the same card: for a job
    call only the card's vitals counts."""
    w = VitalsCardWorld()
    second = identity()
    decision = w.call(
        w.lead, [w.card], "run_tests", {}, live_pass=w.pass_for(w.lead, vitals=second)
    )
    assert decision.code == "job_pass_wrong_vitals", decision


def test_a_pass_with_its_job_member_removed_is_refused():
    """The lead's ordinary live pass (no session key, no card) for a job call."""
    w = VitalsCardWorld()
    plain = resign_doc(
        w.pass_for(w.lead),
        w.vitals,
        lambda d: [d["credentialSubject"].pop(k) for k in ("sessionKey", "job")],
    )
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=plain)
    assert decision.code == "job_pass_missing", decision


def test_a_pass_whose_session_key_was_swapped_after_signing_is_refused():
    w = VitalsCardWorld()
    thief = Session()
    swapped = w.pass_for(w.lead)
    swapped["credentialSubject"] = dict(swapped["credentialSubject"], sessionKey=thief.key)
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=swapped, proof_by=thief)
    # The pass's signature no longer holds.
    assert decision.code == "job_pass_wrong_vitals", decision


# -- the same at the counter ------------------------------------------------------


def _counter_refusal(w, live_pass, proof_by, who=None, chain=None):
    from vouch.servers.vitals.count import job_pass_refusal

    who = who or w.lead
    credential = sign_call(who, chain or [w.card], w.card, "run_tests", {})
    proof = None if proof_by is None else proof_by.prove(credential, w.now)
    return job_pass_refusal(live_pass, proof, credential, w.vitals.did, now_text(w.now))


def test_the_counter_takes_the_right_pass():
    w = VitalsCardWorld()
    assert _counter_refusal(w, w.pass_for(w.lead), w.session) is None


def test_the_counter_refuses_a_call_with_no_pass():
    w = VitalsCardWorld()
    found = _counter_refusal(w, None, w.session)
    assert found is not None and found[0] == "job_pass_missing", found


def test_the_counter_refuses_a_call_with_no_session_proof():
    w = VitalsCardWorld()
    found = _counter_refusal(w, w.pass_for(w.lead), None)
    assert found is not None and found[0] == "job_session_proof_missing", found


def test_the_counter_refuses_another_agents_pass():
    w = VitalsCardWorld()
    helper, chain = _helper(w)
    found = _counter_refusal(w, w.pass_for(w.lead), w.session, helper, chain)
    assert found is not None and found[0] == "job_pass_wrong_vitals", found


def test_the_counter_refuses_a_pass_for_another_card():
    w = VitalsCardWorld()
    found = _counter_refusal(w, w.pass_for(w.lead, digest="uEiA" + "A" * 43), w.session)
    assert found is not None and found[0] == "job_pass_missing", found


def test_the_counter_refuses_a_session_proof_by_another_key():
    w = VitalsCardWorld()
    found = _counter_refusal(w, w.pass_for(w.lead), Session())
    assert found is not None and found[0] == "job_session_proof_invalid", found


def test_the_counter_refuses_a_pass_signed_by_someone_else():
    w = VitalsCardWorld()
    found = _counter_refusal(w, w.pass_for(w.lead, vitals=identity()), w.session)
    assert found is not None and found[0] == "job_pass_wrong_vitals", found


def test_the_counter_refuses_an_old_pass():
    w = VitalsCardWorld()
    old = w.pass_for(w.lead, start=w.now - timedelta(seconds=60))
    found = _counter_refusal(w, old, w.session)
    assert found is not None and found[0] == "job_pass_stale", found
