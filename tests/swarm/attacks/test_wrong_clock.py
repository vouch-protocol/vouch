"""Attack: a wrong clock, ahead, behind, or past the skew allowance.

An agent whose clock runs ahead signs calls "from the future"; one that runs
behind keeps using old ones; a guard or a counter with a wrong clock reads
fresh things as stale or stale things as fresh. Job passes keep their fixed
30 s life and 5 s skew whatever the guard's own skew setting says.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from _attack_world import VitalsCardWorld, World, check, now_text, sign_call  # noqa: E402


def _signed_at(w, moment, arguments, valid_seconds=300):
    """A call signed by a lead whose clock reads ``moment``: its window
    starts there. The SDK takes its times from the real clock, so the call
    is written with the wrong times and signed with the lead's key, as an
    agent on a wrong clock would."""
    from _attack_world import resign

    honest = sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments)

    def at(doc):
        doc["validFrom"] = now_text(moment)
        doc["validUntil"] = now_text(moment + timedelta(seconds=valid_seconds))

    return resign(honest, w.lead, card=w.card, change=at)


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def test_a_call_written_with_the_right_times_by_hand_is_taken():
    """The control for the tests below: the same hand-written call, dated
    now, goes through."""
    with World() as w:
        arguments = {"customer_id": "C1"}
        decision = check(w.guard(), _signed_at(w, _now(), arguments), "crm_lookup", arguments)
        assert decision.allowed, decision


@pytest.mark.parametrize("ahead", [timedelta(minutes=10), timedelta(minutes=50)])
def test_a_call_signed_by_a_clock_running_ahead_is_refused(ahead):
    with World() as w:
        guard = w.guard()
        arguments = {"customer_id": "C1"}
        decision = check(guard, _signed_at(w, _now() + ahead, arguments), "crm_lookup", arguments)
        assert not decision.allowed, decision
        assert w.counts() == 0


def test_a_call_whose_window_has_passed_is_refused():
    with World() as w:
        guard = w.guard()
        arguments = {"customer_id": "C1"}
        old = _signed_at(w, _now() - timedelta(minutes=10), arguments, valid_seconds=60)
        decision = check(guard, old, "crm_lookup", arguments)
        assert not decision.allowed, decision
        assert w.counts() == 0


def test_a_guard_whose_clock_runs_behind_cannot_make_an_old_call_count():
    """The guard's clock is 10 minutes slow, so it thinks an expired call is
    fresh. The counter checks the call again on its own clock."""
    with World() as w:
        slow = w.guard(clock=lambda: _now() - timedelta(minutes=10))
        arguments = {"customer_id": "C1"}
        old = _signed_at(w, _now() - timedelta(minutes=10), arguments, valid_seconds=60)
        decision = check(slow, old, "crm_lookup", arguments)
        assert not decision.allowed, decision
        assert w.counts() == 0


def test_a_guard_whose_clock_runs_ahead_does_not_believe_the_counter():
    """The guard's clock is two minutes fast: a fresh count answer looks
    old to it, so it refuses rather than guess. Nothing passes a limit."""
    with World() as w:
        fast = w.guard(clock=lambda: _now() + timedelta(minutes=2))
        arguments = {"customer_id": "C1"}
        decision = check(
            fast,
            sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments),
            "crm_lookup",
            arguments,
        )
        assert not decision.allowed, decision


def test_a_counter_whose_clock_runs_behind_refuses_a_call_from_its_future():
    with World(counter_clock=lambda: _now() - timedelta(minutes=10)) as w:
        guard = w.guard()
        arguments = {"customer_id": "C1"}
        decision = check(
            guard,
            sign_call(w.lead, [w.card], w.card, "crm_lookup", arguments),
            "crm_lookup",
            arguments,
        )
        assert not decision.allowed, decision
        assert w.counts() == 0


def test_a_card_past_its_end_is_refused_by_a_guard_on_time():
    with World() as w:
        late = w.guard(clock=lambda: _now() + timedelta(hours=2))
        arguments = {"customer_id": "C1"}
        decision = check(
            late, _signed_at(w, _now() + timedelta(hours=2), arguments), "crm_lookup", arguments
        )
        assert not decision.allowed, decision
        assert w.counts() == 0


# -- job passes: fixed times, whatever the guard's skew --------------------------


@pytest.mark.parametrize(
    "offset, ok",
    [(-25, True), (-31, False), (-60, False), (4, True), (6, False), (60, False)],
    ids=["25s-old", "31s-old", "a-minute-old", "4s-ahead", "6s-ahead", "a-minute-ahead"],
)
def test_a_job_pass_must_be_inside_its_30_seconds_and_5_seconds_skew(offset, ok):
    w = VitalsCardWorld()
    start = w.now + timedelta(seconds=offset)
    live = w.pass_for(w.lead, start=start, seconds=30)
    decision = w.call(w.lead, [w.card], "run_tests", {}, live_pass=live)
    assert decision.allowed is ok, (offset, decision)


def test_a_guards_wide_clock_skew_does_not_stretch_a_job_pass():
    """The guard's freshness step, with its clock skew set to 120 s, given a
    pass that ended 40 s ago: still stale."""
    from vouch.guard._freshness import _session_refusal

    w = VitalsCardWorld()
    live = w.pass_for(w.lead, start=w.now - timedelta(seconds=70), seconds=30)
    credential = sign_call(w.lead, [w.card], w.card, "run_tests", {})

    class Tier:
        require_session = False
        trust_threshold = 0.5

    from vouch.job._rules import pass_context

    refusal = _session_refusal(
        tier=Tier(),
        live_pass=live,
        issuer=w.lead.did,
        issuer_key=None,
        vitals_keys={},
        quorum=1,
        revoked_list=None,
        now=w.now,
        clock_skew=120,
        job=pass_context(credential),
        session_proof=w.session.prove(credential, w.now),
        call_credential=credential,
    )
    assert refusal is not None


def test_a_session_proof_made_a_minute_ago_is_refused():
    w = VitalsCardWorld()
    decision = w.call(w.lead, [w.card], "run_tests", {}, proof_at=w.now - timedelta(seconds=60))
    assert decision.code == "job_session_proof_invalid", decision


def test_a_session_proof_dated_ahead_is_refused():
    w = VitalsCardWorld()
    decision = w.call(w.lead, [w.card], "run_tests", {}, proof_at=w.now + timedelta(seconds=30))
    assert decision.code == "job_session_proof_invalid", decision
