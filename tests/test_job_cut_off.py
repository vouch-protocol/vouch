"""A device cut off from its vitals service.

While cut off, a guard refuses every call under a card counted there, free
lines too, and also a line the owner listed in the card's ``offline`` steps:
nothing runs on the guard's own word. What happened at the vitals service in
the meantime takes effect at the first call after the link is back: a pause
the owner made while the device was cut off refuses that agent's next call,
and tries the guard saw while cut off are sent with the next try and count.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from test_job_pause import family, refused_paused, run  # noqa: E402
from test_job_reports import OFF_CARD, _wait  # noqa: E402
from test_job_reports import Job as WatchedJob  # noqa: E402
from test_vitals_count import Job, free_port  # noqa: E402
from test_vitals_drills import serving_on  # noqa: E402
from vouch.job import sign_pause  # noqa: E402
from vouch.job._rules import issue_card, new_ids, now_text, rule  # noqa: E402

TARGET = "acme-dev"


def test_cut_off_a_device_refuses_every_job_call_even_lines_allowed_offline():
    job = WatchedJob()
    # The owner lists every line as allowed offline from the first second.
    lines = job.card["credentialSubject"]["intent"]["policy"]["job"]["lines"]
    body = {
        "title": "Fix the login bug",
        "endsIn": 3600,
        "vitals": job.vitals.did,
        "lines": [
            {"action": "read_file", "where": {"path": {"within": "acme-app/"}}},
            {"action": "run_tests"},
            {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
        ],
        "offline": [{"after": 0, "lines": [line["id"] for line in lines]}],
    }
    job.card = issue_card(
        job.owner, job.lead.did, body, store_id=new_ids()["storeId"], target=TARGET
    )
    assert rule("job.lines", card=job.card)["cardDigest"]
    job.card_id = job.card["credentialSubject"]["intent"]["resource"].split(":", 1)[1]
    job.chains = {job.lead.did: [job.card]}
    port = free_port()
    try:
        with serving_on(job.app, port) as url:
            job.url = url
            job.beat(job.lead)
            guard = job.guard()
            assert job.call(guard, job.lead, "run_tests", {}).allowed
        # Cut off, with a job pass that is still good: nothing runs.
        for action, arguments in (
            ("run_tests", {}),
            ("read_file", {"path": "acme-app/a.py"}),
            ("send_email", {"to": "asha@acme.com"}),
        ):
            decision = job.call(guard, job.lead, action, arguments)
            assert not decision.allowed, (action, decision)
            assert decision.code == "job_store_unavailable", (action, decision)
    finally:
        job.stop_all()


def test_a_pause_made_while_a_device_was_cut_off_holds_at_its_first_call_back():
    job = Job()
    f = family(job)
    port = free_port()
    guard = job.guard(f"http://127.0.0.1:{port}")
    with serving_on(job.app, port):
        assert run(guard, job, f["h1"]).allowed
    # Cut off: refused, and nothing is counted.
    assert run(guard, job, f["h1"]).code == "job_store_unavailable"
    # The owner pauses h1 at the vitals service meanwhile.
    word = sign_pause(job.owner, job.card, f["h1"].did)
    job.counter.pauses.by_owner(word, job.card, now_text(datetime.now(timezone.utc)))
    with serving_on(job.app, port):
        assert refused_paused(run(guard, job, f["h1"]))
        assert refused_paused(run(guard, job, f["h1a"]))
        assert run(guard, job, f["h2"]).allowed


def test_tries_a_cut_off_guard_saw_are_sent_with_the_next_try_and_count():
    job = WatchedJob()
    port = free_port()
    try:
        with serving_on(job.app, port) as url:
            job.url = url
            drifter = job.helper()
            job.beat(drifter)
            guard = job.guard(job.watchers[0])
            assert job.call(guard, drifter, "run_tests", {}).allowed
        # Cut off: the guard refuses two tries itself, and cannot send them.
        for _ in range(2):
            assert job.call(guard, drifter, "read_file", OFF_CARD).code == "job_outside"
        _wait(guard)
        assert job.paused() == []
        with serving_on(job.app, port):
            # Back: the third try goes out with the two kept ones.
            assert job.call(guard, drifter, "read_file", OFF_CARD).code == "job_outside"
            _wait(guard)
            assert job.paused() == [drifter.did]
            assert job.call(guard, drifter, "run_tests", {}).code == "job_paused"
    finally:
        job.stop_all()
