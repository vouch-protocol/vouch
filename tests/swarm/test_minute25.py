"""The fast-clock swarm test: one vitals service counting for guards on
several servers, a lead and its helpers, on one test clock.

The short run (6 simulated minutes, the whole script scaled down) runs in
every test run. The full hour runs by flag::

    VOUCH_SWARM_MINUTES=60 python -m pytest tests/swarm -q

``VOUCH_SWARM_SEED`` picks another seed, and ``VOUCH_SWARM_RESULTS`` names a
file for the results (the metrics the plan lists, as JSON).
"""

from __future__ import annotations

import os

import pytest

pytest.importorskip("fastapi", reason="fastapi not installed")
pytest.importorskip("uvicorn", reason="uvicorn not installed")

from harness import LOOKUP_LIMIT, Settings, run  # noqa: E402


def _settings() -> Settings:
    return Settings(
        seed=int(os.environ.get("VOUCH_SWARM_SEED", "25")),
        minutes=int(os.environ.get("VOUCH_SWARM_MINUTES", "6")),
    )


def test_the_swarm_keeps_every_limit_and_every_refusal():
    settings = _settings()
    results = run(settings, os.environ.get("VOUCH_SWARM_RESULTS") or None)
    # The invariants were checked every tick; the totals say the same.
    assert results["M1_off_card_ran"] == 0
    assert results["M2_customers_ran"] == LOOKUP_LIMIT
    assert results["M2_emails_ran"] <= 1
    assert results["M3_ask_ran"] == results["M3_yeses"] == 1
    assert results["M3_runs_per_yes"] == [1]
    assert results["stopped_by_another_card"] == 0
    assert results["stop_in_flight_calls"] == settings.guards
    assert results["stop_in_flight_ran"] == 0
    assert results["M10_unavailable_while_up"] == 0
    assert results["M14_outage_problems"] == 0
    assert results["after_stop_ran"] == 0
    refused = results["refused"]
    # The burst found the limit, the outage refused every line, the ask line
    # waited for the owner and the stop reached every line.
    assert refused.get("crm_lookup:job_full", 0) > 0
    assert refused.get("crm_lookup:job_store_unavailable", 0) > 0
    assert refused.get("run_tests:job_store_unavailable", 0) > 0
    assert refused.get("deploy:job_ask", 0) >= 1
    assert any(key.endswith(":job_stopped") for key in refused)
    assert results["agents"] == 1 + settings.helpers


def test_one_seed_gives_one_run():
    a = run(Settings(seed=7, minutes=1, tick_seconds=20, helpers=3, guards=2))
    b = run(Settings(seed=7, minutes=1, tick_seconds=20, helpers=3, guards=2))
    # The same calls, signed and sent in the same order of plan; which of the
    # calls sent at once wins a slot is up to the threads.
    keys = ("calls", "plan", "ticks", "M2_customers_ran")
    assert {k: a[k] for k in keys} == {k: b[k] for k in keys}
