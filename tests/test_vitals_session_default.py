"""A policy that names a vitals service asks for a live pass on every tier,
unless a tier writes ``"requireSession": false``."""

import logging

import pytest

from vouch import AgentIdentity, Call, Guard, PolicyError
from vouch.heartbeat.vitals import Vitals
from vouch.policy import Policy

TIERS = ("routine", "sensitive", "critical")
LINE = "but these tiers take calls with no live pass"


def _policy(agent_did, tier, vitals=(), tiers=None):
    document = {
        "version": 1,
        "target": "bank",
        "trust": {"issuers": [agent_did]},
        "rules": [
            {"did": "*", "allow": [{"action": "pay", "resource": "accounts/7", "tier": tier}]}
        ],
        "heartbeat": {"vitals": list(vitals)},
    }
    if tiers:
        document["freshness"] = {"tiers": tiers}
    return document


def _pay(guard, agent, **call):
    credential = agent.sign(action="pay", target="bank", resource="accounts/7")
    return guard.check(credential, Call(action="pay", resource="accounts/7", **call))


@pytest.fixture
def two():
    return AgentIdentity(persist=False), Vitals(AgentIdentity(persist=False))


@pytest.mark.parametrize("tier", TIERS)
def test_nothing_written_means_no_call_without_a_live_pass(two, tier, caplog):
    agent, vitals = two
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        guard = Guard(_policy(agent.did, tier, [vitals.did]))
    refused = _pay(guard, agent)
    assert (refused.allowed, refused.reason) == (False, "no live session")
    assert LINE not in caplog.text


@pytest.mark.parametrize("other", [{}, {"trustThreshold": 0.1}, {"statusMaxAge": "1d"}])
def test_writing_another_setting_of_a_tier_does_not_drop_the_live_pass(two, other):
    agent, vitals = two
    guard = Guard(_policy(agent.did, "routine", [vitals.did], {"routine": other}))
    assert _pay(guard, agent).reason == "no live session"


def test_a_live_pass_is_taken(two):
    agent, vitals = two
    guard = Guard(_policy(agent.did, "routine", [vitals.did]))
    live_pass = vitals.check(agent.heartbeat(to=vitals.did))
    try:
        assert _pay(guard, agent, live_pass=live_pass).allowed
    finally:
        agent.stop_heartbeats()


def test_a_tier_written_false_takes_the_call_and_the_start_names_it(two, caplog):
    agent, vitals = two
    off = {"requireSession": False}
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        guard = Guard(
            _policy(agent.did, "routine", [vitals.did], {"routine": off, "sensitive": off})
        )
    assert _pay(guard, agent).allowed
    lines = [r.getMessage() for r in caplog.records if LINE in r.getMessage()]
    assert len(lines) == 1
    assert lines[0].endswith('"requireSession": false: routine, sensitive')
    assert "\n" not in lines[0]


def test_one_tier_written_false_leaves_the_others_asking(two):
    agent, vitals = two
    tiers = {"routine": {"requireSession": False}}
    guard = Guard(_policy(agent.did, "critical", [vitals.did], tiers))
    assert _pay(guard, agent).reason == "no live session"


@pytest.mark.parametrize("heartbeat", [None, {}, {"vitals": []}])
def test_no_vitals_service_changes_nothing(two, heartbeat, caplog):
    agent, _ = two
    document = _policy(agent.did, "routine")
    if heartbeat is None:
        del document["heartbeat"]
    else:
        document["heartbeat"] = heartbeat
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        guard = Guard(document)
    assert [Policy.from_dict(document).freshness.tier(t).require_session for t in TIERS] == [
        False
    ] * 3
    assert _pay(guard, agent).allowed
    assert LINE not in caplog.text


def test_a_live_pass_asked_for_with_no_vitals_service_still_stops_the_start(two):
    agent, _ = two
    with pytest.raises(PolicyError, match="requires a session but heartbeat.vitals is empty"):
        Guard(_policy(agent.did, "routine", [], {"routine": {"requireSession": True}}))


def test_a_policy_built_in_code_with_no_tiers_still_asks_for_a_live_pass(two, caplog):
    import dataclasses

    agent, vitals = two
    loaded = Policy.from_dict(_policy(agent.did, "routine", [vitals.did]))
    bare = dataclasses.replace(loaded, freshness=dataclasses.replace(loaded.freshness, tiers={}))
    assert all(bare.freshness.tier(t, True).require_session for t in TIERS)
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        guard = Guard(bare)
    assert _pay(guard, agent).reason == "no live session"
    assert LINE not in caplog.text
    # With no vitals service, a tier left out still takes calls with no pass.
    assert not bare.freshness.tier("routine").require_session


@pytest.mark.parametrize("tier", TIERS)
def test_a_policy_built_in_code_with_the_default_freshness_asks_for_a_live_pass(two, tier, caplog):
    import dataclasses

    from vouch.policy import FreshnessPolicy

    agent, vitals = two
    loaded = Policy.from_dict(_policy(agent.did, tier, [vitals.did]))
    built = dataclasses.replace(loaded, freshness=FreshnessPolicy())
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        guard = Guard(built)
    refused = _pay(guard, agent)
    assert (refused.allowed, refused.reason) == (False, "no live session")
    assert LINE not in caplog.text


def test_only_an_explicit_false_in_code_turns_the_live_pass_off(two, caplog):
    import dataclasses

    from vouch.policy import FreshnessPolicy, TierPolicy

    agent, vitals = two
    loaded = Policy.from_dict(_policy(agent.did, "routine", [vitals.did]))
    tiers = {t: TierPolicy.default(t) for t in TIERS}
    tiers["routine"] = dataclasses.replace(tiers["routine"], require_session=False)
    built = dataclasses.replace(loaded, freshness=FreshnessPolicy(tiers=tiers))
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        guard = Guard(built)
    assert _pay(guard, agent).allowed
    assert '"requireSession": false: routine' in caplog.text
    assert built.freshness.tier("sensitive", True).require_session is True
    # A policy written back out says what the guard does.
    assert built.to_dict()["freshness"]["tiers"]["sensitive"]["requireSession"] is True


@pytest.mark.parametrize("tier", TIERS)
def test_a_file_with_no_vitals_service_and_one_added_in_code_asks_for_a_live_pass(
    two, tier, caplog
):
    import dataclasses

    agent, vitals = two
    document = _policy(agent.did, tier)
    del document["heartbeat"]
    loaded = Policy.from_dict(document)
    # Nothing written in the file: nothing said, so the guard decides.
    assert {t.require_session for t in loaded.freshness.tiers.values()} == {None}
    added = dataclasses.replace(
        loaded, heartbeat=dataclasses.replace(loaded.heartbeat, trusted_vitals=(vitals.did,))
    )
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        guard = Guard(added)
    refused = _pay(guard, agent)
    assert (refused.allowed, refused.reason) == (False, "no live session")
    assert LINE not in caplog.text
    # The file alone still takes calls with no pass: it names no vitals service.
    assert _pay(Guard(loaded), agent).allowed
