"""The strictest tier counts: an agent whose own block names a stricter tier
keeps it when it hands a call on to another agent."""

from __future__ import annotations

from typing import Any, Dict, List

import pytest

from vouch import AgentIdentity, Call, Guard, grant_chain
from vouch.policy import Policy


def new() -> AgentIdentity:
    return AgentIdentity(persist=False)


def read(tier: str = "", resource: str = "docs/**") -> Dict[str, Any]:
    rule = {"action": "read", "resource": resource}
    return {**rule, "tier": tier} if tier else rule


def guard_of(root: AgentIdentity, rules: List[Dict[str, Any]], **freshness: Any) -> Guard:
    tiers = {name: {"requireSession": name != "routine"} for name in ("routine", "critical")}
    document = {
        "version": 1,
        "target": "acme",
        "trust": {"roots": [root.did]},
        "rules": rules,
        "heartbeat": {"vitals": [root.did]},
        "freshness": {"tiers": tiers, **freshness},
    }
    return Guard(Policy.from_dict(document), audit=False)


def under(owner: AgentIdentity, *agents: AgentIdentity) -> Any:
    """A grant from the owner down through ``agents``, as the last one holds it."""
    held, giver = None, owner
    for agent in agents:
        more = {} if held is None else {"parent_credential": held}
        made = giver.delegate(
            to=agent.did, action="read", target="acme", resource="docs/q3", **more
        )
        held = made if held is None else grant_chain(held, made)
        giver = agent
    return held


def asked(guard: Guard, caller: AgentIdentity, held: Any) -> Any:
    credential = caller.sign(
        action="read", target="acme", resource="docs/q3", parent_credential=held
    )
    return guard.check(credential, Call("read", "docs/q3"))


def test_a_stricter_tier_holds_for_the_agents_below():
    owner, strict, below = new(), new(), new()
    rules = [
        {"did": strict.did, "allow": [read("critical")]},
        {"did": "*", "allow": [read("routine")]},
    ]
    guard = guard_of(owner, rules)
    first = asked(guard, strict, under(owner, strict))
    assert first.reason == "no live session"
    second = asked(guard, below, under(owner, strict, below))
    assert (second.allowed, second.reason) == (False, "no live session")
    # Nobody else is held to it.
    assert asked(guard, below, under(owner, below)).allowed


def test_a_looser_tier_above_changes_nothing():
    owner, loose, below = new(), new(), new()
    rules = [
        {"did": loose.did, "allow": [read("routine")]},
        {"did": "*", "allow": [read("critical")]},
    ]
    guard = guard_of(owner, rules)
    assert asked(guard, loose, under(owner, loose)).allowed
    assert not asked(guard, below, under(owner, loose, below)).allowed
    # The root has no block of its own: "*" does not speak for it here.
    assert asked(guard, loose, under(owner, loose)).allowed


def test_a_block_with_no_tier_stands_for_the_default_one():
    owner, plain, below = new(), new(), new()
    rules = [{"did": plain.did, "allow": [read()]}, {"did": "*", "allow": [read("routine")]}]
    guard = guard_of(owner, rules, defaultTier="critical")
    assert not asked(guard, below, under(owner, plain, below)).allowed
    # An entry for another resource says nothing of this call.
    rules[0]["allow"] = [read("critical", "other/**")]
    assert asked(guard_of(owner, rules), below, under(owner, plain, below)).allowed


def test_the_python_rules_say_the_same_for_every_order():
    a, b, c = "did:web:a.example", "did:web:b.example", "did:web:c.example"
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "acme",
            "trust": {"roots": [a]},
            "rules": [
                {"did": a, "allow": [read("sensitive")]},
                {"did": b, "allow": [read("critical"), read("routine")]},
                {"did": "*", "allow": [read("critical")]},
            ],
        }
    )

    def tier(own: Any, *chain: str) -> str:
        return policy.rules.strictest_tier(own, "read", "acme", "docs/q3", chain, "routine")

    assert tier(None) == "routine"
    assert tier(None, c) == "routine"
    assert tier(None, a, c) == "sensitive"
    assert tier("critical", a) == "critical"
    assert tier("routine", a, b) == tier("routine", b, a) == "critical"
    assert tier("routine", "*") == "routine"
    with pytest.raises(TypeError):
        policy.rules.strictest_tier(None, "read", "acme", "docs/q3", a, "routine")
