"""More of what vouch.verify(policy=) checks, as a guard reading the same
policy does.

* A rules document read with no rules in it allows nothing. Only an empty
  ``RuleSet()`` made in code means "no rules".
* A delegation grant checked with ``as_grant=True`` under a policy with rules
  must name the policy's own target (or no target), and rules that allow
  nothing refuse every grant.
* A tool that signs all of its arguments may have ``*`` in a value: verify
  takes it as the guard does. Any other resource with ``*`` is refused.
* The status list is held to the ``statusMaxAge`` of the tier of the rule
  that allows the call.
"""

import copy
import dataclasses
import json
from datetime import datetime, timedelta, timezone

import pytest

import vouch
from vouch import AgentIdentity, Signer, generate_identity
from vouch.crypto import data_integrity
from vouch.guard import Call, Guard
from vouch.guard._resource import call_resource
from _rules_kit import Rules
from vouch.policy import Policy
from vouch.policy.rules import RuleSet, load_rules
from vouch.replay import MemoryReplayStore
from vouch.verifier import (
    REASON_POLICY_GRANT_RULES_ALLOW_NOTHING,
    REASON_POLICY_NO_RULE_FOR_CALLER,
    REASON_POLICY_STAR,
)


def _signer():
    return Signer.from_keypair(generate_identity())


def _plain(did, **extra):
    document = {
        "version": 1,
        "target": "crm",
        "trust": {"issuers": [did], "roots": [did]},
        "checks": {"revocation": False},
    }
    document.update(extra)
    return Policy.from_dict(document, env={})


def _answer(credential, policy, **kwargs):
    kwargs.setdefault("replay_store", False)
    out = vouch.verify(copy.deepcopy(credential), policy=policy, **kwargs)
    return out.valid, out.reason


# -- A rules document with no rules ------------------------------------------


@pytest.mark.parametrize(
    "document",
    [
        {"version": 2, "deny_default": True, "rules": []},
        {"version": 2, "deny_default": True},
        {"version": 2, "rules": [{"did": "*", "allow": []}]},
    ],
)
def test_a_rules_document_with_no_rules_allows_nothing(document):
    s = _signer()
    rules = load_rules(document)
    assert rules.ok and rules.present
    policy = dataclasses.replace(_plain(s.did), rules=rules)
    delete = s.sign(intent={"action": "delete", "target": "crm", "resource": "customers/1"})
    valid, reason = _answer(delete, policy)
    assert not valid
    assert reason in (REASON_POLICY_NO_RULE_FOR_CALLER, "no matching rule")
    # Written back and read again, it still allows nothing.
    again = Policy.from_dict(policy.to_dict(), env={})
    assert not _answer(delete, again)[0]


def test_only_an_empty_rule_set_made_in_code_means_no_rules():
    s = _signer()
    policy = dataclasses.replace(_plain(s.did), rules=RuleSet())
    delete = s.sign(intent={"action": "delete", "target": "crm", "resource": "customers/1"})
    assert _answer(delete, policy) == (True, None)


# -- A grant checked as a grant ---------------------------------------------


def _grant(boss, worker, **intent):
    full = {"action": "read", "target": "crm", "resource": "customers/"}
    full.update(intent)
    return boss.delegate(to=worker.did, **full)


def test_a_grant_for_another_target_is_refused():
    boss, worker = AgentIdentity(persist=False), AgentIdentity(persist=False)
    rules = Rules(target="crm", roots=[boss.did]).allow("read", resource="customers/**")
    payroll = _grant(boss, worker, action="delete", target="payroll", resource="salaries/")
    out = vouch.verify(payroll, policy=rules, as_grant=True, replay_store=False)
    assert (out.valid, out.reason) == (False, "intent.target is 'payroll', this server is 'crm'")
    crm = _grant(boss, worker)
    assert vouch.verify(crm, policy=rules, as_grant=True, replay_store=False).valid


def test_a_grant_with_a_star_target_is_refused_when_the_policy_names_one():
    boss, worker = AgentIdentity(persist=False), AgentIdentity(persist=False)
    rules = Rules(target="crm", roots=[boss.did]).allow("read", resource="customers/**")
    anywhere = _grant(boss, worker, target="*")
    out = vouch.verify(anywhere, policy=rules, as_grant=True, replay_store=False)
    assert out.valid is False


def test_a_grant_with_no_target_takes_the_policys():
    boss = _signer()
    worker = AgentIdentity(persist=False)
    rules = Rules(target="crm", roots=[boss.did]).allow("read", resource="customers/**")
    grant = boss.sign(intent={"action": "read", "resource": "customers/", "delegatee": worker.did})
    out = vouch.verify(grant, policy=rules, as_grant=True, replay_store=False)
    assert out.valid, out.reason


@pytest.mark.parametrize(
    "rules",
    [
        "empty section",
        "Rules()",
        "did not load",
        "no allow entry",
    ],
)
def test_rules_that_allow_nothing_refuse_every_grant(rules):
    boss, worker = AgentIdentity(persist=False), AgentIdentity(persist=False)
    if rules == "empty section":
        policy = _plain(boss.did, rules=[])
    elif rules == "Rules()":
        policy = Rules(target="crm", roots=[boss.did])
    elif rules == "did not load":
        policy = dataclasses.replace(_plain(boss.did), rules=load_rules({"version": 3}))
    else:
        policy = _plain(boss.did, rules=[{"did": "*", "allow": []}])
    grant = _grant(boss, worker)
    out = vouch.verify(grant, policy=policy, as_grant=True, replay_store=False)
    assert (out.valid, out.reason) == (False, REASON_POLICY_GRANT_RULES_ALLOW_NOTHING)


def test_a_grant_refusal_comes_only_after_the_signature():
    boss, worker = AgentIdentity(persist=False), AgentIdentity(persist=False)
    rules = Rules(target="crm", roots=[boss.did]).allow("read", resource="customers/**")
    grant = _grant(boss, worker)
    grant["credentialSubject"]["intent"]["target"] = "payroll"
    out = vouch.verify(grant, policy=rules, as_grant=True, replay_store=False)
    assert (out.valid, out.reason) == (False, "the signature does not verify")


def test_a_policy_without_a_target_takes_a_grant_for_any_target():
    boss, worker = AgentIdentity(persist=False), AgentIdentity(persist=False)
    policy = Policy.from_dict(
        {
            "version": 1,
            "trust": {"issuers": [boss.did], "roots": [boss.did]},
            "checks": {"revocation": False},
            "rules": [
                {"did": "*", "allow": [{"action": "read", "target": "crm", "resource": "**"}]}
            ],
        },
        env={},
    )
    grant = _grant(boss, worker, target="billing")
    assert vouch.verify(grant, policy=policy, as_grant=True, replay_store=False).valid


def test_a_refused_grant_is_not_used_up():
    boss, worker = AgentIdentity(persist=False), AgentIdentity(persist=False)
    store = MemoryReplayStore()
    grant = _grant(boss, worker, valid_seconds=300)
    nothing = Rules(target="crm", roots=[boss.did])
    out = vouch.verify(copy.deepcopy(grant), policy=nothing, as_grant=True, replay_store=store)
    assert not out.valid
    some = Rules(target="crm", roots=[boss.did]).allow("read", resource="customers/**")
    assert vouch.verify(copy.deepcopy(grant), policy=some, as_grant=True, replay_store=store).valid


# -- '*' in the arguments of a tool that signs them all -----------------------


def _star_policy(did):
    return Rules(target="crm", issuers=[did]).allow("search", resource="**")


def test_a_star_in_an_all_arguments_resource_is_taken_as_the_guard_takes_it():
    s = _signer()
    resource = call_resource({"q": "*"})
    assert resource == '{"q":"*"}'
    policy = _star_policy(s.did)
    credential = s.sign(intent={"action": "search", "target": "crm", "resource": resource})
    assert _answer(credential, policy) == (True, None)
    decision = Guard(policy, replay_store=MemoryReplayStore()).check(
        copy.deepcopy(credential), Call("search", resource)
    )
    assert decision.allowed, decision.reason


@pytest.mark.parametrize(
    "resource",
    [
        "calendar/*",
        "**",
        '{ "q":"*"}',  # JSON, not in its canonical form
        '{"q":"*","a":1}',  # members out of order
        '["*"]',  # not an object
        '{"q":"*"',  # not JSON
        '{"q":NaN,"r":"*"}',
        '{"n":18446744073709551616,"q":"*"}',  # a whole number wider than 64 bits
    ],
)
def test_any_other_resource_with_a_star_is_refused(resource):
    s = _signer()
    credential = s.sign(intent={"action": "search", "target": "crm", "resource": resource})
    assert _answer(credential, _star_policy(s.did)) == (False, REASON_POLICY_STAR)


# -- The tier's statusMaxAge --------------------------------------------------


URL = "https://company.example/status/1"


def _status(s, age_seconds):
    from vouch.status.list import StatusList, build_status_list_entry

    sl = StatusList(status_list_id=URL)
    idx = sl.allocate_index()
    entry = build_status_list_entry(status_list_credential=URL, status_list_index=idx)
    listed = s.sign_status_list(sl)
    issued = datetime.now(timezone.utc) - timedelta(seconds=age_seconds)
    listed.pop("proof", None)
    listed["validFrom"] = issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    listed["validUntil"] = (issued + timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    listed["proof"] = data_integrity.build_proof(listed, s._raw_priv, s.verification_method_id())
    return entry, listed


def _tiered_policy(did, tier):
    return Policy.from_dict(
        {
            "version": 1,
            "target": "bank",
            "trust": {"issuers": [did]},
            "checks": {"revocation": True},
            "freshness": {"tiers": {"critical": {"statusMaxAge": "60s"}}},
            "rules": [
                {
                    "did": "*",
                    "allow": [{"action": "pay", "resource": "accounts/**", "tier": tier}],
                }
            ],
        },
        env={},
    )


@pytest.mark.parametrize(
    "tier, age, valid",
    [
        ("critical", 10, True),
        ("critical", 3600, False),
        ("routine", 3600, True),
        ("routine", 40 * 86400, False),
    ],
)
def test_the_status_list_is_held_to_the_tiers_status_max_age(tier, age, valid):
    s = _signer()
    entry, listed = _status(s, age)
    policy = _tiered_policy(s.did, tier)
    pay = s.sign(
        intent={"action": "pay", "target": "bank", "resource": "accounts/1"},
        credential_status=entry,
    )
    out = vouch.verify(
        json.dumps(pay), policy=policy, status_fetch=lambda u: listed, replay_store=False
    )
    assert out.valid is valid, out.reason
    # The guard reading the same policy gives the same answer.
    guard = Guard(policy, replay_store=MemoryReplayStore(), status_fetch=lambda u: listed)
    decided = guard.check(json.dumps(pay), Call("pay", "accounts/1"))
    assert decided.allowed is valid, decided.reason


def test_the_shared_fetcher_keeps_only_a_list_young_enough(monkeypatch):
    from vouch.status import list as status_list
    from vouch.verifier import _status_fetch_within

    s = _signer()
    _entry, young = _status(s, 10)
    _entry, old = _status(s, 3600)
    seen = {}

    def shared(url, validate=None, timeout=None, usable=None):
        seen["usable"] = usable
        return seen["document"]

    monkeypatch.setattr(status_list, "_default_fetch", shared)
    fetch = _status_fetch_within(None, 60, datetime.now(timezone.utc))
    assert fetch.shares_cache is True and fetch.checks_hosts is False
    seen["document"] = young
    assert fetch(URL, timeout=1.0, validate=None, usable=lambda d: True) is young
    assert seen["usable"](young) is True and seen["usable"](old) is False
    # A caller's own usable check still counts.
    fetch(URL, timeout=1.0, validate=None, usable=lambda d: False)
    assert seen["usable"](young) is False
    seen["document"] = old
    with pytest.raises(ValueError, match="older than this tier accepts"):
        fetch(URL, timeout=1.0, validate=None, usable=None)


# -- Offline stays offline ----------------------------------------------------


def _record_fetches(monkeypatch, listed):
    """Every way a status list could be fetched from the network, recorded."""
    from vouch.net import fetch as net_fetch
    from vouch.status import list as status_list

    calls = []

    class Recorder:
        def get(self, url, **options):
            calls.append(url)
            return listed

    def shared(url, **options):
        calls.append(url)
        return listed

    monkeypatch.setattr(net_fetch, "_default_instance", Recorder())
    monkeypatch.setattr(status_list, "_default_fetch", shared)
    return calls


def _status_policy(did, rules, did_resolution):
    document = {
        "version": 1,
        "target": "bank",
        "trust": {"issuers": [did]},
        "checks": {"revocation": True},
    }
    if did_resolution is not None:
        document["network"] = {"didResolution": did_resolution}
    if rules:
        document["rules"] = [{"did": "*", "allow": [{"action": "pay", "resource": "accounts/**"}]}]
    return Policy.from_dict(document, env={})


@pytest.mark.parametrize("rules", [True, False])
@pytest.mark.parametrize(
    "did_resolution, caller_resolution",
    [(False, True), (None, False)],
    ids=["policy-offline", "caller-offline"],
)
def test_an_offline_check_fetches_no_status_list(
    monkeypatch, rules, did_resolution, caller_resolution
):
    s = _signer()
    entry, listed = _status(s, 10)
    calls = _record_fetches(monkeypatch, listed)
    policy = _status_policy(s.did, rules, did_resolution)
    pay = s.sign(
        intent={"action": "pay", "target": "bank", "resource": "accounts/1"},
        credential_status=entry,
    )
    out = vouch.verify(
        json.dumps(pay),
        policy=policy,
        allow_did_resolution=caller_resolution,
        replay_store=False,
    )
    assert (out.valid, out.reason) == (False, "status_unavailable")
    assert calls == []
    if rules and did_resolution is False:
        # The guard reading the same policy refuses too, and fetches nothing.
        decided = Guard(policy, replay_store=MemoryReplayStore()).check(
            json.dumps(pay), Call("pay", "accounts/1")
        )
        assert not decided.allowed
        assert "revocation status unavailable" in decided.reason
        assert calls == []


def test_a_status_fetch_given_offline_is_still_used_and_held_to_the_tier():
    s = _signer()
    entry, listed = _status(s, 3600)
    policy = _tiered_policy(s.did, "critical")
    policy = dataclasses.replace(
        policy, network=dataclasses.replace(policy.network, did_resolution=False)
    )
    pay = s.sign(
        intent={"action": "pay", "target": "bank", "resource": "accounts/1"},
        credential_status=entry,
    )
    out = vouch.verify(
        json.dumps(pay), policy=policy, status_fetch=lambda u: listed, replay_store=False
    )
    assert not out.valid
