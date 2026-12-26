"""`vouch verify --policy FILE` applies the policy's rules to a call, as
`vouch.verify(..., policy=)` and a server reading the same file do."""

import json

import pytest

import vouch
from _guard_kit import identity
from vouch import cli


@pytest.fixture(autouse=True)
def empty_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    monkeypatch.chdir(tmp_path)


def verify(capsys, value, *argv):
    with open("c.json", "w", encoding="utf-8") as handle:
        json.dump(value, handle)
    capsys.readouterr()
    code = cli.main(["verify", "c.json", "--json", *argv])
    out = capsys.readouterr()
    assert "Traceback" not in out.err
    return code, json.loads(out.out) if out.out.strip() else {}


def policy_file(issuer, rules, **sections):
    document = {
        "version": 1,
        "target": "crm",
        "trust": {"issuers": [issuer]},
        "rules": rules,
        **sections,
    }
    with open("p.json", "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return "p.json"


READ_CUSTOMERS = [{"did": "*", "allow": [{"action": "read", "resource": "customers/**"}]}]


@pytest.mark.parametrize(
    "intent, reason",
    [
        ({"action": "read", "target": "crm", "resource": "customers/1"}, None),
        ({"action": "delete", "target": "crm", "resource": "customers/1"}, "no matching rule"),
        ({"action": "read", "target": "crm", "resource": "salaries/1"}, "resource outside scope"),
    ],
)
def test_the_command_applies_the_rules_as_verify_does(capsys, intent, reason):
    did, signer = identity()
    path = policy_file(did, READ_CUSTOMERS)
    signed = signer.sign(intent)
    out = vouch.verify(json.loads(json.dumps(signed)), policy=path, replay_store=False)
    assert (out.valid, out.reason) == (reason is None, reason)
    code, said = verify(capsys, signed, "--policy", path)
    assert code == (0 if reason is None else 1), said
    assert said.get("reason") == reason


def test_rules_that_allow_nothing_refuse_every_call(capsys):
    did, signer = identity()
    path = policy_file(did, [])
    code, said = verify(
        capsys,
        signer.sign({"action": "read", "target": "crm", "resource": "x"}),
        "--policy",
        path,
    )
    assert (code, said.get("reason")) == (1, "no rule in the policy allows this caller")


def test_a_rule_whose_tier_only_a_guard_checks_refuses(capsys):
    did, signer = identity()
    validator, _ = identity()
    rules = [
        {"did": "*", "allow": [{"action": "pay", "resource": "accounts/**", "tier": "critical"}]}
    ]
    path = policy_file(
        did,
        rules,
        heartbeat={"trustedValidators": [validator]},
        freshness={"tiers": {"critical": {"requireSession": True}}},
    )
    signed = signer.sign({"action": "pay", "target": "crm", "resource": "accounts/1"})
    code, said = verify(capsys, signed, "--policy", path)
    assert (code, said.get("reason")) == (1, vouch.verifier.REASON_POLICY_GUARD_TIER)


def test_a_forged_call_gets_the_signature_refusal_not_the_rules(capsys):
    did, signer = identity()
    path = policy_file(did, READ_CUSTOMERS)
    signed = signer.sign({"action": "read", "target": "crm", "resource": "customers/1"})
    signed["credentialSubject"]["intent"]["action"] = "delete"
    code, said = verify(capsys, signed, "--policy", path)
    assert code == 1
    assert said.get("reason") not in ("no matching rule", "resource outside scope")


# -- A grant under a server's policy, and the tier's status age ---------------


def grant_policy(boss, rules, **sections):
    document = {
        "version": 1,
        "target": "crm",
        "trust": {"issuers": [boss], "roots": [boss]},
        "checks": {"revocation": False},
        "rules": rules,
        **sections,
    }
    with open("p.json", "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return "p.json"


@pytest.mark.parametrize(
    "rules, target, reason",
    [
        (READ_CUSTOMERS, "crm", None),
        (READ_CUSTOMERS, None, None),
        (READ_CUSTOMERS, "payroll", "intent.target is 'payroll', this server is 'crm'"),
        (
            [],
            "crm",
            "the policy's rules allow nothing, so no call can be made under this grant",
        ),
    ],
)
def test_the_command_holds_a_grant_to_the_rules_as_verify_does(capsys, rules, target, reason):
    boss, signer = identity()
    worker, _ = identity()
    intent = {"action": "read", "resource": "customers/", "delegatee": worker}
    if target is not None:
        intent["target"] = target
    grant = signer.sign(intent)
    path = grant_policy(boss, rules)
    out = vouch.verify(
        json.loads(json.dumps(grant)), policy=path, as_grant=True, replay_store=False
    )
    assert (out.valid, out.reason) == (reason is None, reason)
    code, said = verify(capsys, grant, "--policy", path)
    assert code == (0 if reason is None else 1), said
    assert said.get("reason") == reason


def _old_status(signer, url, age_seconds):
    from datetime import datetime, timedelta, timezone

    from vouch.crypto import data_integrity
    from vouch.status.list import StatusList, build_status_list_entry

    sl = StatusList(status_list_id=url)
    entry = build_status_list_entry(
        status_list_credential=url, status_list_index=sl.allocate_index()
    )
    listed = signer.sign_status_list(sl)
    issued = datetime.now(timezone.utc) - timedelta(seconds=age_seconds)
    listed.pop("proof", None)
    listed["validFrom"] = issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    listed["validUntil"] = (issued + timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    listed["proof"] = data_integrity.build_proof(
        listed, signer._raw_priv, signer.verification_method_id()
    )
    return entry, listed


@pytest.mark.parametrize("did_resolution", [True, False])
@pytest.mark.parametrize("age, valid", [(10, True), (3600, False)])
def test_the_command_holds_the_status_list_to_the_tiers_age(
    capsys, monkeypatch, age, valid, did_resolution
):
    from vouch.net import fetch as net_fetch
    from vouch.status import list as status_list

    url = "https://company.example/status/1"
    did, signer = identity()
    entry, listed = _old_status(signer, url, age)
    calls = []

    def shared(got, **options):
        calls.append(got)
        usable = options.get("usable")
        if usable is not None and not usable(listed):
            raise ValueError("not usable")
        return listed

    class Recorder:
        def get(self, got, **options):
            return shared(got, **options)

    monkeypatch.setattr(status_list, "_default_fetch", shared)
    monkeypatch.setattr(net_fetch, "_default_instance", Recorder())
    rules = [
        {
            "did": "*",
            "allow": [{"action": "read", "resource": "customers/**", "tier": "critical"}],
        }
    ]
    path = policy_file(
        did,
        rules,
        checks={"revocation": True},
        network={"didResolution": did_resolution},
        freshness={"tiers": {"critical": {"statusMaxAge": "60s"}}},
    )
    call = signer.sign(
        {"action": "read", "target": "crm", "resource": "customers/1"}, credential_status=entry
    )
    out = vouch.verify(json.loads(json.dumps(call)), policy=path, replay_store=False)
    code, said = verify(capsys, call, "--policy", path)
    if not did_resolution:
        # Offline: nothing is fetched, and a status that cannot be read refuses.
        assert calls == []
        assert (out.valid, out.reason) == (False, "status_unavailable")
        assert code == 1, said
        return
    assert out.valid is valid, out.reason
    assert code == (0 if valid else 1), said


# -- A grant chain (a JSON list) under a server's policy ----------------------


def _agents(count):
    from vouch import Agent

    return [Agent(persist=False) for _ in range(count)]


PAYROLL = "intent.target is 'payroll', this server is 'crm'"
NOTHING = "the policy's rules allow nothing, so no call can be made under this grant"


@pytest.mark.parametrize(
    "rules, target, reason",
    [
        (READ_CUSTOMERS, "crm", None),
        (READ_CUSTOMERS, "payroll", PAYROLL),
        ([], "crm", NOTHING),
    ],
)
def test_a_one_grant_chain_gets_the_answer_the_grant_alone_gets(capsys, rules, target, reason):
    boss, worker = _agents(2)
    grant = boss.delegate(to=worker.did, action="read", target=target, resource="customers/")
    path = grant_policy(boss.did, rules)
    out = vouch.verify(
        json.loads(json.dumps(grant)), policy=path, as_grant=True, replay_store=False
    )
    assert (out.valid, out.reason) == (reason is None, reason)
    for given in (grant, [grant]):
        code, said = verify(capsys, given, "--policy", path)
        assert code == (0 if reason is None else 1), said
        assert said.get("reason") == reason


@pytest.mark.parametrize(
    "rules, target, reason",
    [
        (READ_CUSTOMERS, "crm", None),
        (READ_CUSTOMERS, "payroll", PAYROLL),
        ([], "crm", NOTHING),
    ],
)
def test_a_two_grant_chain_is_held_to_the_policy(capsys, rules, target, reason):
    from vouch import grant_chain

    boss, worker, helper = _agents(3)
    grant = boss.delegate(to=worker.did, action="read", target=target, resource="customers/")
    sub = worker.delegate(
        to=helper.did,
        action="read",
        target=target,
        resource="customers/eu/",
        parent_credential=grant,
    )
    path = grant_policy(boss.did, rules)
    code, said = verify(capsys, grant_chain(grant, sub), "--policy", path)
    assert code == (0 if reason is None else 1), said
    assert said.get("reason") == reason


def test_a_chain_under_a_policy_with_a_target_and_no_rules(capsys):
    boss, worker, helper = _agents(3)
    document = {
        "version": 1,
        "target": "crm",
        "trust": {"roots": [boss.did]},
        "checks": {"revocation": False},
    }
    with open("p.json", "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    # Without rules, the policy's target is not checked, as in vouch.verify.
    for target in ("payroll", "crm"):
        grant = boss.delegate(to=worker.did, action="read", target=target, resource="x/")
        code, said = verify(capsys, [grant], "--policy", "p.json")
        assert (code, said.get("reason")) == (0, None), target


def test_a_tampered_chain_gets_the_chain_refusal_not_the_policy(capsys):
    boss, worker = _agents(2)
    grant = boss.delegate(to=worker.did, action="read", target="payroll", resource="x/")
    grant["credentialSubject"]["intent"]["target"] = "crm"
    path = grant_policy(boss.did, READ_CUSTOMERS)
    code, said = verify(capsys, [grant], "--policy", path)
    assert code == 1
    assert said.get("reason") not in (None, PAYROLL)


def test_a_chain_from_a_root_the_policy_does_not_trust_is_refused(capsys):
    boss, stranger, worker = _agents(3)
    grant = stranger.delegate(to=worker.did, action="read", target="crm", resource="customers/")
    path = grant_policy(boss.did, READ_CUSTOMERS)
    code, said = verify(capsys, [grant], "--policy", path)
    assert (code, said.get("reason")) == (1, "the chain's starting point is not trusted")


@pytest.mark.parametrize("age, valid", [(10, True), (3600, False)])
def test_a_chain_holds_the_status_list_to_the_default_tiers_age(capsys, monkeypatch, age, valid):
    from vouch.net import fetch as net_fetch
    from vouch.status import list as status_list

    url = "https://company.example/status/1"
    boss, signer = identity()
    worker, _ = identity()
    entry, listed = _old_status(signer, url, age)

    def shared(got, **options):
        usable = options.get("usable")
        if usable is not None and not usable(listed):
            raise ValueError("not usable")
        return listed

    class Recorder:
        def get(self, got, **options):
            return shared(got, **options)

    monkeypatch.setattr(status_list, "_default_fetch", shared)
    monkeypatch.setattr(net_fetch, "_default_instance", Recorder())
    path = grant_policy(
        boss,
        READ_CUSTOMERS,
        checks={"revocation": True},
        freshness={"defaultTier": "critical", "tiers": {"critical": {"statusMaxAge": "60s"}}},
    )
    grant = signer.sign(
        {"action": "read", "target": "crm", "resource": "customers/", "delegatee": worker},
        credential_status=entry,
    )
    out = vouch.verify(
        json.loads(json.dumps(grant)), policy=path, as_grant=True, replay_store=False
    )
    assert out.valid is valid, out.reason
    code, said = verify(capsys, [grant], "--policy", path)
    assert code == (0 if valid else 1), said


# -- The policy's credential and checks sections hold a grant too -------------
#
# A grant is no call: it may last longer than a call may (``vouch delegate
# --valid-for``), and the first grant of a chain can carry no chain. So, as in
# a guard, ``maxLifetime`` and ``chain: required`` hold the call only; the size
# limit and ``requireResource`` hold a grant too.

LIFETIME = "credential lifetime is longer than the policy's credential.maxLifetime"
TOO_LARGE = "credential too large"
NO_CHAIN = "delegation chain required"
NO_RESOURCE = "intent.resource is empty or unspecified (checks.requireResource)"


@pytest.mark.parametrize(
    "sections, resource, reason",
    [
        ({}, "customers/", None),
        ({"credential": {"maxLifetime": "60s"}}, "customers/", None),
        ({"credential": {"maxBytes": 1024}}, "customers/", TOO_LARGE),
        ({"checks": {"revocation": False, "chain": "required"}}, "customers/", None),
        ({}, "unspecified", NO_RESOURCE),
        ({}, "  ", NO_RESOURCE),
    ],
)
def test_a_grant_is_held_to_the_credential_and_checks_sections_as_verify_holds_it(
    capsys, sections, resource, reason
):
    boss, signer = identity()
    worker, _ = identity()
    intent = {"action": "read", "target": "crm", "resource": resource, "delegatee": worker}
    grant = signer.sign(intent, valid_seconds=600)
    path = grant_policy(boss, READ_CUSTOMERS, **sections)
    out = vouch.verify(
        json.loads(json.dumps(grant)), policy=path, as_grant=True, replay_store=False
    )
    assert (out.valid, out.reason) == (reason is None, reason)
    for given in (grant, [grant]):
        code, said = verify(capsys, given, "--policy", path)
        assert code == (0 if reason is None else 1), said
        assert said.get("reason") == reason


@pytest.mark.parametrize(
    "sections, reason",
    [
        ({}, None),
        ({"credential": {"maxLifetime": "60s"}}, None),
        ({"credential": {"maxBytes": 1024}}, TOO_LARGE),
        ({"checks": {"revocation": False, "chain": "required"}}, None),
    ],
)
def test_every_grant_of_a_chain_is_held_to_the_credential_and_checks_sections(
    capsys, sections, reason
):
    from vouch import grant_chain

    boss, worker, helper = _agents(3)
    grant = boss.delegate(
        to=worker.did, action="read", target="crm", resource="customers/", valid_seconds=600
    )
    sub = worker.delegate(
        to=helper.did,
        action="read",
        target="crm",
        resource="customers/eu/",
        valid_seconds=600,
        parent_credential=grant,
    )
    path = grant_policy(boss.did, READ_CUSTOMERS, **sections)
    # The first grant alone, as vouch.verify checks it under the same policy.
    out = vouch.verify(
        json.loads(json.dumps(grant)), policy=path, as_grant=True, replay_store=False
    )
    assert (out.valid, out.reason) == (reason is None, reason)
    code, said = verify(capsys, grant_chain(grant, sub), "--policy", path)
    assert code == (0 if reason is None else 1), said
    assert said.get("reason") == reason


def test_a_day_long_chain_verifies_under_a_policy_as_the_call_made_under_it_does(capsys):
    """A grant made for a day, under the default maxLifetime of an hour: the
    CLI takes the chain, as vouch.verify and a guard take a call made under
    it. A call that lasts longer than maxLifetime is still refused."""
    from vouch import grant_chain

    boss, worker = _agents(2)
    grant = boss.delegate(
        to=worker.did, action="read", target="crm", resource="customers/", valid_seconds=86400
    )
    path = grant_policy(boss.did, READ_CUSTOMERS, checks={"revocation": False, "chain": "required"})
    helper = _agents(1)[0]
    sub = worker.delegate(
        to=helper.did,
        action="read",
        target="crm",
        resource="customers/eu/",
        valid_seconds=86400,
        parent_credential=grant,
    )
    for given in ([grant], grant_chain(grant, sub)):
        code, said = verify(capsys, given, "--policy", path)
        assert code == 0, said
    out = vouch.verify(
        json.loads(json.dumps(grant)), policy=path, as_grant=True, replay_store=False
    )
    assert out.valid, out.reason
    intent = {"action": "read", "target": "crm", "resource": "customers/42"}
    call = worker.sign(intent, valid_seconds=60, parent_credential=grant)
    assert vouch.verify(call, policy=path, replay_store=False).valid
    long_call = worker.sign(intent, valid_seconds=7200, parent_credential=grant)
    out = vouch.verify(long_call, policy=path, replay_store=False)
    assert (out.valid, out.reason) == (False, LIFETIME)
    # A call with no chain is still refused under chain: required.
    alone = boss.sign(intent, valid_seconds=60)
    out = vouch.verify(alone, policy=path, replay_store=False)
    assert (out.valid, out.reason) == (False, NO_CHAIN)


def test_a_shared_cache_fetch_is_asked_for_a_list_young_enough_for_the_tier():
    """A caller's status fetch that shares a cache (``shares_cache``) is told
    which lists the tier can use, so it fetches afresh in place of serving an
    old cached list that the tier would refuse every time."""
    url = "https://company.example/status/1"
    boss, signer = identity()
    worker, _ = identity()
    entry, old = _old_status(signer, url, 3600)
    _, fresh = _old_status(signer, url, 5)
    asked = []

    def shared(got, **options):
        usable = options.get("usable")
        asked.append(usable is not None)
        # A cache keeps the old list for as long as the caller can use it.
        if usable is None or usable(old):
            return old
        return fresh

    shared.shares_cache = True
    path = grant_policy(
        boss,
        READ_CUSTOMERS,
        checks={"revocation": True},
        freshness={"defaultTier": "critical", "tiers": {"critical": {"statusMaxAge": "60s"}}},
    )
    grant = signer.sign(
        {"action": "read", "target": "crm", "resource": "customers/", "delegatee": worker},
        credential_status=entry,
    )
    out = vouch.verify(
        json.loads(json.dumps(grant)),
        policy=path,
        as_grant=True,
        replay_store=False,
        status_fetch=shared,
    )
    assert out.valid, out.reason
    assert asked and all(asked)
