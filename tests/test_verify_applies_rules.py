"""vouch.verify(credential, policy=...) applies the policy's allow rules.

A policy with a ``rules`` section allows only what its rules allow, the way a
guard reading the same policy does. A credential whose action, target and
resource the rules do not allow is refused with the rules' own reason, before
anything is marked used. A ``Rules`` object, the same policy as a dict and the
same policy as a file all give the same answer. A policy with no ``rules``
section is read as before: its rules do not apply, because it has none.
"""

import copy
import json

import pytest

import vouch
from vouch import AgentIdentity, Signer, generate_identity
from vouch.policy import Rules
from vouch.replay import MemoryNonceTracker


def _signer():
    return Signer.from_keypair(generate_identity())


def _intent(action="read", target="crm", resource="customers/1"):
    return {"action": action, "target": target, "resource": resource}


def _three(rules, tmp_path):
    """The same policy as Rules, as a dict, and as a file."""
    path = tmp_path / "vouch-policy.json"
    path.write_text(json.dumps(rules.to_dict()), encoding="utf-8")
    return {"Rules": rules, "dict": rules.to_dict(), "file": str(path)}


def _answer(credential, policy):
    out = vouch.verify(copy.deepcopy(credential), policy=policy, replay_store=False)
    return out.valid, out.reason


@pytest.mark.parametrize(
    "intent, reason",
    [
        (_intent(), None),
        (_intent(resource="customers/7/notes"), None),
        (_intent(action="delete_all", resource="everything"), "no matching rule"),
        (_intent(resource="accounts/all"), "resource outside scope"),
        (_intent(target="bank"), "no matching rule"),
    ],
)
def test_rules_dict_and_file_give_the_same_answer(intent, reason, tmp_path):
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    credential = s.sign(intent=intent)
    answers = {
        kind: _answer(credential, policy) for kind, policy in _three(rules, tmp_path).items()
    }
    assert answers == {kind: (reason is None, reason) for kind in answers}, answers


def test_the_readme_example_refuses_what_the_rules_do_not_allow():
    agent = AgentIdentity(persist=False)
    rules = Rules(target="payments", issuers=[agent.did]).allow("pay", resource="invoice/*")
    paid = agent.sign(action="pay", target="payments", resource="invoice/42")
    ok, _ = vouch.verify(paid, policy=rules, replay_store=False)
    assert ok
    refund = agent.sign(action="refund_everything", target="payments", resource="accounts/all")
    out = vouch.verify(refund, policy=rules, replay_store=False)
    assert not out.valid and out.reason == "no matching rule"


def test_rules_with_no_allow_entry_allow_nothing(tmp_path):
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did])
    credential = s.sign(intent=_intent())
    for kind, policy in _three(rules, tmp_path).items():
        assert _answer(credential, policy) == (False, "unknown did"), kind


def test_rules_for_another_did_do_not_cover_this_issuer():
    s, other = _signer(), _signer()
    rules = Rules(target="crm", issuers=[s.did, other.did]).allow(
        "read", resource="customers/**", did=other.did
    )
    assert _answer(s.sign(intent=_intent()), rules) == (False, "unknown did")
    assert _answer(other.sign(intent=_intent()), rules) == (True, None)


def test_a_policy_with_no_rules_section_is_read_as_before():
    s = _signer()
    policy = {"version": 1, "target": "crm", "trust": {"issuers": [s.did]}}
    anything = s.sign(intent=_intent(action="delete_all", resource="everything"))
    assert _answer(anything, policy) == (True, None)


def test_a_credential_with_no_intent_is_refused_under_rules():
    s = _signer()
    # checks.requireResource would refuse a credential with no resource
    # first; turned off here, the rules still refuse it. Each one is signed,
    # so it verifies, and the rules cannot read one action, target and
    # resource from it.
    rules = Rules(target="crm", issuers=[s.did], checks={"requireResource": False}).allow(
        "read", resource="customers/**"
    )
    for intent in (
        _intent(action=["read", "write"]),
        _intent(target=["crm", "bank"]),
    ):
        valid, reason = _answer(s.sign(intent=intent), rules)
        assert not valid
        assert reason == (
            "the credential does not say the action, target and resource the policy's rules check"
        )


@pytest.mark.parametrize(
    "intent",
    [
        _intent(resource="customers/9"),
        _intent(resource="accounts/9"),
        _intent(action="delete", resource="customers/9"),
        _intent(target="bank"),
    ],
)
def test_a_credential_that_does_not_verify_learns_nothing_of_the_rules(intent, tmp_path):
    # Whatever the rules say of the changed intent, the answer is the same:
    # the signature does not verify.
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    forged = s.sign(intent=_intent(resource="customers/1"))
    forged["credentialSubject"]["intent"] = intent
    for kind, policy in _three(rules, tmp_path).items():
        assert _answer(forged, policy) == (False, "the signature does not verify"), kind


def test_a_trusted_issuer_with_no_key_learns_nothing_of_the_rules():
    # A credential that names a trusted issuer it was not signed by.
    s, other = _signer(), _signer()
    rules = Rules(target="crm", issuers=[s.did, other.did]).allow(
        "read", resource="customers/**", did=other.did
    )
    credential = s.sign(intent=_intent())
    answers = set()
    for intent in (_intent(), _intent(resource="x/9"), _intent(action="delete")):
        forged = copy.deepcopy(credential)
        forged["issuer"] = other.did
        forged["credentialSubject"]["intent"] = intent
        valid, reason = _answer(forged, rules)
        assert not valid
        answers.add(reason)
    assert len(answers) == 1 and "rule" not in answers.pop()


def test_a_rules_refusal_comes_only_after_the_credential_verifies():
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    store = MemoryNonceTracker()
    outside = s.sign(intent=_intent(resource="accounts/1"))
    out = vouch.verify(outside, policy=rules, replay_store=store)
    assert (out.valid, out.reason) == (False, "resource outside scope")
    # Expired: the verifier's refusal, never the rules'.
    from datetime import datetime, timedelta, timezone

    later = datetime.now(timezone.utc) + timedelta(days=2)
    out = vouch.verify(outside, policy=rules, replay_store=store, now=later)
    assert not out.valid and out.reason != "resource outside scope"


def test_as_grant_refuses_a_credential_that_is_not_a_grant(tmp_path):
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    call = s.sign(intent=_intent(action="delete_all", resource="everything"))
    for kind, policy in _three(rules, tmp_path).items():
        out = vouch.verify(copy.deepcopy(call), policy=policy, as_grant=True, replay_store=False)
        assert not out.valid, kind
        assert out.reason == vouch.verifier.REASON_POLICY_NOT_GRANT
    # The same with a policy that has no rules: as_grant takes grants only.
    plain = {"version": 1, "target": "crm", "trust": {"issuers": [s.did]}}
    out = vouch.verify(call, policy=plain, as_grant=True, replay_store=False)
    assert (out.valid, out.reason) == (False, vouch.verifier.REASON_POLICY_NOT_GRANT)


def test_as_grant_still_checks_a_real_grant():
    boss = AgentIdentity(persist=False)
    worker = AgentIdentity(persist=False)
    grant = boss.delegate(action="read", target="crm", resource="customers/", to=worker.did)
    rules = Rules(target="crm", issuers=[boss.did]).allow("read", resource="customers/**")
    assert vouch.verify(grant, policy=rules, as_grant=True, replay_store=False).valid
    forged = copy.deepcopy(grant)
    forged["credentialSubject"]["intent"]["resource"] = "accounts/"
    out = vouch.verify(forged, policy=rules, as_grant=True, replay_store=False)
    assert (out.valid, out.reason) == (False, "the signature does not verify")


def test_a_credential_given_as_text_is_held_to_the_rules():
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    store = MemoryNonceTracker()
    inside = json.dumps(s.sign(intent=_intent()))
    outside = json.dumps(s.sign(intent=_intent(resource="accounts/1")))
    assert vouch.verify(inside, policy=rules, replay_store=store).valid
    again = vouch.verify(inside, policy=rules, replay_store=store)
    assert (again.valid, again.reason) == (False, "this credential was already used")
    out = vouch.verify(outside, policy=rules, replay_store=store)
    assert (out.valid, out.reason) == (False, "resource outside scope")


def test_a_long_lived_credential_under_rules_is_not_remembered():
    # As without rules: a credential valid longer than the replay window is
    # meant to be shown many times.
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    store = MemoryNonceTracker()
    window = {"policy": rules, "replay_store": store, "max_replay_window": 300}
    credential = s.sign(intent=_intent(), valid_seconds=600)
    assert vouch.verify(credential, **window).valid
    assert vouch.verify(credential, **window).valid
    short = s.sign(intent=_intent(), valid_seconds=60)
    assert vouch.verify(short, **window).valid
    assert not vouch.verify(short, **window).valid


def test_a_credential_the_rules_refuse_is_not_used_up():
    s = _signer()
    store = MemoryNonceTracker()
    narrow = Rules(target="crm", issuers=[s.did]).allow("read", resource="reports/**")
    wide = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    credential = s.sign(intent=_intent())
    refused = vouch.verify(credential, policy=narrow, replay_store=store)
    assert not refused.valid and refused.reason == "resource outside scope"
    # The refusal came before any check that marks it: it can still be used once.
    assert vouch.verify(credential, policy=wide, replay_store=store).valid
    again = vouch.verify(credential, policy=wide, replay_store=store)
    assert not again.valid


def test_a_delegate_is_held_to_the_rules_as_well_as_its_grant():
    boss = AgentIdentity(persist=False)
    worker = AgentIdentity(persist=False)
    grant = boss.delegate(action="read", target="crm", resource="customers/", to=worker.did)
    rules = Rules(target="crm", roots=[boss.did]).allow("read", resource="customers/public/**")
    public = worker.sign(
        action="read", target="crm", resource="customers/public/3", parent_credential=grant
    )
    assert _answer(public, rules) == (True, None)
    # Inside the grant, outside the rules.
    private = worker.sign(
        action="read", target="crm", resource="customers/3", parent_credential=grant
    )
    assert _answer(private, rules) == (False, "resource outside scope")


def test_a_grant_checked_as_a_grant_is_not_held_to_the_call_rules():
    # A grant hands on authority; it is not a call. Checked as a grant
    # (as_grant=True), the rules that decide calls do not apply to it.
    boss = AgentIdentity(persist=False)
    worker = AgentIdentity(persist=False)
    grant = boss.delegate(action="read", target="crm", resource="customers/", to=worker.did)
    rules = Rules(target="crm", issuers=[boss.did]).allow("read", resource="customers/**")
    out = vouch.verify(grant, policy=rules, as_grant=True, replay_store=False)
    assert out.valid, out.reason


@pytest.mark.parametrize("resource", ["customers/../secrets", "customers/%2e%2e/x", "/customers/1"])
def test_verify_says_what_the_rules_say_about_a_tricky_resource(resource):
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", resource="customers/**")
    said = rules.policy(env={}).rules.check(s.did, "read", "crm", resource)
    valid, reason = _answer(s.sign(intent=_intent(resource=resource)), rules)
    assert (valid, reason) == (said.allow, None if said.allow else said.reason)


def test_to_dict_keeps_whether_a_policy_has_rules():
    from vouch.policy import Policy

    s = _signer()
    anything = s.sign(intent=_intent(action="delete_all", resource="everything"))
    without = Policy.from_dict(
        {"version": 1, "target": "crm", "trust": {"issuers": [s.did]}}, env={}
    )
    assert "rules" not in without.to_dict()
    assert _answer(anything, without.to_dict()) == _answer(anything, without) == (True, None)
    empty = Policy.from_dict(
        {"version": 1, "target": "crm", "trust": {"issuers": [s.did]}, "rules": []}, env={}
    )
    assert empty.to_dict()["rules"] == []
    assert _answer(anything, empty.to_dict()) == _answer(anything, empty) == (False, "unknown did")
