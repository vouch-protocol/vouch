"""Under a policy with rules, vouch.verify checks the target and resource as a
guard reading the same policy does.

When the policy names its target (the service it guards), a credential must
name that same target, even when a rule allows any target, and when the policy
has no rules at all. A credential names
one resource, so a resource that holds ``*`` is refused: a rule would read it
as a pattern for many names. A trusted caller with no rule is told so in
plain words. ``vouch verify --policy FILE`` gives the same answers.
"""

import copy
import json

import pytest

import vouch
from _guard_kit import identity
from vouch import Signer, cli, generate_identity
from vouch.guard import Call, Guard
from _rules_kit import Rules
from vouch.policy import Policy
from vouch.replay import MemoryNonceTracker
from vouch.verifier import REASON_POLICY_NO_RULE_FOR_CALLER, REASON_POLICY_STAR

OTHER_TARGET = "intent.target is 'billing', this server is 'crm'"


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def _any_target_policy(did):
    return {
        "version": 1,
        "target": "crm",
        "trust": {"issuers": [did]},
        "checks": {"revocation": False},
        "rules": [
            {"did": "*", "allow": [{"action": "read", "target": "*", "resource": "customers/**"}]}
        ],
    }


def _answer(credential, policy, **kwargs):
    kwargs.setdefault("replay_store", False)
    out = vouch.verify(copy.deepcopy(credential), policy=policy, **kwargs)
    return out.valid, out.reason


def test_a_credential_for_another_target_is_refused_under_an_any_target_rule():
    s = _signer()
    policy = _any_target_policy(s.did)
    billing = s.sign(intent={"action": "read", "target": "billing", "resource": "customers/1"})
    crm = s.sign(intent={"action": "read", "target": "crm", "resource": "customers/1"})
    for kind, given in (("dict", policy), ("Policy", Policy.from_dict(policy, env={}))):
        assert _answer(billing, given) == (False, OTHER_TARGET), kind
        assert _answer(crm, given) == (True, None), kind


def test_rules_in_code_with_an_any_target_rule_refuse_another_target():
    s = _signer()
    rules = Rules(target="crm", issuers=[s.did]).allow("read", target="*", resource="customers/**")
    billing = s.sign(intent={"action": "read", "target": "billing", "resource": "customers/1"})
    assert _answer(billing, rules) == (False, OTHER_TARGET)
    crm = s.sign(intent={"action": "read", "target": "crm", "resource": "customers/1"})
    assert _answer(crm, rules) == (True, None)


def test_the_guard_refuses_the_same_credential_the_same_way():
    s = _signer()
    policy = Policy.from_dict(_any_target_policy(s.did), env={})
    billing = s.sign(intent={"action": "read", "target": "billing", "resource": "customers/1"})
    decision = Guard(policy, replay_store=MemoryNonceTracker()).check(
        copy.deepcopy(billing), Call("read", "customers/1")
    )
    assert not decision.allowed
    assert decision.detail == OTHER_TARGET
    assert _answer(billing, policy) == (False, OTHER_TARGET)


def test_a_credential_refused_for_its_target_is_not_used_up():
    s = _signer()
    store = MemoryNonceTracker()
    billing = s.sign(intent={"action": "read", "target": "billing", "resource": "customers/1"})
    assert _answer(billing, _any_target_policy(s.did), replay_store=store)[0] is False
    # The billing service, reading its own policy, can still accept it once.
    own = dict(_any_target_policy(s.did), target="billing")
    assert _answer(billing, own, replay_store=store) == (True, None)
    assert _answer(billing, own, replay_store=store)[0] is False


def test_a_target_changed_after_signing_gets_the_signature_refusal():
    s = _signer()
    billing = s.sign(intent={"action": "read", "target": "billing", "resource": "customers/1"})
    billing["credentialSubject"]["intent"]["target"] = "crm"
    valid, reason = _answer(billing, _any_target_policy(s.did))
    assert not valid
    assert reason != OTHER_TARGET


def test_a_policy_with_no_target_checks_the_rules_for_the_credential_target():
    s = _signer()
    policy = {
        "version": 1,
        "trust": {"issuers": [s.did]},
        "checks": {"revocation": False},
        "rules": [
            {"did": "*", "allow": [{"action": "read", "target": "crm", "resource": "customers/**"}]}
        ],
    }
    crm = s.sign(intent={"action": "read", "target": "crm", "resource": "customers/1"})
    billing = s.sign(intent={"action": "read", "target": "billing", "resource": "customers/1"})
    assert _answer(crm, policy) == (True, None)
    assert _answer(billing, policy) == (False, "no matching rule")


@pytest.mark.parametrize(
    "resource", ["calendar/*", "calendar/**", "calendar/a*", "*", "calendar/*/x"]
)
def test_a_resource_with_a_star_is_refused(resource):
    s = _signer()
    rules = Rules(target="cal", issuers=[s.did]).allow("delete_event", resource="calendar/*")
    credential = s.sign(intent={"action": "delete_event", "target": "cal", "resource": resource})
    assert _answer(credential, rules) == (False, REASON_POLICY_STAR)


def test_a_plain_resource_under_the_same_rule_verifies():
    s = _signer()
    rules = Rules(target="cal", issuers=[s.did]).allow("delete_event", resource="calendar/*")
    credential = s.sign(
        intent={"action": "delete_event", "target": "cal", "resource": "calendar/x"}
    )
    assert _answer(credential, rules) == (True, None)


def test_a_forged_star_resource_gets_the_signature_refusal():
    s = _signer()
    rules = Rules(target="cal", issuers=[s.did]).allow("delete_event", resource="calendar/*")
    credential = s.sign(
        intent={"action": "delete_event", "target": "cal", "resource": "calendar/x"}
    )
    credential["credentialSubject"]["intent"]["resource"] = "calendar/*"
    valid, reason = _answer(credential, rules)
    assert not valid and reason != REASON_POLICY_STAR


def test_a_trusted_caller_with_no_rule_is_told_so_plainly():
    boss = _signer()
    rules = Rules(target="crm", issuers=[boss.did])
    credential = boss.sign(intent={"action": "read", "target": "crm", "resource": "customers/9"})
    assert _answer(credential, rules) == (False, REASON_POLICY_NO_RULE_FOR_CALLER)
    assert REASON_POLICY_NO_RULE_FOR_CALLER == "no rule in the policy allows this caller"


def test_an_untrusted_caller_still_gets_the_trust_refusal():
    boss, stranger = _signer(), _signer()
    rules = Rules(target="crm", issuers=[boss.did]).allow("read", resource="customers/**")
    credential = stranger.sign(
        intent={"action": "read", "target": "crm", "resource": "customers/9"}
    )
    assert _answer(credential, rules) == (False, "the policy does not trust this issuer")


# ---------------------------------------------------------------------------
# vouch verify --policy FILE
# ---------------------------------------------------------------------------


@pytest.fixture()
def cli_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    monkeypatch.chdir(tmp_path)


def _cli(capsys, credential, policy):
    with open("p.json", "w", encoding="utf-8") as handle:
        json.dump(policy, handle)
    with open("c.json", "w", encoding="utf-8") as handle:
        json.dump(credential, handle)
    capsys.readouterr()
    code = cli.main(["verify", "c.json", "--json", "--policy", "p.json"])
    out = capsys.readouterr()
    assert "Traceback" not in out.err
    return code, json.loads(out.out) if out.out.strip() else {}


def test_the_command_refuses_another_target_under_an_any_target_rule(capsys, cli_home):
    did, signer = identity()
    policy = _any_target_policy(did)
    billing = signer.sign({"action": "read", "target": "billing", "resource": "customers/1"})
    code, said = _cli(capsys, billing, policy)
    assert (code, said.get("reason")) == (1, OTHER_TARGET)
    crm = signer.sign({"action": "read", "target": "crm", "resource": "customers/1"})
    code, said = _cli(capsys, crm, policy)
    assert code == 0, said


def test_the_command_refuses_a_star_resource(capsys, cli_home):
    did, signer = identity()
    policy = _any_target_policy(did)
    credential = signer.sign({"action": "read", "target": "crm", "resource": "customers/*"})
    code, said = _cli(capsys, credential, policy)
    assert (code, said.get("reason")) == (1, REASON_POLICY_STAR)


# -- A policy that names its target and has no rules --------------------------


def _target_only_policy(did, **sections):
    return {
        "version": 1,
        "target": "crm",
        "trust": {"issuers": [did]},
        "checks": {"revocation": False},
        **sections,
    }


def test_a_policy_with_a_target_and_no_rules_checks_no_target(capsys, cli_home):
    # Without rules, verify(policy=) keeps its earlier answer: the policy's
    # target is checked only by its rules (and by a guard).
    did, signer = identity()
    policy = _target_only_policy(did)
    for target in ("billing", "crm", "CRM", "*"):
        credential = signer.sign({"action": "read", "target": target, "resource": "x/1"})
        assert _answer(credential, policy) == (True, None), target
        code, said = _cli(capsys, credential, policy)
        assert code == 0, said


def test_without_rules_a_tampered_target_gets_the_signature_refusal():
    did, signer = identity()
    credential = signer.sign({"action": "read", "target": "billing", "resource": "x/1"})
    credential["credentialSubject"]["intent"]["target"] = "crm"
    valid, reason = _answer(credential, _target_only_policy(did))
    assert valid is False and reason != OTHER_TARGET


def test_without_rules_a_wrong_key_gets_the_signature_refusal():
    did, _ = identity()
    _, other_signer = identity()
    credential = other_signer.sign({"action": "read", "target": "billing", "resource": "x/1"})
    credential["issuer"] = did
    valid, reason = _answer(credential, _target_only_policy(did))
    assert valid is False and reason != OTHER_TARGET


def test_without_rules_a_replay_is_still_refused():
    did, signer = identity()
    policy = _target_only_policy(did)
    store = MemoryNonceTracker()
    billing = signer.sign({"action": "read", "target": "billing", "resource": "x/1"})
    assert _answer(billing, policy, replay_store=store) == (True, None)
    valid, _ = _answer(billing, policy, replay_store=store)
    assert valid is False


def test_without_rules_a_grant_for_any_target_verifies_as_a_grant():
    boss, signer = identity()
    worker, _ = identity()
    policy = _target_only_policy(boss)
    for target in ("billing", "crm"):
        grant = signer.sign(
            {"action": "read", "target": target, "resource": "x/", "delegatee": worker}
        )
        assert _answer(grant, policy, as_grant=True) == (True, None), target
    no_target = signer.sign({"action": "read", "resource": "x/", "delegatee": worker})
    assert _answer(no_target, policy, as_grant=True) == (True, None)


def test_a_policy_with_no_target_and_no_rules_checks_no_target_either():
    did, signer = identity()
    policy = _target_only_policy(did)
    del policy["target"]
    billing = signer.sign({"action": "read", "target": "billing", "resource": "x/1"})
    assert _answer(billing, policy) == (True, None)
