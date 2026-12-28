"""vouch.verify(credential, policy=...) accepts a delegation grant only when
it is checked as a grant (as_grant=True).

A grant hands authority on to its delegatee, which then signs its own
credential for each call. The grant itself never authorizes a call, so under
a policy a credential whose intent names a delegatee is refused unless the
caller says it is checking a grant. A guard reading the same policy refuses it
the same way.
"""

import copy
import json

import pytest

import vouch
from vouch import Signer, generate_identity
from vouch.policy import Policy
from vouch.replay import MemoryReplayStore
from vouch.verifier import REASON_POLICY_GRANT

INTENT = {"action": "read", "target": "crm", "resource": "customers/"}
ANY_RULE = [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def _policy(trust):
    return {
        "version": 1,
        "target": "crm",
        "trust": trust,
        "checks": {"revocation": False},
        "rules": ANY_RULE,
    }


def _grant(boss, worker, **extra):
    return boss.sign(intent=dict(INTENT, delegatee=worker.did, **extra), valid_seconds=600)


def _three(policy, tmp_path):
    """The same policy as a dict, as a Policy and as a file."""
    path = tmp_path / "vouch-policy.json"
    path.write_text(json.dumps(policy), encoding="utf-8")
    return {"dict": policy, "Policy": Policy.from_dict(policy, env={}), "file": str(path)}


@pytest.mark.parametrize("trust_key", ["issuers", "roots"])
def test_a_grant_presented_as_a_call_is_refused(trust_key, tmp_path):
    boss, worker = _signer(), _signer()
    grant = _grant(boss, worker)
    for kind, policy in _three(_policy({trust_key: [boss.did]}), tmp_path).items():
        out = vouch.verify(copy.deepcopy(grant), policy=policy, replay_store=False)
        assert (out.valid, out.reason) == (False, REASON_POLICY_GRANT), kind
        assert out.passport is None


def test_the_same_grant_checked_as_a_grant_verifies():
    boss, worker = _signer(), _signer()
    grant = _grant(boss, worker)
    out = vouch.verify(grant, policy=_policy({"issuers": [boss.did]}), as_grant=True)
    assert out.valid, out.reason
    assert out.passport.issuer == boss.did


def test_a_refused_grant_is_not_used_up():
    boss, worker = _signer(), _signer()
    grant = _grant(boss, worker)
    store = MemoryReplayStore()
    policy = _policy({"issuers": [boss.did]})
    refused = vouch.verify(grant, policy=policy, replay_store=store)
    assert not refused.valid
    assert vouch.verify(grant, policy=policy, replay_store=store, as_grant=True).valid


def test_a_grant_given_as_text_is_refused():
    boss, worker = _signer(), _signer()
    text = json.dumps(_grant(boss, worker))
    out = vouch.verify(text, policy=_policy({"issuers": [boss.did]}), replay_store=False)
    assert (out.valid, out.reason) == (False, REASON_POLICY_GRANT)
    out = vouch.verify(
        text.encode("utf-8"), policy=_policy({"issuers": [boss.did]}), replay_store=False
    )
    assert (out.valid, out.reason) == (False, REASON_POLICY_GRANT)


@pytest.mark.parametrize("delegatee", [None, "", 7, {"id": "x"}])
def test_any_delegatee_member_counts(delegatee):
    # The guard reads any delegatee member as a grant, and so does verify.
    boss, worker = _signer(), _signer()
    cred = _grant(boss, worker)
    cred["credentialSubject"]["intent"]["delegatee"] = delegatee
    out = vouch.verify(cred, policy=_policy({"issuers": [boss.did]}), replay_store=False)
    assert (out.valid, out.reason) == (False, REASON_POLICY_GRANT)


def test_a_forged_grant_is_refused():
    boss, worker = _signer(), _signer()
    grant = _grant(boss, worker)
    grant["credentialSubject"]["intent"]["resource"] = "everything/"
    policy = _policy({"issuers": [boss.did]})
    assert not vouch.verify(grant, policy=policy, replay_store=False).valid
    assert not vouch.verify(grant, policy=policy, replay_store=False, as_grant=True).valid


def test_a_sub_grant_presented_as_a_call_is_refused():
    boss, middle, worker = _signer(), _signer(), _signer()
    grant = _grant(boss, middle)
    sub = middle.sign(
        intent=dict(INTENT, delegatee=worker.did), valid_seconds=300, parent_credential=grant
    )
    policy = _policy({"issuers": [middle.did]})
    out = vouch.verify(sub, policy=policy, replay_store=False)
    assert (out.valid, out.reason) == (False, REASON_POLICY_GRANT)


def test_the_delegate_own_call_credential_still_verifies():
    boss, worker = _signer(), _signer()
    grant = _grant(boss, worker)
    call = worker.sign(
        intent={"action": "read", "target": "crm", "resource": "customers/7"},
        valid_seconds=60,
        parent_credential=grant,
    )
    out = vouch.verify(call, policy=_policy({"roots": [boss.did]}), replay_store=False)
    assert out.valid, out.reason
    assert out.passport.issuer == worker.did


def test_a_plain_call_credential_is_unchanged():
    s = _signer()
    call = s.sign(intent=dict(INTENT, resource="customers/1"))
    out = vouch.verify(call, policy=_policy({"issuers": [s.did]}), replay_store=False)
    assert out.valid, out.reason


def test_without_a_policy_verify_is_unchanged():
    # With no policy, verify checks the signature only and leaves the
    # decision to the caller, as before.
    boss, worker = _signer(), _signer()
    grant = _grant(boss, worker)
    out = vouch.verify(grant, require_pinned_did_key=False, replay_store=False)
    assert out.valid, out.reason


def test_the_guard_refuses_the_same_grant():
    from vouch.guard import Call, Guard

    boss, worker = _signer(), _signer()
    grant = _grant(boss, worker)
    guard = Guard(Policy.from_dict(_policy({"issuers": [boss.did]}), env={}))
    decision = guard.check(grant, Call(action="read", resource="customers/"))
    assert not decision.allowed
    assert decision.detail == "a delegation grant is not a call credential"
