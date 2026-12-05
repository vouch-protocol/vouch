"""vouch.verify(credential, policy=...): the policy's trust, credential, checks
and network sections apply, and a credential the policy refuses is never used
up."""

from datetime import datetime, timedelta, timezone

import pytest

import vouch
from vouch import Signer, generate_identity
from vouch.exceptions import PolicyError
from vouch.replay import MemoryNonceTracker

INTENT = {"action": "read", "target": "calendar", "resource": "https://api.example.org/cal"}
ANY_RULE = [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def _policy(**sections):
    document = {"version": 1, "rules": ANY_RULE}
    document.update(sections)
    return document


def test_a_listed_issuer_is_accepted():
    s = _signer()
    out = vouch.verify(s.sign(intent=INTENT), policy=_policy(trust={"issuers": [s.did]}))
    assert out.valid, out.reason


def test_an_issuer_the_policy_does_not_trust_is_refused_and_not_used_up():
    s = _signer()
    cred = s.sign(intent=INTENT)
    store = MemoryNonceTracker()
    other = _policy(trust={"issuers": ["did:web:someone-else.example"]})
    out = vouch.verify(cred, policy=other, replay_store=store)
    assert not out.valid and out.reason == "the policy does not trust this issuer"
    # Refused before any check that marks it: it can still be used once.
    assert vouch.verify(cred, policy=_policy(trust={"issuers": [s.did]}), replay_store=store).valid


def test_allow_any_issuer_accepts_a_did_key_issuer():
    s = _signer()
    out = vouch.verify(s.sign(intent=INTENT), policy=_policy(trust={"allowAnyIssuer": True}))
    assert out.valid, out.reason


def test_a_credential_longer_lived_than_the_policy_allows_is_refused():
    s = _signer()
    cred = s.sign(intent=INTENT, valid_seconds=3600)
    policy = _policy(trust={"issuers": [s.did]}, credential={"maxLifetime": "10m"})
    out = vouch.verify(cred, policy=policy)
    assert not out.valid and "maxLifetime" in out.reason


def test_require_resource_refuses_an_unspecified_resource():
    s = _signer()
    cred = s.sign(intent=dict(INTENT, resource="unspecified"))
    out = vouch.verify(cred, policy=_policy(trust={"issuers": [s.did]}))
    assert not out.valid and "requireResource" in out.reason
    loose = _policy(trust={"issuers": [s.did]}, checks={"requireResource": False})
    assert vouch.verify(cred, policy=loose).valid


def test_a_required_chain_refuses_a_credential_without_one():
    s = _signer()
    policy = _policy(trust={"issuers": [s.did], "roots": [s.did]}, checks={"chain": "required"})
    out = vouch.verify(s.sign(intent=INTENT), policy=policy)
    assert not out.valid and out.reason == "delegation chain required"


def test_a_delegate_of_a_root_is_accepted_through_its_chain():
    root, agent = _signer(), _signer()
    grant = root.sign(intent=dict(INTENT, delegatee=agent.did), valid_seconds=3600)
    leaf = agent.sign(intent=INTENT, parent_credential=grant)
    out = vouch.verify(leaf, policy=_policy(trust={"roots": [root.did]}))
    assert out.valid, out.reason
    # The same agent without the chain is not listed anywhere.
    alone = agent.sign(intent=INTENT)
    assert vouch.verify(alone, policy=_policy(trust={"roots": [root.did]})).reason == (
        "the policy does not trust this issuer"
    )


def test_a_credential_larger_than_max_bytes_is_refused():
    s = _signer()
    cred = s.sign(intent=dict(INTENT, resource="https://api.example.org/" + "a" * 2000))
    policy = _policy(trust={"issuers": [s.did]}, credential={"maxBytes": 1024})
    out = vouch.verify(cred, policy=policy)
    assert not out.valid and out.reason == "credential too large"


def test_the_policy_clock_skew_applies():
    s = _signer()
    soon = datetime.now(timezone.utc) + timedelta(seconds=90)
    cred = s.sign(intent=INTENT, valid_from=soon, valid_seconds=300)
    tight = _policy(trust={"issuers": [s.did]}, credential={"clockSkew": "5s"})
    assert not vouch.verify(cred, policy=tight, replay_store=False).valid
    loose = _policy(trust={"issuers": [s.did]}, credential={"clockSkew": "2m"})
    assert vouch.verify(cred, policy=loose, replay_store=False).valid


def test_a_policy_that_does_not_load_raises():
    s = _signer()
    with pytest.raises(PolicyError):
        vouch.verify(s.sign(intent=INTENT), policy={"version": 1, "nonsense": True})


def test_without_a_policy_verify_uses_only_its_arguments():
    s = _signer()
    assert vouch.verify(
        s.sign(intent=dict(INTENT, resource="unspecified")), trusted_roots=[s.did]
    ).valid
