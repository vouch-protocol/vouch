"""A credential with an ML-DSA proof, checked with no ML-DSA key.

The one-line ``vouch.verify`` refuses it with a reason, with or without the
opt-out (``require_post_quantum=False``), as ``AgentIdentity.verify`` and the
other languages do: an ML-DSA proof nobody can check never passes, and it is
never raised at the caller. ``Credential.verify`` calls it and answers the
same. ``Verifier.verify`` documents an exception for this caller error and
keeps raising it.
"""

from __future__ import annotations

import pytest

import vouch
from vouch import AgentIdentity
from vouch.credential import Credential
from vouch.verifier import MissingMLDSAKeyError, Verifier

REASON_NO_MLDSA_KEY = "no ML-DSA key to check the post-quantum proof with"


@pytest.fixture(scope="module")
def signed():
    agent = AgentIdentity(persist=False)
    credential = agent.sign(action="read", target="crm", resource="customers/7")
    assert len(credential["proof"]) == 2  # Ed25519 and ML-DSA-44
    return agent, credential


@pytest.mark.parametrize("require_post_quantum", [None, True, False])
def test_the_one_line_verify_refuses_an_ml_dsa_proof_with_no_key(signed, require_post_quantum):
    agent, credential = signed
    options = {} if require_post_quantum is None else {"require_post_quantum": require_post_quantum}
    outcome = vouch.verify(credential, agent.public_key_jwk, replay_store=False, **options)
    assert outcome.valid is False
    assert outcome.passport is None
    assert outcome.reason == REASON_NO_MLDSA_KEY
    assert outcome.help and "post-quantum key" in outcome.help


def test_the_same_refusal_as_the_agent_and_a_did_key_lookup(signed):
    agent, credential = signed
    by_agent = AgentIdentity(persist=False).verify(
        credential, public_key=agent.public_key_jwk, require_post_quantum=False
    )
    looked_up = vouch.verify(credential, require_post_quantum=False, replay_store=False)
    given = vouch.verify(
        credential, agent.public_key_jwk, require_post_quantum=False, replay_store=False
    )
    assert by_agent.reason == looked_up.reason == given.reason == REASON_NO_MLDSA_KEY


def test_with_the_key_it_verifies(signed):
    agent, credential = signed
    mldsa = agent.signer.public_key_mldsa_multikey()
    for require_post_quantum in (True, False):
        outcome = vouch.verify(
            credential,
            agent.public_key_jwk,
            mldsa_public_key=mldsa,
            require_post_quantum=require_post_quantum,
            replay_store=False,
        )
        assert outcome.valid is True, outcome.reason


def test_a_policy_verify_refuses_it_too(signed):
    agent, credential = signed
    policy = {
        "version": 1,
        "credential": {"requirePostQuantum": False},
        "trust": {"issuers": [agent.did]},
    }
    outcome = vouch.verify(credential, agent.public_key_jwk, policy=policy, replay_store=False)
    assert outcome.valid is False
    assert outcome.reason == REASON_NO_MLDSA_KEY


def test_the_documented_raises_stay(signed):
    agent, credential = signed
    with pytest.raises(MissingMLDSAKeyError):
        Verifier.verify(
            credential, agent.public_key_jwk, require_post_quantum=False, replay_store=False
        )

    # Credential.verify answers as vouch.verify does, which it calls.
    assert Credential(credential).verify(agent.public_key_jwk) == (False, None)
