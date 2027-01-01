"""
Security claims about the root of trust for machine identity
(specification section 18). The root of trust is checked here through the
Python reference; its interop vector (test-vectors/root-of-trust) runs in
every language's own suite.
"""

import copy

import pytest

from vouch.crypto.record_proofs import sign_record
from vouch.identity.root_of_trust import (
    ACTION_ISSUE_AGENT_IDENTITY,
    AGENT_IDENTITY_TYPE,
    RECOGNIZED_ISSUER_TYPE,
    ROOT_OF_TRUST_TYPE,
    build_agent_identity_credential,
    build_recognized_issuer,
    build_root_of_trust,
    generate_did_key_identity,
    verify_identity_chain,
)
from vouch.signer import Signer


def _signer():
    return Signer.from_keypair(generate_did_key_identity())


@pytest.fixture(scope="module")
def chain():
    root, issuer, agent = _signer(), _signer(), _signer()
    return {
        "root": root,
        "issuer": issuer,
        "agent": agent,
        # A module fixture is made before each test's Ed25519-only defaults
        # are set, so it says post_quantum=False itself.
        "root_cred": build_root_of_trust(root, name="Claims Root", post_quantum=False),
        "recognition": build_recognized_issuer(
            root,
            issuer_did=issuer.did,
            recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY],
            post_quantum=False,
        ),
        "identity": build_agent_identity_credential(
            issuer, subject_did=agent.did, attributes={"owner": "Acme"}, post_quantum=False
        ),
    }


def _with_types(signer, credential, extra):
    unsigned = copy.deepcopy({k: v for k, v in credential.items() if k != "proof"})
    unsigned["type"] = list(unsigned["type"]) + [extra]
    return sign_record(signer, unsigned, post_quantum=False)


def test_the_chain_verifies(chain):
    result = verify_identity_chain(
        chain["identity"], chain["recognition"], trusted_root=chain["root"].did
    )
    assert result.ok, result.reason


@pytest.mark.parametrize("extra", [RECOGNIZED_ISSUER_TYPE, ROOT_OF_TRUST_TYPE])
def test_a_credential_with_two_trust_layer_types_is_rejected(chain, extra):
    # One signed object must not be presentable in another position.
    identity = _with_types(chain["issuer"], chain["identity"], extra)
    result = verify_identity_chain(identity, chain["recognition"], trusted_root=chain["root"].did)
    assert not result.ok


def test_a_recognition_with_two_trust_layer_types_is_rejected(chain):
    recognition = _with_types(chain["root"], chain["recognition"], AGENT_IDENTITY_TYPE)
    result = verify_identity_chain(chain["identity"], recognition, trusted_root=chain["root"].did)
    assert not result.ok
