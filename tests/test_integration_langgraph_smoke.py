"""Smoke tests for vouch.integrations.langgraph (pip install "vouch-protocol[langgraph]")."""

import pytest

from vouch import Signer, generate_identity
from vouch.autosign import current_credential


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did="did:web:agent.example")


def test_package_exports():
    from vouch.integrations import langgraph as vouch_langgraph

    assert vouch_langgraph.sign_tools is not None
    assert vouch_langgraph.sign_node is not None
    from vouch.autosign import SigningRefusedError

    assert vouch_langgraph.SigningRefusedError is SigningRefusedError


def test_protect_signs_plain_callable():
    from vouch.integrations.langgraph import sign_tools

    signer = _signer()

    def search(q: str) -> str:
        return f"results for {q}"

    wrapped = sign_tools([search], signer=signer)[0]
    out = wrapped("hello")

    assert out == "results for hello"
    cred = current_credential()
    assert cred is not None
    assert cred["proof"]["cryptosuite"] == "eddsa-jcs-2022"


def test_sign_node_signs_each_step():
    from vouch.integrations.langgraph import sign_node

    signer = _signer()

    @sign_node(action="plan", signer=signer)
    def plan(state: dict) -> dict:
        return {**state, "planned": True}

    result = plan({"x": 1})

    assert result["planned"] is True
    cred = current_credential()
    assert cred is not None
    assert cred["proof"]["cryptosuite"] == "eddsa-jcs-2022"


def test_sign_node_bare_decorator_refuses_with_no_identity():
    from vouch.integrations.langgraph import SigningRefusedError, sign_node

    ran = []

    @sign_node
    def step(state: dict) -> dict:
        ran.append(state)
        return {**state, "seen": True}

    # No signer resolved here, so the step does not run.
    with pytest.raises(SigningRefusedError, match="step was not run: .*run `vouch init`"):
        step({"x": 1})
    assert ran == []
