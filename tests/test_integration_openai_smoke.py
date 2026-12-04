"""Smoke tests for vouch.integrations.openai (pip install "vouch-protocol[openai]").

Hermetic: each test generates a throwaway identity and passes the Signer
explicitly, so no environment variables or network are needed.
"""

import json

import pytest

from vouch import Signer
from vouch.keys import generate_identity
from vouch.guard import Guard
from vouch.replay import MemoryNonceTracker
from vouch.policy import Policy
from vouch.guard.openai import check_tool_call
from vouch.integrations.openai import sign_tools, sign_tool_call, signed_tool


def _guard(keys):
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": "openai:tool",
            "trust": {"keys": {keys.did: keys.get_public_key_multikey()}},
            "network": {"didResolution": False},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        },
        env={},
    )
    return Guard(policy, replay_store=MemoryNonceTracker())


def _identity():
    keys = generate_identity(domain="agent.example.com")
    return keys, Signer(private_key=keys.private_key_jwk, did=keys.did)


def test_sign_and_verify_dict_tool_call():
    keys, signer = _identity()
    call = {"function": {"name": "get_weather", "arguments": json.dumps({"city": "Paris"})}}
    credential = sign_tool_call(call, signer=signer, publish=False)

    assert credential is not None
    assert credential["credentialSubject"]["intent"]["action"] == "get_weather"

    decision = check_tool_call(_guard(signer), call, credential)
    assert decision.allowed, decision
    assert decision.passport.action == "get_weather"
    # The credential is bound to these arguments.
    other = {"function": {"name": "get_weather", "arguments": json.dumps({"city": "Rome"})}}
    assert (
        check_tool_call(_guard(signer), other, credential).reason
        == "credential does not match request"
    )


def test_sign_object_tool_call():
    class _Fn:
        def __init__(self, name, arguments):
            self.name = name
            self.arguments = arguments

    class _Call:
        def __init__(self, fn):
            self.function = fn

    keys, signer = _identity()
    call = _Call(_Fn("send_email", json.dumps({"to": "a@example.com"})))
    credential = sign_tool_call(call, signer=signer, publish=False)

    assert credential["credentialSubject"]["intent"]["action"] == "send_email"
    assert check_tool_call(_guard(signer), call, credential).allowed


def test_signed_tool_decorator_runs_and_marks():
    _, signer = _identity()

    @signed_tool(signer=signer)
    def add(a, b):
        return a + b

    assert getattr(add, "__vouch_signed__", False) is True
    assert add(2, 3) == 5


def test_protect_wraps_callables():
    _, signer = _identity()

    def fetch():
        return "ok"

    wrapped = sign_tools([fetch], signer=signer)
    assert getattr(wrapped[0], "__vouch_signed__", False) is True
    assert wrapped[0]() == "ok"


def test_missing_function_name_raises():
    _, signer = _identity()
    with pytest.raises(ValueError):
        sign_tool_call({"function": {"arguments": "{}"}}, signer=signer, publish=False)


def test_signing_refused_error_is_exported():
    from vouch.integrations import openai as vouch_openai
    from vouch.autosign import SigningRefusedError

    assert vouch_openai.SigningRefusedError is SigningRefusedError
    assert "SigningRefusedError" in vouch_openai.__all__
