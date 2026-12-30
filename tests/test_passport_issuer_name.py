"""The passport's issuer has one name. ``iss`` is refused, never read."""

import pytest

from vouch import AgentIdentity
from vouch._corecall import call as core_call

AGENT = "did:web:agent.example.com"
NOW = "2026-01-01T00:00:00Z"
OLD = {"iss": AGENT, "credentialId": "urn:uuid:1"}
BOTH = {"iss": AGENT, "issuer": AGENT, "credentialId": "urn:uuid:1"}


def test_reading_iss_names_the_new_field():
    agent = AgentIdentity(persist=False)
    credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
    ok, passport = agent.verify(credential)
    assert ok and passport.issuer == agent.did
    with pytest.raises(TypeError, match="iss was renamed: use issuer"):
        getattr(passport, "iss", None)
    with pytest.raises(TypeError, match="iss was renamed: use issuer"):
        passport.iss  # noqa: B018
    assert "iss" not in dir(passport)


def test_tools_that_walk_a_passport_still_work():
    import copy
    import inspect
    import pickle

    import vouch

    agent = AgentIdentity(persist=False)

    def signed():
        return agent.sign(action="read", target="reports-api", resource="reports/q3")

    for ok, passport in (agent.verify(signed()), vouch.verify(signed(), agent.public_key_jwk)):
        assert ok
        names = dict(inspect.getmembers(passport))
        assert names["issuer"] == agent.did and "iss" not in names
        assert copy.deepcopy(passport).issuer == agent.did
        assert pickle.loads(pickle.dumps(passport)).issuer == agent.did
        with pytest.raises(AttributeError):
            passport.no_such_name  # noqa: B018


@pytest.mark.parametrize(
    "name, request_",
    [
        (
            "guard_audit",
            {
                "fn": "entry",
                "now": NOW,
                "policyId": "p",
                "call": {"action": "read"},
                "decision": {"allowed": True, "passport": OLD},
            },
        ),
        (
            "guard_rules",
            {"fn": "hasuraSession", "decision": {"allowed": True, "passport": OLD}, "roles": {}},
        ),
        (
            "guard_rules",
            {"fn": "span", "kind": "verify", "decision": {"valid": True, "passport": OLD}},
        ),
        (
            "guard_rules",
            {"fn": "span", "kind": "guard", "decision": {"allowed": True, "passport": OLD}},
        ),
        (
            "guard_rules",
            {
                "fn": "span",
                "kind": "guard",
                "decision": {"allowed": False, "reason": "x", "passport": OLD},
            },
        ),
        (
            "guard_rules",
            {
                "fn": "span",
                "kind": "verify",
                "decision": {"valid": False, "reason": "x", "passport": OLD},
            },
        ),
        (
            "guard_rules",
            {"fn": "span", "kind": "guard", "decision": {"allowed": True, "passport": BOTH}},
        ),
        (
            "guard_audit",
            {
                "fn": "entry",
                "now": NOW,
                "policyId": "p",
                "call": {"action": "read"},
                "decision": {"allowed": True, "passport": BOTH},
            },
        ),
    ],
)
def test_the_core_refuses_a_passport_with_iss(name, request_):
    with pytest.raises(Exception, match="iss was renamed: use issuer"):
        core_call(name, request_)
