"""The passport's issuer has one name. ``iss`` is refused, never read."""

import pytest

from vouch import AgentIdentity
from vouch._corecall import call as core_call

AGENT = "did:web:agent.example.com"
NOW = "2026-01-01T00:00:00Z"
OLD = {"iss": AGENT, "credentialId": "urn:uuid:1"}


def test_reading_iss_names_the_new_field():
    agent = AgentIdentity(persist=False)
    credential = agent.sign(action="read", target="reports-api", resource="reports/q3")
    ok, passport = agent.verify(credential)
    assert ok and passport.issuer == agent.did
    with pytest.raises(TypeError, match="iss was renamed: use issuer"):
        getattr(passport, "iss", None)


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
    ],
)
def test_the_core_refuses_a_passport_with_iss(name, request_):
    with pytest.raises(Exception, match="iss was renamed: use issuer"):
        core_call(name, request_)
