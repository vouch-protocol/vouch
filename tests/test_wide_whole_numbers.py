"""A whole number outside the 64-bit range is refused on both sides.

JSON readers in most languages hold such a number as the nearest double, so
2**64 and 2**64 + 1 both come out as 18446744073709552000. A resource with one
of them in it could stand for another call: a grant for customer 2**64 would
cover customer 2**64 + 1. So the signer refuses to sign one, and the guard
refuses a call with one, whether the resource comes from a template or from
all the arguments.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

from vouch import Agent, AgentIdentity
from vouch._template import TemplateError, field_text, fill_template
from vouch.exceptions import CallNotSent
from vouch.guard import Guard
from vouch.guard._resource import call_resource
from vouch.guard.function import require
from vouch.keys import generate_identity
from vouch.policy import Policy
from vouch.replay import MemoryNonceTracker

INTENT = "com.vouch-protocol/intent"
WIDE = [2**64, 2**64 + 1, -(2**63) - 1, 10**400]
WIDE_IDS = ["2**64", "2**64+1", "-2**63-1", "10**400"]
FINE = [0, 1, -1, 2**63, 2**64 - 1, -(2**63), True, False]


@pytest.fixture(autouse=True)
def _no_grant(monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


@pytest.mark.parametrize("value", WIDE, ids=WIDE_IDS)
def test_a_template_refuses_a_whole_number_outside_64_bits(value):
    with pytest.raises(TemplateError, match="outside the (64-bit )?range"):
        field_text(value, "id")
    with pytest.raises(TemplateError, match="outside the (64-bit )?range"):
        fill_template("customers/{id}", {"id": value})


@pytest.mark.parametrize("value", FINE)
def test_a_template_takes_a_whole_number_inside_64_bits(value):
    assert fill_template("customers/{id}", {"id": value}) == f"customers/{field_text(value)}"


@pytest.mark.parametrize("value", WIDE, ids=WIDE_IDS)
def test_the_guards_default_resource_refuses_one_too(value):
    with pytest.raises(ValueError, match="outside the (64-bit )?range"):
        call_resource({"id": value})
    with pytest.raises(ValueError, match="outside the (64-bit )?range"):
        call_resource({"x": [{"id": value}]})


def test_two_numbers_past_64_bits_never_give_one_resource():
    def resource(value: int) -> Optional[str]:
        try:
            return call_resource({"id": value})
        except ValueError:
            return None

    assert resource(2**64) is None and resource(2**64 + 1) is None
    assert resource(2**64 - 1) != resource(2**64 - 2)


# -- the guard ----------------------------------------------------------------------


def guard_for(did: str) -> Guard:
    document = {
        "version": 1,
        "target": "crm",
        "trust": {"issuers": [did]},
        "checks": {"revocation": False},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    }
    return Guard(Policy.from_dict(document, env={}), replay_store=MemoryNonceTracker())


@pytest.mark.parametrize("template", [None, "customers/{id}"])
def test_the_guard_refuses_a_call_with_one_whatever_it_was_signed_for(template):
    agent_id = Agent.from_keypair(generate_identity(), allow_key_export=False)
    guard = guard_for(agent_id.did)
    ran: List[Any] = []

    @require(guard, action="read", resource=template)
    def read(id: int) -> str:  # noqa: A002
        ran.append(id)
        return "read"

    # Signed for the text JCS writes for 2**64 + 1: the nearest double.
    seen = "customers/18446744073709552000" if template else '{"id":18446744073709552000}'
    credential = agent_id.sign(action="read", target="crm", resource=seen)
    with pytest.raises(PermissionError):
        read(2**64 + 1, credential=credential)
    assert ran == []


# -- the signing sides: vouch connect and SignEachCall ----------------------------


def _sign_each_call():
    from vouch.integrations.langchain.mcp import SignEachCall
    from vouch.signer import Signer

    class Session:
        async def list_tools(self):
            return type("Listed", (), {"tools": []})

    signer = Signer.from_keypair(generate_identity())
    return SignEachCall(Session(), signer=signer, target="crm", use_published_resource=True)


@pytest.mark.parametrize("spec", [{}, {"resource": "customers/{id}"}])
@pytest.mark.parametrize("value", WIDE, ids=WIDE_IDS)
def test_vouch_connect_signs_no_call_with_one(spec, value):
    from vouch.servers.connect import CallSigner

    relay = CallSigner("crm", {"read": spec})
    with pytest.raises(ValueError, match="outside the (64-bit )?range"):
        relay.intent("read", {"id": value})
    assert relay.intent("read", {"id": 2**64 - 1})["resource"] in (
        '{"id":18446744073709551615}',
        "customers/18446744073709551615",
    )


@pytest.mark.parametrize("spec", [None, {"resource": "customers/{id}"}])
@pytest.mark.parametrize("value", WIDE, ids=WIDE_IDS)
def test_sign_each_call_signs_no_call_with_one(spec, value):
    signing = _sign_each_call()
    with pytest.raises(ValueError, match="outside the (64-bit )?range"):
        signing._resource_for("read", {"id": value}, spec)
    assert signing._resource_for("read", {"id": -(2**63)}, spec) in (
        '{"id":-9223372036854775808}',
        "customers/-9223372036854775808",
    )


# -- the client: call() -----------------------------------------------------------


class Stand:
    """A stand-in MCP session that lists ``tools`` and notes each call."""

    def __init__(self, tools: List[Dict[str, Any]]) -> None:
        self.tools = tools
        self.sent: List[Any] = []

    async def list_tools(self, cursor: Optional[str] = None, *, params: Any = None) -> Any:
        return SimpleNamespace(tools=self.tools, nextCursor=None)

    async def call_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        read_timeout_seconds: Any = None,
        progress_callback: Any = None,
        *,
        meta: Optional[Dict[str, Any]] = None,
    ) -> Any:
        self.sent.append((name, arguments, meta))
        return "sent"


def listed(said: Dict[str, Any]) -> Dict[str, Any]:
    schema = {"type": "object", "properties": {"id": {"type": "integer"}}}
    return {"name": "read", "inputSchema": schema, "_meta": {INTENT: said}}


@pytest.mark.parametrize("said", [{"arguments": "all"}, {"resource": "customers/{id}"}])
@pytest.mark.parametrize("value", WIDE, ids=WIDE_IDS)
def test_call_refuses_to_sign_one(said, value):
    agent_id = AgentIdentity.from_keypair(generate_identity(), allow_key_export=False)
    stand = Stand([listed(said)])
    with pytest.raises(CallNotSent, match="outside the (64-bit )?range"):
        asyncio.run(agent_id.call(stand, "read", id=value, target="crm"))
    assert stand.sent == []


@pytest.mark.parametrize("said", [{"arguments": "all"}, {"resource": "customers/{id}"}])
def test_call_signs_the_largest_number_inside_the_range(said):
    agent_id = AgentIdentity.from_keypair(generate_identity(), allow_key_export=False)
    stand = Stand([listed(said)])
    asyncio.run(agent_id.call(stand, "read", id=2**64 - 1, target="crm"))
    assert len(stand.sent) == 1
