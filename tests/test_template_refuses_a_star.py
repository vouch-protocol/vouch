"""A ``*`` in a value never reaches a filled template.

A rule reads ``*`` as a pattern: ``calendar/*`` covers every name in
``calendar``. So a resource such as ``calendar/**``, made from a call whose
``id`` is ``"**"``, would read to a rule as one name and to a tool that globs
as all of them. The signer refuses to sign one, and the guard refuses a call
with one.
"""

from __future__ import annotations

from typing import Any, List

import pytest

from vouch import AgentIdentity
from vouch._template import TemplateError, field_text, fill_template
from vouch.guard import Guard
from vouch.guard.function import require
from vouch.keys import generate_identity
from vouch.policy import Policy
from vouch.replay import MemoryReplayStore

STARS = ["*", "**", "wor*", "a*b", "*/x", "x/*"]


@pytest.fixture(autouse=True)
def _no_grant(monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


@pytest.mark.parametrize("value", STARS)
@pytest.mark.parametrize("template", ["calendar/{id}", "{id}", "calendar/{id}/x", "{year}/{id}"])
def test_a_template_refuses_a_star_wherever_it_stands(template, value):
    with pytest.raises(TemplateError, match="holds '\\*', which a rule reads as a pattern"):
        fill_template(template, {"id": value, "year": 2026})


def test_a_template_still_takes_what_has_no_star():
    assert fill_template("calendar/{id}", {"id": "work"}) == "calendar/work"
    assert fill_template("calendar/{id}", {"id": "w?rk[1]"}) == "calendar/w?rk[1]"
    assert fill_template("calendar/{id}", {"id": 7}) == "calendar/7"


def test_a_list_is_named_a_list_whatever_it_holds():
    # The same words as in TypeScript, which reads every number as a double.
    for value in ([2**64], [1], {"a": 2**64}):
        kind = "an object" if isinstance(value, dict) else "a list"
        with pytest.raises(TemplateError, match=f"is {kind}, and a template takes text"):
            field_text(value, "id")
    with pytest.raises(TemplateError, match="outside the (64-bit )?range"):
        field_text(2**64, "id")


# -- the guard ----------------------------------------------------------------------


def test_a_rule_for_one_name_covers_no_call_with_a_star():
    agent_id = AgentIdentity.from_keypair(generate_identity(), allow_key_export=False)
    document = {
        "version": 1,
        "target": "crm",
        "trust": {"issuers": [agent_id.did]},
        "checks": {"revocation": False},
        "rules": [{"did": "*", "allow": [{"action": "read", "resource": "calendar/*"}]}],
    }
    guard = Guard(Policy.from_dict(document, env={}), replay_store=MemoryReplayStore())
    ran: List[Any] = []

    @require(guard, action="read", resource="calendar/{event}")
    def read(event: str) -> str:
        ran.append(event)
        return "read"

    def call(value: str) -> Any:
        credential = agent_id.sign(action="read", target="crm", resource=f"calendar/{value}")
        return read(value, credential=credential)

    assert call("work") == "read"
    for value in ("**", "*", "wor*"):
        with pytest.raises(PermissionError, match="which a rule reads as a pattern"):
            call(value)
    assert ran == ["work"]


# -- the signing sides: vouch connect and SignEachCall ----------------------------


@pytest.mark.parametrize("value", STARS)
def test_vouch_connect_and_sign_each_call_sign_no_star(value):
    from vouch.integrations.langchain.mcp import SignEachCall
    from vouch.servers.connect import CallSigner
    from vouch.signer import Signer

    published = {"resource": "calendar/{id}"}
    relay = CallSigner("crm", {"read": published})
    with pytest.raises(TemplateError, match="which a rule reads as a pattern"):
        relay.intent("read", {"id": value})

    class Session:
        async def list_tools(self):
            return type("Listed", (), {"tools": []})

    signer = Signer.from_keypair(generate_identity())
    signing = SignEachCall(Session(), signer=signer, target="crm", use_published_resource=True)
    with pytest.raises(TemplateError, match="which a rule reads as a pattern"):
        signing._resource_for("read", {"id": value}, published)
    # A tool that signs all its arguments takes the value as it is.
    assert value in signing._resource_for("read", {"id": value}, None)
