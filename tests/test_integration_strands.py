"""AWS Strands Agents tools signed before they run, driven through a real
``Agent`` with a scripted model (no model call)."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("strands")

from strands import Agent, tool  # noqa: E402
from strands.middleware import ExecuteToolStage  # noqa: E402
from strands.models.model import Model  # noqa: E402

from _wrapper_beats import (  # noqa: E402
    REFUSED,
    calendar_grant,
    check,
    expired_grant,
    helper_chain,
    party,
    rooted_at,
    spend_grant,
    tampered,
    trusting,
)
from vouch.guard import call_resource  # noqa: E402
from vouch.integrations.strands import (  # noqa: E402
    SigningRefusedError,
    sign_tools,
    signing_middleware,
)


class Scripted(Model):
    """Asks for one tool call, then says "done"; keeps the tool results."""

    def __init__(self, name, arguments):
        self.name, self.arguments, self.turn, self.answers = name, arguments, 0, []

    def update_config(self, **config):
        pass

    def get_config(self):
        return {}

    async def structured_output(self, *args, **kwargs):  # pragma: no cover - unused
        raise NotImplementedError
        yield

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kwargs):
        self.turn += 1
        yield {"messageStart": {"role": "assistant"}}
        if self.turn == 1:
            start = {"toolUse": {"name": self.name, "toolUseId": "c1"}}
            yield {"contentBlockStart": {"start": start}}
            yield {
                "contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(self.arguments)}}}
            }
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
            return
        for message in messages:
            for block in message["content"]:
                if "toolResult" in block:
                    self.answers.append(json.dumps(block["toolResult"], default=str))
        yield {"contentBlockDelta": {"delta": {"text": "done"}}}
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": "end_turn"}}


def run(tools, name, arguments, middleware=None):
    model = Scripted(name, arguments)
    agent = Agent(model=model, tools=tools, callback_handler=None)
    if middleware is not None:
        agent.add_middleware(ExecuteToolStage, middleware)
    assert str(agent("go")).strip() == "done"
    return " ".join(model.answers)


def calendar(ran):
    @tool
    def read_day(user: str, day: str) -> str:
        """Read one day of a calendar."""
        ran.append(f"{user}/{day}")
        return f"free on {day}"

    return read_day


def payer(paid):
    @tool
    def pay(invoice: str, total: int) -> str:
        """Pay an invoice."""
        paid.append(total)
        return "paid"

    return pay


# identity -----------------------------------------------------------------


def test_signed_call_is_accepted_and_a_tampered_one_refused():
    agent = party()
    ran, seen = [], []
    tools = sign_tools([calendar(ran)], signer=agent, target="calendar", on_signed=seen.append)
    answers = run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"] and "free on mon" in answers
    intent = seen[0]["credentialSubject"]["intent"]
    assert intent["action"] == "read_day" and intent["target"] == "calendar"
    assert intent["resource"] == call_resource({"user": "alice", "day": "mon"})
    assert check(trusting(agent, "calendar"), seen[0], "calendar").allowed
    assert not check(trusting(agent, "calendar"), tampered(seen[0]), "calendar").allowed


def test_a_plain_function_and_a_direct_tool_call_are_signed():
    agent = party()
    seen = []

    def lookup(city: str) -> str:
        """Look a city up."""
        return city.upper()

    [signed] = sign_tools([lookup], signer=agent, on_signed=seen.append)
    strands_agent = Agent(model=Scripted("lookup", {}), tools=[signed], callback_handler=None)
    result = strands_agent.tool.lookup(city="paris")
    assert result["status"] == "success" and seen
    assert seen[0]["credentialSubject"]["intent"]["resource"] == call_resource({"city": "paris"})


# delegation ---------------------------------------------------------------


def test_helper_under_a_grant_chain_is_accepted():
    root, agent, helper = party(), party(), party()
    ran, seen = [], []
    tools = sign_tools(
        [calendar(ran)],
        signer=helper,
        parent_credential=helper_chain(root, agent, helper),
        resource="calendar:alice/{day}",
        on_signed=seen.append,
    )
    run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"]
    assert check(rooted_at(root, "calendar"), seen[0], "calendar").allowed


# attenuation --------------------------------------------------------------


def test_a_call_outside_the_grant_is_refused_to_the_model():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    answers = run(tools, "read_day", {"user": "bob", "day": "mon"})
    assert ran == [] and REFUSED in answers and '"status": "error"' in answers


def test_a_call_over_the_amount_is_refused():
    root, agent = party(), party()
    paid = []
    tools = sign_tools(
        [payer(paid)],
        signer=agent,
        parent_credential=spend_grant(root, agent, cap=100),
        resource="invoices/{invoice}",
        amount="total",
    )
    assert REFUSED not in run(tools, "pay", {"invoice": "1", "total": 60})
    answers = run(tools, "pay", {"invoice": "2", "total": 101})
    assert paid == [60] and REFUSED in answers


def test_an_expired_grant_is_refused():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=expired_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    answers = run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == [] and "expired" in answers


def test_no_identity_means_the_tool_does_not_run(monkeypatch):
    monkeypatch.setattr("vouch.autosign.resolve_signer", lambda signer=None: None)
    ran = []
    answers = run(sign_tools([calendar(ran)]), "read_day", {"user": "a", "day": "b"})
    assert ran == [] and "no identity" in answers


def test_on_refused_raise_stops_the_tool():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
        on_refused="raise",
    )
    answers = run(tools, "read_day", {"user": "bob", "day": "mon"})
    # Strands turns an exception from a tool into an error result.
    assert ran == [] and "was not run" in answers


# middleware ---------------------------------------------------------------


def test_middleware_signs_every_call_and_refuses_outside_the_grant():
    root, agent = party(), party()
    ran, seen = [], []
    middleware = signing_middleware(
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
        on_signed=seen.append,
    )
    run([calendar(ran)], "read_day", {"user": "alice", "day": "mon"}, middleware)
    assert ran == ["alice/mon"]
    assert check(rooted_at(root, "calendar"), seen[0], "calendar").allowed
    answers = run([calendar(ran)], "read_day", {"user": "bob", "day": "mon"}, middleware)
    assert ran == ["alice/mon"] and REFUSED in answers


def test_bad_arguments_are_refused_up_front():
    with pytest.raises(TypeError):
        sign_tools(["tools/read_day.py"])
    with pytest.raises(ValueError, match="on_refused"):
        sign_tools([], on_refused="ignore")
    assert SigningRefusedError
