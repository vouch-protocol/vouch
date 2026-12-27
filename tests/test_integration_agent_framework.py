"""Microsoft Agent Framework tools signed before they run, driven through a
real ``Agent`` run with a scripted chat client (no model call)."""

from __future__ import annotations

import json

import pytest

pytest.importorskip("agent_framework")

from agent_framework import (  # noqa: E402
    Agent,
    BaseChatClient,
    ChatResponse,
    Content,
    FunctionInvocationLayer,
    Message,
    tool,
)

from _wrapper_beats import (  # noqa: E402
    REFUSED,
    check,
    expired_grant,
    helper_chain,
    party,
    rooted_at,
    spend_grant,
    calendar_grant,
    tampered,
    trusting,
)
from vouch.guard import call_resource  # noqa: E402
from vouch.integrations.agent_framework import (  # noqa: E402
    SigningRefusedError,
    sign_tools,
    signing_middleware,
)


class ScriptedClient(FunctionInvocationLayer, BaseChatClient):
    """Asks for one tool call, then answers "done". Records what the tool
    answered."""

    def __init__(self, name, arguments, **kwargs):
        super().__init__(**kwargs)
        self.name, self.arguments, self.turn, self.tool_answers = name, arguments, 0, []

    def _inner_get_response(self, *, messages, stream, options, **kwargs):
        async def respond():
            self.turn += 1
            if self.turn == 1:
                call = Content.from_function_call(
                    call_id="c1", name=self.name, arguments=self.arguments
                )
                return ChatResponse(messages=[Message(role="assistant", contents=[call])])
            for m in messages:
                if m.role == "tool":
                    self.tool_answers.append(json.dumps(m.to_dict(), default=str))
            return ChatResponse(messages=[Message(role="assistant", contents=["done"])])

        return respond()


async def run(tools, name, arguments, middleware=None):
    client = ScriptedClient(name, arguments)
    agent = Agent(client=client, tools=tools, middleware=middleware)
    result = await agent.run("go")
    assert result.text == "done"
    return " ".join(client.tool_answers)


def calendar_tool(ran):
    @tool
    def read_day(user: str, day: str) -> str:
        """Read one day of a calendar."""
        ran.append(f"{user}/{day}")
        return f"free on {day}"

    return read_day


def pay_tool(paid):
    @tool
    def pay(invoice: str, total: int) -> str:
        """Pay an invoice."""
        paid.append(total)
        return "paid"

    return pay


# identity -----------------------------------------------------------------


async def test_signed_call_is_accepted_and_a_tampered_one_refused():
    agent = party()
    ran, seen = [], []
    tools = sign_tools([calendar_tool(ran)], signer=agent, target="calendar", on_signed=seen.append)
    answers = await run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"] and "free on mon" in answers
    intent = seen[0]["credentialSubject"]["intent"]
    assert intent["action"] == "read_day" and intent["target"] == "calendar"
    assert intent["resource"] == call_resource({"user": "alice", "day": "mon"})
    assert check(trusting(agent, "calendar"), seen[0], "calendar").allowed
    assert not check(trusting(agent, "calendar"), tampered(seen[0]), "calendar").allowed


async def test_the_original_tool_is_left_unsigned_and_a_plain_function_works():
    agent = party()
    ran, seen = [], []
    original = calendar_tool(ran)
    sign_tools([original], signer=agent)
    assert not getattr(original.func, "__vouch_signed__", False)

    def lookup(city: str) -> str:
        """Look a city up."""
        return city.upper()

    [signed] = sign_tools([lookup], signer=agent, on_signed=seen.append)
    answers = await run([signed], "lookup", {"city": "paris"})
    assert "PARIS" in answers and seen


# delegation ---------------------------------------------------------------


async def test_helper_under_a_grant_chain_is_accepted():
    root, agent, helper = party(), party(), party()
    ran, seen = [], []
    tools = sign_tools(
        [calendar_tool(ran)],
        signer=helper,
        parent_credential=helper_chain(root, agent, helper),
        resource="calendar:alice/{day}",
        on_signed=seen.append,
    )
    await run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"]
    assert check(rooted_at(root, "calendar"), seen[0], "calendar").allowed


# attenuation --------------------------------------------------------------


async def test_a_call_outside_the_grant_is_refused_to_the_model():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar_tool(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    answers = await run(tools, "read_day", {"user": "bob", "day": "mon"})
    assert ran == [] and REFUSED in answers


async def test_a_call_over_the_amount_is_refused():
    root, agent = party(), party()
    paid = []
    tools = sign_tools(
        [pay_tool(paid)],
        signer=agent,
        parent_credential=spend_grant(root, agent, cap=100),
        resource="invoices/{invoice}",
        amount="total",
    )
    assert REFUSED not in await run(tools, "pay", {"invoice": "1", "total": 60})
    answers = await run(tools, "pay", {"invoice": "2", "total": 101})
    assert paid == [60] and REFUSED in answers


async def test_a_capped_grant_without_an_amount_is_refused():
    root, agent = party(), party()
    paid = []
    tools = sign_tools(
        [pay_tool(paid)],
        signer=agent,
        parent_credential=spend_grant(root, agent),
        resource="invoices/{invoice}",
    )
    answers = await run(tools, "pay", {"invoice": "1", "total": 1})
    assert paid == [] and "maxSpend" in answers


async def test_an_expired_grant_is_refused():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar_tool(ran)],
        signer=agent,
        parent_credential=expired_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    answers = await run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == [] and REFUSED in answers


async def test_no_identity_means_the_tool_does_not_run(monkeypatch):
    monkeypatch.setattr("vouch.autosign.resolve_signer", lambda signer=None: None)
    ran = []
    answers = await run(sign_tools([calendar_tool(ran)]), "read_day", {"user": "a", "day": "b"})
    assert ran == [] and "no identity" in answers


async def test_on_refused_raise():
    root, agent = party(), party()
    ran = []
    [signed] = sign_tools(
        [calendar_tool(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
        on_refused="raise",
    )
    with pytest.raises(SigningRefusedError):
        await signed.invoke(arguments={"user": "bob", "day": "mon"})
    assert ran == []


# middleware ---------------------------------------------------------------


async def test_middleware_signs_every_call_and_refuses_outside_the_grant():
    root, agent = party(), party()
    ran, seen = [], []
    middleware = signing_middleware(
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
        on_signed=seen.append,
    )
    await run([calendar_tool(ran)], "read_day", {"user": "alice", "day": "mon"}, [middleware])
    assert ran == ["alice/mon"]
    assert check(rooted_at(root, "calendar"), seen[0], "calendar").allowed
    answers = await run(
        [calendar_tool(ran)], "read_day", {"user": "bob", "day": "mon"}, [middleware]
    )
    assert ran == ["alice/mon"] and REFUSED in answers


def test_bad_arguments_are_refused_up_front():
    with pytest.raises(TypeError):
        sign_tools([42])
    with pytest.raises(ValueError, match="on_refused"):
        sign_tools([], on_refused="ignore")
