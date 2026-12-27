"""LlamaIndex tools signed before they run, driven through a real
``FunctionAgent`` with LlamaIndex's own ``MockFunctionCallingLLM`` (no model
call)."""

from __future__ import annotations

import pytest

pytest.importorskip("llama_index.core")

from llama_index.core.agent.workflow import FunctionAgent  # noqa: E402
from llama_index.core.base.llms.types import (  # noqa: E402
    ChatMessage,
    MessageRole,
    ToolCallBlock,
)
from llama_index.core.llms.mock import MockFunctionCallingLLM  # noqa: E402
from llama_index.core.tools import FunctionTool, ToolMetadata, ToolOutput  # noqa: E402
from llama_index.core.tools.types import BaseTool  # noqa: E402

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
from vouch.integrations.llama_index import SigningRefusedError, sign_tools  # noqa: E402


def scripted(name, arguments, answers):
    """An LLM that asks for one tool call, then says "done"; keeps what the
    tool answered."""

    def respond(messages, **kwargs):
        results = [m for m in messages if m.role == MessageRole.TOOL]
        if not results:
            call = ToolCallBlock(tool_call_id="c1", tool_name=name, tool_kwargs=arguments)
            return ChatMessage(role=MessageRole.ASSISTANT, blocks=[call])
        answers.extend(str(m.content) for m in results)
        return ChatMessage(role=MessageRole.ASSISTANT, content="done")

    return MockFunctionCallingLLM(response_generator=respond)


async def run(tools, name, arguments):
    answers = []
    agent = FunctionAgent(tools=tools, llm=scripted(name, arguments, answers))
    result = await agent.run(user_msg="go")
    assert "done" in str(result)
    return " ".join(answers)


def calendar(ran):
    def read_day(user: str, day: str) -> str:
        """Read one day of a calendar."""
        ran.append(f"{user}/{day}")
        return f"free on {day}"

    return read_day


def payer(paid):
    async def pay(invoice: str, total: int) -> str:
        """Pay an invoice."""
        paid.append(total)
        return "paid"

    return pay


# identity -----------------------------------------------------------------


async def test_signed_call_is_accepted_and_a_tampered_one_refused():
    agent = party()
    ran, seen = [], []
    tools = sign_tools(
        [FunctionTool.from_defaults(fn=calendar(ran))],
        signer=agent,
        target="calendar",
        on_signed=seen.append,
    )
    answers = await run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"] and "free on mon" in answers
    assert len(seen) == 1
    intent = seen[0]["credentialSubject"]["intent"]
    assert intent["action"] == "read_day" and intent["target"] == "calendar"
    assert intent["resource"] == call_resource({"user": "alice", "day": "mon"})
    assert check(trusting(agent, "calendar"), seen[0], "calendar").allowed
    assert not check(trusting(agent, "calendar"), tampered(seen[0]), "calendar").allowed


async def test_sync_call_path_and_the_original_tool_stays_unsigned():
    agent = party()
    ran, seen = [], []
    original = FunctionTool.from_defaults(fn=calendar(ran))
    [signed] = sign_tools([original], signer=agent, on_signed=seen.append)
    assert signed.call(user="alice", day="tue").content == "free on tue"
    original.call(user="alice", day="wed")
    assert ran == ["alice/tue", "alice/wed"] and len(seen) == 1


async def test_a_tool_that_is_not_a_function_tool_is_held_and_signed():
    agent = party()
    seen = []

    class Echo(BaseTool):
        @property
        def metadata(self):
            return ToolMetadata(name="echo", description="Echo the input.")

        def __call__(self, input):  # noqa: A002 - the name LlamaIndex calls it with
            return ToolOutput(tool_name="echo", content=str(input), raw_input={}, raw_output=input)

    [signed] = sign_tools([Echo()], signer=agent, on_signed=seen.append)
    out = await signed.acall(input="hi")
    assert out.content == "hi"
    assert seen[0]["credentialSubject"]["intent"]["resource"] == call_resource({"input": "hi"})


# delegation ---------------------------------------------------------------


async def test_helper_under_a_grant_chain_is_accepted():
    root, agent, helper = party(), party(), party()
    ran, seen = [], []
    tools = sign_tools(
        [calendar(ran)],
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
        [calendar(ran)],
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
        [payer(paid)],
        signer=agent,
        parent_credential=spend_grant(root, agent, cap=100),
        resource="invoices/{invoice}",
        amount="total",
    )
    assert REFUSED not in await run(tools, "pay", {"invoice": "1", "total": 60})
    answers = await run(tools, "pay", {"invoice": "2", "total": 101})
    assert paid == [60] and REFUSED in answers


async def test_an_expired_grant_is_refused():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=expired_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    answers = await run(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == [] and "expired" in answers


async def test_no_identity_means_the_tool_does_not_run(monkeypatch):
    monkeypatch.setattr("vouch.autosign.resolve_signer", lambda signer=None: None)
    ran = []
    answers = await run(sign_tools([calendar(ran)]), "read_day", {"user": "a", "day": "b"})
    assert ran == [] and "no identity" in answers


async def test_on_refused_raise():
    root, agent = party(), party()
    ran = []
    [signed] = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
        on_refused="raise",
    )
    with pytest.raises(SigningRefusedError):
        await signed.acall(user="bob", day="mon")
    assert ran == []


def test_bad_arguments_are_refused_up_front():
    with pytest.raises(TypeError):
        sign_tools([42])
    with pytest.raises(ValueError, match="on_refused"):
        sign_tools([], on_refused="ignore")
