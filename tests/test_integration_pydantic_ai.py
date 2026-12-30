"""Pydantic AI tools signed before they run, driven through a real ``Agent``
run with Pydantic AI's own ``FunctionModel`` (no model call)."""

from __future__ import annotations

import pytest

pytest.importorskip("pydantic_ai")

from pydantic_ai import Agent, RunContext  # noqa: E402
from pydantic_ai.messages import (  # noqa: E402
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
)
from pydantic_ai.models.function import AgentInfo, FunctionModel  # noqa: E402
from pydantic_ai.toolsets import FunctionToolset  # noqa: E402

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
from vouch.integrations.pydantic_ai import (  # noqa: E402
    SigningRefusedError,
    sign_tools,
    sign_toolset,
)


def scripted(name, arguments, answers):
    """A model that asks for one tool call, then says "done", keeping what
    the tool answered."""

    def respond(messages, info: AgentInfo) -> ModelResponse:
        returns = [
            part
            for m in messages
            for part in getattr(m, "parts", [])
            if isinstance(part, ToolReturnPart)
        ]
        if not returns:
            return ModelResponse(parts=[ToolCallPart(name, arguments, tool_call_id="c1")])
        answers.extend(str(p.content) for p in returns)
        return ModelResponse(parts=[TextPart("done")])

    return FunctionModel(respond)


async def run(toolset, name, arguments):
    answers = []
    agent = Agent(scripted(name, arguments, answers), toolsets=[toolset])
    result = await agent.run("go")
    assert result.output == "done"
    return " ".join(answers)


def calendar(ran):
    def read_day(user: str, day: str) -> str:
        """Read one day of a calendar."""
        ran.append(f"{user}/{day}")
        return f"free on {day}"

    return read_day


def payer(paid):
    def pay(invoice: str, total: int) -> str:
        """Pay an invoice."""
        paid.append(total)
        return "paid"

    return pay


# identity -----------------------------------------------------------------


async def test_signed_call_is_accepted_and_a_tampered_one_refused():
    agent = party()
    ran, seen = [], []
    toolset = sign_tools([calendar(ran)], signer=agent, target="calendar", on_signed=seen.append)
    answers = await run(toolset, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"] and "free on mon" in answers
    intent = seen[0]["credentialSubject"]["intent"]
    assert intent["action"] == "read_day" and intent["target"] == "calendar"
    assert intent["resource"] == call_resource({"user": "alice", "day": "mon"})
    assert check(trusting(agent, "calendar"), seen[0], "calendar").allowed
    assert not check(trusting(agent, "calendar"), tampered(seen[0]), "calendar").allowed


async def test_a_tool_that_takes_the_run_context_signs_only_the_model_arguments():
    agent = party()
    seen = []
    toolset = FunctionToolset()

    @toolset.tool
    def whoami(ctx: RunContext[None], city: str) -> str:
        """Say where."""
        return city.upper()

    answers = await run(
        sign_toolset(toolset, signer=agent, on_signed=seen.append), "whoami", {"city": "paris"}
    )
    assert "PARIS" in answers
    assert seen[0]["credentialSubject"]["intent"]["resource"] == call_resource({"city": "paris"})


# delegation ---------------------------------------------------------------


async def test_helper_under_a_grant_chain_is_accepted():
    root, agent, helper = party(), party(), party()
    ran, seen = [], []
    toolset = sign_tools(
        [calendar(ran)],
        signer=helper,
        parent_credential=helper_chain(root, agent, helper),
        resource="calendar:alice/{day}",
        on_signed=seen.append,
    )
    await run(toolset, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"]
    assert check(rooted_at(root, "calendar"), seen[0], "calendar").allowed


# attenuation --------------------------------------------------------------


async def test_a_call_outside_the_grant_is_refused_to_the_model():
    root, agent = party(), party()
    ran = []
    toolset = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    answers = await run(toolset, "read_day", {"user": "bob", "day": "mon"})
    assert ran == [] and REFUSED in answers


async def test_a_call_over_the_amount_is_refused():
    root, agent = party(), party()
    paid = []
    toolset = sign_tools(
        [payer(paid)],
        signer=agent,
        parent_credential=spend_grant(root, agent, cap=100),
        resource="invoices/{invoice}",
        amount="total",
    )
    assert REFUSED not in await run(toolset, "pay", {"invoice": "1", "total": 60})
    answers = await run(toolset, "pay", {"invoice": "2", "total": 101})
    assert paid == [60] and REFUSED in answers


async def test_an_expired_grant_is_refused():
    root, agent = party(), party()
    ran = []
    toolset = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=expired_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    answers = await run(toolset, "read_day", {"user": "alice", "day": "mon"})
    assert ran == [] and "expired" in answers


async def test_no_identity_means_the_tool_does_not_run(monkeypatch):
    monkeypatch.setattr("vouch.autosign.resolve_signer", lambda signer=None: None)
    ran = []
    answers = await run(sign_tools([calendar(ran)]), "read_day", {"user": "a", "day": "b"})
    assert ran == [] and "no identity" in answers


async def test_on_refused_raise():
    root, agent = party(), party()
    ran = []
    toolset = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
        on_refused="raise",
    )
    with pytest.raises(SigningRefusedError):
        await run(toolset, "read_day", {"user": "bob", "day": "mon"})
    assert ran == []


def test_bad_arguments_are_refused_up_front():
    with pytest.raises(TypeError):
        sign_toolset([len])
    with pytest.raises(ValueError, match="on_refused"):
        sign_tools([], on_refused="ignore")
