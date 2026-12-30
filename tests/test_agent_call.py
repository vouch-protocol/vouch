"""``agent_id.call(session, tool, ...)``: one line signs a call and sends it.

What is signed is what the guarded server publishes for the tool, and nothing
else. A server that publishes nothing, or something unclear, gets nothing:
no credential and no call. The target is the caller's or the grant's, never
the server's. Each call, and each round of one, gets a credential of its own.

These end-to-end tests run on whichever line of the MCP SDK is installed
(1.x or 2.x). The refusals are tested against a stand-in session in
test_agent_call_refusals.py, which needs no MCP SDK.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List

import pytest

pytest.importorskip("mcp")

import mcp.types as types  # noqa: E402
from _mcp_kit import V2, Context, SdkServer, connect, is_error  # noqa: E402

from vouch import AgentIdentity  # noqa: E402
from vouch.exceptions import CallNotSent  # noqa: E402
from vouch.guard import Guard  # noqa: E402
from vouch.guard.mcp import FastMCP, guard_server  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402
from vouch.policy import Policy  # noqa: E402
from vouch.replay import MemoryReplayStore  # noqa: E402

TARGET = "crm"
META = "com.vouch-protocol/credential"
INTENT = "com.vouch-protocol/intent"

only_v2 = pytest.mark.skipif(not V2, reason="calls that ask for more input need mcp 2.x")


@pytest.fixture(autouse=True)
def _no_grant(monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


def new_agent() -> AgentIdentity:
    return AgentIdentity.from_keypair(generate_identity(), allow_key_export=False)


def guard_for(trust: Dict[str, Any], resource: str = "**") -> Guard:
    document = {
        "version": 1,
        "target": TARGET,
        "trust": trust,
        "checks": {"revocation": False},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": resource}]}],
    }
    return Guard(Policy.from_dict(document, env={}), replay_store=MemoryReplayStore())


def crm_server(trust: Dict[str, Any]):
    """A guarded server with a tool of each kind, and what ran."""
    server = FastMCP(TARGET, guard=guard_for(trust))
    ran: List[Any] = []

    @server.tool()
    def read_customer(id: int, fields: str = "name") -> str:  # noqa: A002
        ran.append(("read_customer", id, fields))
        return f"customer {id}"

    @server.tool(resource="customers/{id}")
    def update_customer(id: int, note: str) -> str:  # noqa: A002
        ran.append(("update_customer", id, note))
        return f"updated {id}"

    @server.tool(resource="pay/{to}", amount="amount")
    def pay(to: str, amount: float) -> str:
        ran.append(("pay", to, amount))
        return f"paid {to}"

    return server, ran


def text(result: Any) -> str:
    return result.content[0].text if result.content else ""


def refusal(result: Any) -> Dict[str, Any]:
    body = text(result)
    return json.loads(body[body.find("{") :])


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


# -- end to end, on the installed MCP ----------------------------------------------


def test_a_default_tool_is_signed_for_all_its_arguments_and_runs():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})

    async def go():
        async with connect(server) as session:
            return await agent_id.call(session, "read_customer", id=1, target=TARGET)

    result = run(go())
    assert not is_error(result) and text(result) == "customer 1"
    assert ran == [("read_customer", 1, "name")]


def test_a_template_tool_is_signed_for_its_filled_template_and_runs():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})

    async def go():
        async with connect(server) as session:
            by_name = await agent_id.call(
                session, "update_customer", id=7, note="called", target=TARGET
            )
            by_dict = await agent_id.call(
                session, "update_customer", {"id": 8, "note": "x"}, target=TARGET
            )
            return by_name, by_dict

    by_name, by_dict = run(go())
    assert text(by_name) == "updated 7" and text(by_dict) == "updated 8"
    assert ran == [("update_customer", 7, "called"), ("update_customer", 8, "x")]


def test_a_tool_that_spends_is_signed_with_its_amount():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})

    async def go():
        async with connect(server) as session:
            return await agent_id.call(session, "pay", to="acme", amount=12.5, target=TARGET)

    assert text(run(go())) == "paid acme"
    assert ran == [("pay", "acme", 12.5)]


def test_a_shared_permission_works_without_naming_the_target():
    """The lesson: a boss shares a smaller permission with a helper, who calls
    the server with it. The target comes from the grant."""
    boss = new_agent()
    helper = new_agent()
    server, ran = crm_server({"roots": [boss.did]})
    grant = boss.delegate(
        action="update_customer", target=TARGET, resource="customers", to=helper.did
    )

    async def go():
        async with connect(server) as session:
            inside = await helper.call(
                session, "update_customer", id=3, note="hi", parent_credential=grant
            )
            with pytest.raises(CallNotSent, match="cannot be signed under the grant"):
                await helper.call(session, "read_customer", id=3, parent_credential=grant)
            return inside

    assert text(run(go())) == "updated 3"
    assert ran == [("update_customer", 3, "hi")]


def test_a_credential_cannot_be_used_twice():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})
    used: List[Any] = []

    async def go():
        async with connect(server) as session:
            spy = _Spy(session, used)
            await agent_id.call(spy, "read_customer", id=1, target=TARGET)
            again = await session.call_tool("read_customer", {"id": 1}, meta=used[0][2])
            return again

    again = run(go())
    assert is_error(again) and refusal(again)["reason"] == "credential already used"
    assert ran == [("read_customer", 1, "name")]


def test_each_call_gets_its_own_short_lived_credential():
    agent_id = new_agent()
    server, ran = crm_server({"issuers": [agent_id.did]})
    used: List[Any] = []

    async def go():
        async with connect(server) as session:
            spy = _Spy(session, used)
            for _ in range(3):
                await agent_id.call(spy, "read_customer", id=1, target=TARGET)

    run(go())
    credentials = [meta[META] for _, _, meta in used]
    assert len({c["id"] for c in credentials}) == 3
    assert len(ran) == 3
    from datetime import datetime

    for c in credentials:
        start = datetime.fromisoformat(c["validFrom"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(c["validUntil"].replace("Z", "+00:00"))
        assert 0 < (end - start).total_seconds() <= 60


def test_an_unguarded_server_gets_nothing():
    """A plain MCP server publishes nothing about signing: the call is not sent."""
    agent_id = new_agent()
    server = SdkServer("plain")
    ran: List[str] = []

    @server.tool()
    def read_customer(id: int) -> str:  # noqa: A002
        ran.append("read")
        return "customer"

    async def go():
        async with connect(server) as session:
            with pytest.raises(CallNotSent, match="publishes nothing about what to sign"):
                await agent_id.call(session, "read_customer", id=1, target=TARGET)

    run(go())
    assert ran == []


def test_a_guarded_server_publishes_what_to_sign_for_every_guarded_tool():
    agent_id = new_agent()
    server, _ = crm_server({"issuers": [agent_id.did]})

    @server.tool(resource=lambda args: f"x/{args['id']}")
    def by_function(id: int) -> str:  # noqa: A002
        return "x"

    @server.tool(resource="pay/{to}", amount=lambda args: args["cents"] / 100)
    def pay_cents(to: str, cents: int) -> str:
        return "paid"

    @server.tool(amount=lambda args: args["cents"] / 100)
    def tip(cents: int) -> str:
        return "tipped"

    @server.tool(unprotected=True)
    def health() -> str:
        return "ok"

    async def go():
        async with connect(server) as session:
            listed = await session.list_tools()
            return {t.name: (getattr(t, "meta", None) or {}).get(INTENT) for t in listed.tools}

    said = run(go())
    assert said["read_customer"] == {"arguments": "all"}
    assert said["update_customer"] == {"resource": "customers/{id}"}
    assert said["pay"] == {"resource": "pay/{to}", "amount": "amount"}
    assert said["by_function"] is None  # only the server knows a function
    # A function for what a call spends: half of what to sign would be wrong.
    assert said["pay_cents"] is None
    assert said["tip"] is None
    assert said["health"] is None  # unprotected


@pytest.mark.parametrize(
    "settings",
    [
        {"resource": lambda args: f"pay/{args['to']}"},
        {"resource": "pay/{to}", "amount": lambda args: args["cents"] / 100},
        {"amount": lambda args: args["cents"] / 100},
    ],
    ids=["resource", "amount", "amount with all the arguments"],
)
def test_a_tool_that_works_out_what_to_sign_with_a_function_gets_no_call(settings):
    agent_id = new_agent()
    server = FastMCP(TARGET, guard=guard_for({"issuers": [agent_id.did]}))
    ran: List[Any] = []

    @server.tool(**settings)
    def pay(to: str, cents: int) -> str:
        ran.append(to)
        return "paid"

    async def go():
        async with connect(server) as session:
            with pytest.raises(CallNotSent, match="publishes nothing about what to sign"):
                await agent_id.call(session, "pay", to="acme", cents=500, target=TARGET)

    run(go())
    assert ran == []


def test_guard_server_publishes_what_to_sign_too():
    agent_id = new_agent()
    server = SdkServer(TARGET)
    ran: List[int] = []

    @server.tool()
    def read_customer(id: int) -> str:  # noqa: A002
        ran.append(id)
        return f"customer {id}"

    guard_server(server, guard=guard_for({"issuers": [agent_id.did]}))

    async def go():
        async with connect(server) as session:
            return await agent_id.call(session, "read_customer", id=4, target=TARGET)

    assert text(run(go())) == "customer 4"
    assert ran == [4]


# -- MCP 2.x: a call that asks for more input ----------------------------------------


@only_v2
@pytest.mark.parametrize("through", ["Client", "ClientSession"])
def test_each_round_is_signed_afresh(through):
    agent_id = new_agent()
    server = FastMCP(TARGET, guard=guard_for({"issuers": [agent_id.did]}))
    ran: List[Any] = []

    @server.tool()
    def delete_file(path: str, ctx: Context) -> "str | types.InputRequiredResult":
        if "ok" not in (ctx.input_responses or {}):
            ran.append(("asked", path))
            ask = types.ElicitRequestFormParams(
                message=f"Delete {path}?", requested_schema={"type": "object", "properties": {}}
            )
            return types.InputRequiredResult(
                input_requests={"ok": types.ElicitRequest(params=ask)}, request_state="round-1"
            )
        ran.append(("deleted", path))
        return f"deleted {path}"

    async def yes(context, params):
        return types.ElicitResult(action="accept", content={})

    used: List[Any] = []

    async def go():
        async with connect(server, elicitation_callback=yes) as client:
            if through == "ClientSession":
                await client.list_tools()
            target = client if through == "Client" else client.session
            return await agent_id.call(_Spy(target, used), "delete_file", path="a", target=TARGET)

    result = run(go())
    assert not is_error(result) and text(result) == "deleted a"
    assert ran == [("asked", "a"), ("deleted", "a")]
    ids = [meta[META]["id"] for _, _, meta in used]
    assert len(ids) == 2 and ids[0] != ids[1]


# -- a session that notes what it sends --------------------------------------------


class _Spy:
    """A session that passes everything on to ``session`` and notes each
    ``call_tool`` as ``(name, arguments, meta)``. Its ``call_tool`` takes what
    the session's own takes, so call() reads the same MCP line from it."""

    def __init__(self, session: Any, notes: List[Any]) -> None:
        import inspect

        self._session = session
        inner = getattr(session, "session", None)
        if inner is not None and callable(getattr(inner, "call_tool", None)):
            self.session = _Spy(inner, notes)  # an MCP 2.x Client: calls go on its session
            return

        async def call_tool(name: str, arguments: Any = None, *args: Any, **kwargs: Any) -> Any:
            notes.append((name, arguments, kwargs.get("meta")))
            return await session.call_tool(name, arguments, *args, **kwargs)

        call_tool.__signature__ = inspect.signature(session.call_tool)  # type: ignore[attr-defined]
        self.call_tool = call_tool

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)


# -- MCP 2.x: how many rounds one call may take ------------------------------------


def _rounds_server(answers: List[str]):
    """A low-level server with one tool, ``t``, that answers each call with the
    next of ``answers``: "ask" (a question, answered by the client), "wait"
    (only a request state, nothing to answer) or "done". It notes the
    credential of every call it gets."""
    from mcp.server.lowlevel import Server

    got: List[Any] = []

    async def list_tools(ctx, params):
        tool = types.Tool(
            name="t",
            input_schema={"type": "object", "properties": {"x": {"type": "string"}}},
            _meta={INTENT: {"arguments": "all"}},
        )
        return types.ListToolsResult(tools=[tool])

    async def call_tool(ctx, params):
        meta = params.meta
        said = meta.model_dump(by_alias=True) if hasattr(meta, "model_dump") else dict(meta or {})
        got.append(said.get(META))
        step = answers[min(len(got), len(answers)) - 1]
        if step == "ask":
            ask = types.ElicitRequestFormParams(
                message="Go on?", requested_schema={"type": "object", "properties": {}}
            )
            return types.InputRequiredResult(
                input_requests={f"q{len(got)}": types.ElicitRequest(params=ask)},
                request_state=f"s{len(got)}",
            )
        if step == "wait":
            return types.InputRequiredResult(request_state=f"s{len(got)}")
        return types.CallToolResult(content=[types.TextContent(type="text", text="done")])

    return Server(TARGET, on_list_tools=list_tools, on_call_tool=call_tool), got


def _rounds_call(answers: List[str], max_rounds: Any = None):
    agent_id = new_agent()
    server, got = _rounds_server(answers)

    async def yes(context, params):
        return types.ElicitResult(action="accept", content={})

    async def go():
        async with connect(server, elicitation_callback=yes) as client:
            if max_rounds is not None:
                client.input_required_max_rounds = max_rounds
            try:
                return await agent_id.call(client, "t", x="1", target=TARGET)
            except CallNotSent as e:  # caught here: past the client it is in a group
                return e

    return go, got


@only_v2
@pytest.mark.parametrize(
    "answers, rounds",
    [
        (["done"], 1),
        (["wait", "done"], 2),
        (["ask", "done"], 2),
        (["ask", "ask", "done"], 3),
        (["ask", "wait", "done"], 3),
        (["wait", "ask", "done"], 3),
    ],
)
def test_a_call_takes_the_rounds_it_needs(answers, rounds):
    go, got = _rounds_call(answers)
    result = run(go())
    assert not is_error(result) and text(result) == "done"
    assert len(got) == rounds
    assert len({credential["id"] for credential in got}) == rounds


@only_v2
@pytest.mark.parametrize(
    "answers, sent",
    [
        # Only a request state, again and again: one retry, then no more.
        (["wait"], 2),
        (["wait", "wait", "done"], 2),
        (["ask", "wait", "wait", "done"], 3),
        # Questions every time: three rounds in all, then no more.
        (["ask"], 3),
        (["ask", "ask", "ask", "done"], 3),
    ],
)
def test_a_server_cannot_make_one_call_collect_many_credentials(answers, sent):
    go, got = _rounds_call(answers)
    refused = run(go())
    assert isinstance(refused, CallNotSent)
    assert str(refused).startswith("the next round of t was not sent: the server asked for more")
    assert "more rounds than one call may take" in str(refused)
    assert len(got) == sent
    assert all(credential is not None for credential in got)


@only_v2
def test_the_round_limit_holds_whatever_the_client_allows():
    go, got = _rounds_call(["ask"], max_rounds=50)
    refused = run(go())
    assert isinstance(refused, CallNotSent) and "more rounds than one call may take" in str(refused)
    assert len(got) == 3


@only_v2
def test_without_the_sdks_round_driver_nothing_is_sent(monkeypatch):
    """call() needs the SDK's own driver to sign each round. Without it, it
    says so before it sends anything, so no call is left half done."""
    import sys

    go, got = _rounds_call(["wait", "done"])
    monkeypatch.setitem(sys.modules, "mcp.client._input_required", None)
    refused = run(go())
    assert isinstance(refused, CallNotSent)
    assert str(refused).startswith("t was not sent: ")
    assert got == []
