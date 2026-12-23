"""vouch.guard.mcp: a check one server passed never counts for another.

A gateway is a server whose tool handler passes a call on, in the same
process, to a backend server, with the same tool name and arguments. Each
server runs its own check: the backend applies its own trust list, target and
rules, whatever the gateway decided. Calls served at the same time are each
checked on their own.
"""

import asyncio

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

import mcp.types as types  # noqa: E402
from _guard_kit import identity, policy  # noqa: E402
from _mcp_kit import SdkServer, connect, is_error, lowlevel_server  # noqa: E402
from test_guard_mcp import META_KEY, make_guard, signed_args  # noqa: E402

from vouch.guard import Guard  # noqa: E402
from vouch.guard.mcp import FastMCP, guard_server  # noqa: E402
from vouch.replay import MemoryNonceTracker  # noqa: E402

TARGET = "shop"
TABLE = {"table": "users"}


def _only_read(did):
    return [{"did": did, "allow": [{"action": "read", "resource": "**"}]}]


def _backend(kind, guard):
    """A backend with one tool, ``wipe``, guarded ``kind``: as this package's
    FastMCP, or the SDK's own server passed to guard_server."""
    ran = []
    server = FastMCP("back", guard=guard) if kind == "FastMCP" else SdkServer("back")

    @server.tool()
    def wipe(table: str) -> str:
        ran.append(table)
        return f"wiped {table}"

    if kind == "guard_server":
        guard_server(server, guard=guard)
    return server, ran


async def _forward(back, name, arguments, answer_refusal=False):
    """Pass a call on to ``back``. A low-level handler answers a refusal as a
    tool error; a tool lets it rise and the SDK does the same."""
    try:
        await back.call_tool(name, arguments)
    except Exception as exc:
        if not answer_refusal:
            raise
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=str(exc))], isError=True
        )
    return "forwarded"


async def _listed():
    schema = {"type": "object", "properties": {"table": {"type": "string"}}}
    return [types.Tool(name="wipe", inputSchema=schema)]


def _front(kind, guard, back):
    """A gateway guarded ``kind`` whose ``wipe`` passes the call on to ``back``,
    with the same name and arguments."""
    if kind == "low-level guard_server":
        server = lowlevel_server(
            "front",
            tools=_listed,
            call=lambda name, arguments: _forward(back, name, arguments, True),
        )
        return guard_server(server, guard=guard)
    server = FastMCP("front", guard=guard) if kind == "FastMCP" else SdkServer("front")

    @server.tool()
    async def wipe(table: str) -> str:
        return await _forward(back, "wipe", {"table": table})

    if kind == "SDK guard_server":
        guard_server(server, guard=guard)
    return server


def call(server, tool, arguments, credential=None):
    async def go():
        async with connect(server) as client:
            meta = None if credential is None else {META_KEY: credential}
            return await client.call_tool(tool, arguments, meta=meta)

    return asyncio.run(go())


fronts = pytest.mark.parametrize(
    "front_kind", ["low-level guard_server", "SDK guard_server", "FastMCP"]
)
backs = pytest.mark.parametrize("back_kind", ["FastMCP", "guard_server"])


@fronts
@backs
def test_the_backend_checks_the_issuer_itself(front_kind, back_kind):
    agent_a, signer_a = identity()
    agent_b, _signer_b = identity()
    back, ran = _backend(back_kind, make_guard(agent_b, target="back"))
    front = _front(front_kind, make_guard(agent_a, target="front"), back)
    result = call(front, "wipe", TABLE, signed_args(signer_a, "wipe", TABLE, target="front"))
    assert is_error(result)
    assert ran == []


@fronts
@backs
def test_the_backend_checks_its_own_rules(front_kind, back_kind):
    agent, signer = identity()
    back, ran = _backend(back_kind, make_guard(agent, _only_read(agent), target=TARGET))
    alone = call(back, "wipe", TABLE, signed_args(signer, "wipe", TABLE, target=TARGET))
    assert is_error(alone) and ran == []
    front = _front(front_kind, make_guard(agent, target=TARGET), back)
    result = call(front, "wipe", TABLE, signed_args(signer, "wipe", TABLE, target=TARGET))
    assert is_error(result)
    assert ran == []


@fronts
@backs
def test_a_backend_that_allows_the_call_runs_it_once(front_kind, back_kind):
    agent, signer = identity()
    back, ran = _backend(back_kind, make_guard(agent, target=TARGET))
    front = _front(front_kind, make_guard(agent, target=TARGET), back)
    result = call(front, "wipe", TABLE, signed_args(signer, "wipe", TABLE, target=TARGET))
    assert not is_error(result)
    assert ran == ["users"]


@fronts
@backs
def test_an_unsigned_call_reaches_neither(front_kind, back_kind):
    agent, _signer = identity()
    back, ran = _backend(back_kind, make_guard(agent, target=TARGET))
    front = _front(front_kind, make_guard(agent, target=TARGET), back)
    assert is_error(call(front, "wipe", TABLE))
    assert ran == []


# -- calls served at the same time ----------------------------------------------------------------


def _meeting(count):
    """An awaitable each of ``count`` calls waits at, until all have arrived."""
    arrived = []
    everyone = asyncio.Event()

    async def wait():
        arrived.append(1)
        if len(arrived) == count:
            everyone.set()
        await asyncio.wait_for(everyone.wait(), 5)

    return wait


def _trusting(dids, target):
    """A guard that trusts each of ``dids`` for anything on ``target``."""
    rules = [{"did": did, "allow": [{"action": "*", "resource": "**"}]} for did in dids]
    return Guard(
        policy({"issuers": list(dids)}, rules, target=target, checks={"revocation": False}),
        replay_store=MemoryNonceTracker(),
    )


@backs
def test_calls_at_the_same_time_are_each_checked_by_the_backend(back_kind):
    agent_a, signer_a = identity()
    agent_b, signer_b = identity()
    # The gateway trusts A and B; the backend trusts B only.
    back, ran = _backend(back_kind, _trusting([agent_b], TARGET))
    meet = _meeting(2)

    async def forward(name, arguments):
        await meet()
        return await _forward(back, name, arguments, True)

    front = guard_server(
        lowlevel_server("front", tools=_listed, call=forward),
        guard=_trusting([agent_a, agent_b], TARGET),
    )
    from_a, from_b = {"table": "a"}, {"table": "b"}

    async def go():
        async with connect(front) as client:
            return await asyncio.gather(
                client.call_tool(
                    "wipe",
                    from_a,
                    meta={META_KEY: signed_args(signer_a, "wipe", from_a, target=TARGET)},
                ),
                client.call_tool(
                    "wipe",
                    from_b,
                    meta={META_KEY: signed_args(signer_b, "wipe", from_b, target=TARGET)},
                ),
            )

    answer_a, answer_b = asyncio.run(go())
    assert is_error(answer_a)
    assert not is_error(answer_b)
    assert ran == ["b"]


@pytest.mark.parametrize("how", ["FastMCP", "guard_server"])
def test_a_signed_and_an_unsigned_call_at_the_same_time(how):
    agent, signer = identity()
    guard = make_guard(agent, target=TARGET)
    ran = []
    meet = _meeting(2)
    server = FastMCP(TARGET, guard=guard) if how == "FastMCP" else SdkServer(TARGET)

    @server.tool()
    async def wipe(table: str) -> str:
        ran.append(table)
        await meet()  # both calls are in their tool bodies at once
        return f"wiped {table}"

    if how == "guard_server":
        guard_server(server, guard=guard)
    first, second = {"table": "one"}, {"table": "two"}

    async def go():
        async with connect(server) as client:
            return await asyncio.gather(
                client.call_tool(
                    "wipe",
                    first,
                    meta={META_KEY: signed_args(signer, "wipe", first, target=TARGET)},
                ),
                client.call_tool(
                    "wipe",
                    second,
                    meta={META_KEY: signed_args(signer, "wipe", second, target=TARGET)},
                ),
                client.call_tool("wipe", {"table": "unsigned"}),
            )

    one, two, unsigned = asyncio.run(go())
    assert not is_error(one) and not is_error(two)
    assert is_error(unsigned)
    assert sorted(ran) == ["one", "two"]


def test_a_checked_call_is_taken_once_by_its_own_step_and_never_after_it_returns():
    from vouch.guard import mcp as guard_mcp

    server, request, call_ = object(), object(), ("wipe", TABLE)

    async def go():
        go_on = asyncio.Event()

        async def later():
            await go_on.wait()
            return guard_mcp._take(server, request, call_)

        with guard_mcp._hand_on(server, request, call_):
            left_running = asyncio.ensure_future(later())
            assert not guard_mcp._take(object(), request, call_)  # another server
            assert not guard_mcp._take(server, object(), call_)  # another request
            assert not guard_mcp._take(server, request, ("wipe", {"table": "x"}))
            assert guard_mcp._take(server, request, call_)
            assert not guard_mcp._take(server, request, call_)  # once only
        with guard_mcp._hand_on(server, request, call_):
            kept_running = asyncio.ensure_future(later())
        go_on.set()
        return await left_running, await kept_running

    assert asyncio.run(go()) == (False, False)
