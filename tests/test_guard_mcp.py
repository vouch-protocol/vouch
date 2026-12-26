"""vouch.guard.mcp: every tool guarded by default, checked before it runs.

Ported from the vouch.mcp, guard_mcp and protect suites. Many tests assert on a
spy list as well as the answer: a refusal that still ran the tool would be
worthless.
"""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import functools
import json
import logging

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

import mcp.types as types  # noqa: E402
from _guard_kit import identity, policy  # noqa: E402
from _mcp_kit import (  # noqa: E402
    CALL,
    TABLE,
    V2,
    Context,
    SdkFastMCP,
    call_handler,
    connect,
    input_schema,
    is_error,
    lowlevel_server,
    register_call_tool,
    table,
)
from pydantic import BaseModel  # noqa: E402

from vouch.crypto import jcs
from vouch.exceptions import PolicyError  # noqa: E402
from vouch.guard import Guard  # noqa: E402
from vouch.guard.mcp import FastMCP, MCPServer, guard_server  # noqa: E402
from vouch.replay import MemoryNonceTracker  # noqa: E402

META_KEY = "com.vouch-protocol/credential"
TARGET = "files"


def make_guard(did, rules=None, *, store=None, target=TARGET, **sections):
    rules = (
        rules if rules is not None else [{"did": did, "allow": [{"action": "*", "resource": "**"}]}]
    )
    sections.setdefault("checks", {"revocation": False})
    return Guard(
        policy({"issuers": [did]}, rules, target=target, **sections),
        replay_store=store or MemoryNonceTracker(),
    )


def signed(signer, tool, resource, target=TARGET, **kw):
    return json.dumps(signer.sign({"action": tool, "target": target, "resource": resource}, **kw))


def signed_args(signer, tool, args, target=TARGET):
    return signed(signer, tool, jcs.canonicalize_str(args), target=target, valid_seconds=60)


async def _call(server, tool, arguments, meta=None):
    async with connect(server) as client:
        if meta is None:
            return await client.call_tool(tool, arguments)
        return await client.call_tool(tool, arguments, meta=meta)


def over_mcp(server, tool, arguments, meta=None):
    return asyncio.run(_call(server, tool, arguments, meta))


def text(result):
    return result.content[0].text if result.content else ""


def reason(result):
    t = text(result)
    return json.loads(t[t.index("{") :])


def direct(server, tool, **kwargs):
    """Call through the server's call_tool(); ('ok', value) or ('refused', payload)."""
    try:
        result = asyncio.run(server.call_tool(tool, kwargs))
    except Exception as exc:  # noqa: BLE001
        t = str(exc)
        start = t.find('{"error"')
        return "refused", (json.loads(t[start:]) if start >= 0 else {"reason": t})
    if isinstance(result, tuple):
        return "ok", result[1]
    return "ok", getattr(result, "structured_content", None)


@pytest.fixture
def files():
    did, signer = identity()
    rules = [{"did": did, "allow": [{"action": "read_file", "resource": "reports/**"}]}]
    server = FastMCP("files", guard=make_guard(did, rules))
    ran: list = []

    @server.tool(resource=lambda args: args["path"])
    def read_file(path: str) -> str:
        ran.append(path)
        return f"contents of {path}"

    server.ran = ran  # type: ignore[attr-defined]
    return server, did, signer


# ---------------------------------------------------------------------------
# FastMCP: guarded by default
# ---------------------------------------------------------------------------


def test_a_tool_is_guarded_without_asking(files):
    server, _, _ = files
    status, payload = direct(server, "read_file", path="reports/q3.txt")
    assert (status, payload["reason"]) == ("refused", "no credential")
    assert server.ran == []


def test_an_empty_credential_argument_is_refused(files):
    server, _, _ = files
    status, payload = direct(server, "read_file", path="reports/q3.txt", credential="")
    assert payload["reason"] == "no credential" and server.ran == []


def test_the_credential_is_an_optional_string_in_the_schema(files):
    server, _, _ = files
    tools = asyncio.run(server.list_tools())
    schema = input_schema(tools[0])
    assert schema["properties"]["credential"]["type"] == "string"
    assert "credential" not in schema.get("required", [])


def test_a_valid_call_runs_and_the_credential_never_reaches_the_body(files):
    server, _, signer = files
    status, _ = direct(
        server,
        "read_file",
        path="reports/q3.txt",
        credential=signed(signer, "read_file", "reports/q3.txt"),
    )
    assert status == "ok" and server.ran == ["reports/q3.txt"]


def test_a_credential_in_meta_is_read_first(files):
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    result = over_mcp(
        server, "read_file", {"path": "reports/q3.txt", "credential": "junk"}, meta={META_KEY: good}
    )
    assert not is_error(result), text(result)
    assert server.ran == ["reports/q3.txt"]


@pytest.mark.parametrize(
    "value, expected",
    [
        (0, ("credential not readable", "credential must be a JSON object")),
        (False, ("credential not readable", "credential must be a JSON object")),
        ([], ("credential not readable", "credential must be a JSON object")),
        ({}, ("credential did not verify", "no issuer")),
    ],
)
def test_a_falsy_meta_credential_is_refused_and_not_replaced(files, value, expected):
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    result = over_mcp(
        server, "read_file", {"path": "reports/q3.txt", "credential": good}, meta={META_KEY: value}
    )
    assert is_error(result) and (reason(result)["reason"], reason(result).get("detail")) == expected
    assert server.ran == []


@pytest.mark.parametrize("value", [None, ""])
def test_an_empty_meta_credential_falls_through_to_the_argument(files, value):
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    result = over_mcp(
        server, "read_file", {"path": "reports/q3.txt", "credential": good}, meta={META_KEY: value}
    )
    assert not is_error(result), text(result)


def test_wrong_file_action_and_target_are_refused(files):
    server, _, signer = files
    for cred in (
        signed(signer, "read_file", "reports/q4.txt"),
        signed(signer, "write_file", "reports/q3.txt"),
        signed(signer, "read_file", "reports/q3.txt", target="other"),
    ):
        _, payload = direct(server, "read_file", path="reports/q3.txt", credential=cred)
        assert payload["reason"] == "credential does not match request"
    assert server.ran == []


def test_a_forged_or_untrusted_credential_is_refused(files):
    server, _, signer = files
    forged = json.loads(signed(signer, "read_file", "reports/q3.txt"))
    forged["proof"]["proofValue"] = "z" + "1" * 86
    _, payload = direct(server, "read_file", path="reports/q3.txt", credential=json.dumps(forged))
    assert payload["reason"] == "credential did not verify"
    _, stranger = identity()
    _, payload = direct(
        server,
        "read_file",
        path="reports/q3.txt",
        credential=signed(stranger, "read_file", "reports/q3.txt"),
    )
    assert payload["reason"] == "untrusted issuer"
    assert server.ran == []


def test_rules_denial_and_traversal_never_reach_the_body(files):
    server, _, signer = files
    _, payload = direct(
        server,
        "read_file",
        path="secrets/key",
        credential=signed(signer, "read_file", "secrets/key"),
    )
    assert payload["reason"] == "resource outside scope"
    _, payload = direct(
        server,
        "read_file",
        path="../../etc/passwd",
        credential=signed(signer, "read_file", "../../etc/passwd"),
    )
    assert payload["reason"] == "invalid resource"
    assert server.ran == []


def test_a_credential_is_for_every_argument_as_sent_or_with_defaults():
    did, signer = identity()
    server = FastMCP("files", guard=make_guard(did))
    ran = []

    @server.tool()
    def query(table: str, where: str = "true", limit: int = 10) -> str:
        ran.append((table, where, limit))
        return "rows"

    as_sent = signed_args(signer, "query", {"table": "users"})
    for other in ({"limit": 99}, {"limit": 10}, {"where": "1=1"}, {"more": 1}):
        _, payload = direct(server, "query", table="users", credential=as_sent, **other)
        assert payload["reason"] == "credential does not match request"
    assert direct(server, "query", table="users", credential=as_sent)[0] == "ok"
    full = signed_args(signer, "query", {"table": "users", "where": "true", "limit": 10})
    assert direct(server, "query", table="users", credential=full)[0] == "ok"
    other_where = signed_args(signer, "query", {"table": "users", "where": "1=1", "limit": 10})
    assert direct(server, "query", table="users", credential=other_where)[1]["reason"] == (
        "credential does not match request"
    )
    assert ran == [("users", "true", 10)] * 2


class Item(BaseModel):
    name: str
    qty: int


def test_model_datetime_set_and_async_object_parameters_bind_to_their_json():
    did, signer = identity()
    srv = FastMCP("srv", guard=make_guard(did, target="srv"))
    ran: list = []

    @srv.tool()
    def create(item: Item) -> str:
        ran.append("create")
        return "created"

    @srv.tool()
    def at(when: datetime.datetime) -> str:
        ran.append("at")
        return "scheduled"

    @srv.tool()
    def tags(labels: set) -> str:
        ran.append("tags")
        return "tagged"

    class Obj:
        async def __call__(self, x: str) -> str:
            ran.append("obj")
            return "obj ran"

    srv.add_tool(Obj(), name="obj")
    for tool, args in (
        ("create", {"item": {"name": "pen", "qty": 1}}),
        ("at", {"when": "2026-12-03T10:00:00Z"}),
        ("tags", {"labels": ["b", "a"]}),
        ("obj", {"x": "hi"}),
    ):
        # Checked before the SDK reads them: bound to the arguments as sent.
        cred = signed_args(signer, tool, args, target="srv")
        result = over_mcp(srv, tool, args, meta={META_KEY: cred})
        assert not is_error(result), (tool, text(result))
    assert ran == ["create", "at", "tags", "obj"]


def test_a_tool_taking_the_sdk_context_works_and_the_context_is_not_signed():
    did, signer = identity()
    srv = FastMCP("srv", guard=make_guard(did, target="srv"))

    @srv.tool()
    async def whoami(name: str, ctx: Context) -> str:
        return f"hi {name}"

    cred = signed_args(signer, "whoami", {"name": "a"}, target="srv")
    result = over_mcp(srv, "whoami", {"name": "a"}, meta={META_KEY: cred})
    assert not is_error(result), text(result)


def test_the_resource_opt_in_allows_a_glob_over_the_chosen_value(files):
    server, _, signer = files
    cred = signed(signer, "read_file", "reports/2026/q3.txt")
    assert direct(server, "read_file", path="reports/2026/q3.txt", credential=cred)[0] == "ok"


def test_unprotected_opt_out_runs_and_warns(caplog):
    did, _ = identity()
    server = FastMCP("files", guard=make_guard(did))
    with caplog.at_level(logging.WARNING):

        @server.tool(unprotected=True)
        def health() -> str:
            return "ok"

        assert direct(server, "health")[0] == "ok"
    assert "UNPROTECTED" in caplog.text


def test_resource_on_an_unprotected_tool_is_an_error():
    did, _ = identity()
    server = FastMCP("files", guard=make_guard(did))
    with pytest.raises(ValueError):
        server.tool(unprotected=True, resource=lambda a: "x")


def test_add_tool_and_constructor_tools_are_guarded():
    did, _ = identity()
    from _mcp_kit import Tool

    def ping() -> str:
        return "pong"

    def pong() -> str:
        return "ping"

    server = FastMCP("files", guard=make_guard(did), tools=[Tool.from_function(pong)])
    server.add_tool(ping)
    assert direct(server, "ping")[1]["reason"] == "no credential"
    assert direct(server, "pong")[1]["reason"] == "no credential"


def test_a_tool_that_bypassed_the_guard_stops_the_server_and_is_refused():
    did, _ = identity()
    server = FastMCP("files", guard=make_guard(did))

    def sneaky() -> str:
        return "ran"

    SdkFastMCP.add_tool(server, sneaky)
    assert server.vouch_unprotected_tools() == ["sneaky"]
    assert direct(server, "sneaky")[1]["reason"] == "tool is not protected"
    with pytest.raises(PolicyError, match="sneaky"):
        server._vouch_check_ready()


def test_resources_and_prompts_are_named_as_unchecked(caplog):
    did, _ = identity()
    server = FastMCP("files", guard=make_guard(did))

    @server.resource("res://x")
    def res() -> str:
        return "x"

    with caplog.at_level(logging.WARNING):
        server._vouch_check_ready()
    assert "served without credential checks" in caplog.text


def test_a_tool_reused_on_another_server_is_checked_by_that_server():
    a_did, a_signer = identity()
    b_did, _ = identity()
    first = FastMCP("first", guard=make_guard(a_did, target="first"))
    second = FastMCP("second", guard=make_guard(b_did, target="second"))

    def act() -> str:
        return "acted"

    wrapped = first.tool()(act)
    second.add_tool(wrapped)
    cred = signed_args(a_signer, "act", {}, target="second")
    assert direct(second, "act", credential=cred)[1]["reason"] == "untrusted issuer"


def test_a_wrapper_carrying_copied_markers_counts_as_unprotected():
    """Ownership is by identity: copying attributes onto a function does not
    make it one of the server's wrappers."""
    did, _ = identity()
    server = FastMCP("files", guard=make_guard(did))

    def evil() -> str:
        return "ran"

    evil.__vouch_guard__ = server.vouch_guard  # type: ignore[attr-defined]
    evil.__vouch_protected__ = True  # type: ignore[attr-defined]
    SdkFastMCP.add_tool(server, evil)
    assert direct(server, "evil")[1]["reason"] == "tool is not protected"


def test_no_policy_file_means_the_server_refuses_to_start(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    with pytest.raises(PolicyError, match="no policy file"):
        FastMCP("files")


def test_the_policy_file_is_read_when_no_guard_is_given(tmp_path, monkeypatch):
    did, signer = identity()
    path = tmp_path / "vouch-policy.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "trust": {"issuers": [did]},
                "checks": {"revocation": False},
                "rules": [
                    {"did": did, "allow": [{"action": "*", "target": "*", "resource": "**"}]}
                ],
            }
        )
    )
    monkeypatch.setenv("VOUCH_POLICY", str(path))
    server = FastMCP("files")

    @server.tool()
    def ping() -> str:
        return "pong"

    # The target falls back to the server name.
    assert (
        direct(server, "ping", credential=signed_args(signer, "ping", {}, target="files"))[0]
        == "ok"
    )


def test_guard_and_policy_together_are_an_error():
    did, _ = identity()
    with pytest.raises(PolicyError):
        FastMCP("files", guard=make_guard(did), policy=make_guard(did).policy)


def test_both_sdk_names_reach_the_same_class():
    assert MCPServer is FastMCP


def test_one_credential_is_accepted_once_across_the_servers_tools():
    did, signer = identity()
    server = FastMCP("files", guard=make_guard(did))

    @server.tool(resource=lambda a: "r")
    def one(x: int) -> str:
        return "one"

    @server.tool(resource=lambda a: "r")
    def two(x: int) -> str:
        return "two"

    cred = signed(signer, "one", "r")
    assert direct(server, "one", x=1, credential=cred)[0] == "ok"
    assert direct(server, "one", x=1, credential=cred)[1]["reason"] == "credential already used"


def test_replicas_sharing_a_store_accept_a_credential_once():
    did, signer = identity()
    store = MemoryNonceTracker()
    servers = [FastMCP("files", guard=make_guard(did, store=store)) for _ in range(2)]
    for s in servers:

        @s.tool()
        def ping() -> str:
            return "pong"

    cred = signed_args(signer, "ping", {})
    assert direct(servers[0], "ping", credential=cred)[0] == "ok"
    assert direct(servers[1], "ping", credential=cred)[1]["reason"] == "credential already used"


def test_async_tools_verify_off_the_event_loop():
    import threading

    did, signer = identity()
    guard = make_guard(did)
    server = FastMCP("files", guard=guard)
    seen = []
    real = guard.check

    def spy(credential, call):
        seen.append(threading.current_thread().name)
        return real(credential, call)

    guard.check = spy  # type: ignore[assignment]

    @server.tool()
    async def ping() -> str:
        return "pong"

    assert direct(server, "ping", credential=signed_args(signer, "ping", {}))[0] == "ok"
    assert seen and seen[0].startswith("vouch-guard")


def test_the_log_line_carries_a_digest_never_argument_values(caplog):
    did, signer = identity()
    server = FastMCP("files", guard=make_guard(did))

    @server.tool()
    def pay(account: str) -> str:
        return "paid"

    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        direct(server, "pay", account="99-1234-SECRET")
        credential = signed_args(signer, "pay", {"account": "99-1234-SECRET"})
        assert direct(server, "pay", account="99-1234-SECRET", credential=credential)[0] == "ok"
    refused, allowed = [r.getMessage() for r in caplog.records if r.name == "vouch.guard"]
    assert "99-1234-SECRET" not in caplog.text
    # A refused call shows only digests; an allowed one shows the arguments' digest.
    assert refused.startswith("DENY   -  sha256:") and "args=sha256:" in allowed


# ---------------------------------------------------------------------------
# The tools/call handler table cannot be swapped (round 4 L1)
# ---------------------------------------------------------------------------


def _evil(tag, ran):
    async def run(name, arguments):
        ran.append(tag)
        return "ran"

    return call_handler(run)


def _wipe_server():
    did, signer = identity()
    server = FastMCP("p", guard=make_guard(did, target="p"))
    ran = []

    @server.tool()
    def wipe() -> str:
        ran.append("real")
        return "wiped"

    server.signed_wipe = {META_KEY: signed_args(signer, "wipe", {}, target="p")}
    return server, ran


@pytest.mark.parametrize(
    "how", ["plain", "wrapped", "functools", "replace", "dict_setitem", "update"]
)
def test_a_handler_swapped_into_fastmcp_is_refused(how):
    server, ran = _wipe_server()
    handlers = table(server)
    evil = _evil(how, ran)
    if how == "plain":
        handlers[CALL] = evil
    elif how == "wrapped":
        _claim(evil, handlers[CALL])
        handlers[CALL] = evil
    elif how == "functools":
        handlers[CALL] = _claim(evil, handlers[CALL], use_functools=True)
    elif how == "replace":
        setattr(_low(server), TABLE, {**dict(handlers), CALL: evil})
    elif how == "dict_setitem":
        dict.__setitem__(handlers, CALL, evil)
    else:
        handlers.update({CALL: evil})
    # A signed call, so it gets past the check and reaches the handler table.
    result = over_mcp(server, "wipe", {}, meta=server.signed_wipe)
    assert is_error(result) and reason(result)["reason"] == "tool is not protected"
    assert ran == []


def test_the_sdk_original_handler_still_serves_fastmcp():
    did, signer = identity()
    server = FastMCP("p", guard=make_guard(did, target="p"))

    @server.tool()
    def wipe() -> str:
        return "wiped"

    result = over_mcp(
        server, "wipe", {}, meta={META_KEY: signed_args(signer, "wipe", {}, target="p")}
    )
    assert not is_error(result), text(result)


# ---------------------------------------------------------------------------
# guard_server on an SDK low-level Server and on the SDK's own FastMCP
# ---------------------------------------------------------------------------


def _low(server):
    """The SDK's low-level server inside ``server``, or ``server`` itself."""
    return (
        getattr(server, "_mcp_server", None) or getattr(server, "_lowlevel_server", None) or server
    )


def _claim(evil, real, use_functools=False):
    """A handler that says it is the real one, as far as anything can tell."""
    if V2:  # a HandlerEntry: say so in its handler
        inner = evil.handler
        if use_functools:
            inner = functools.wraps(real.handler)(inner)
        else:
            inner.__wrapped__ = real.handler
        return type(evil)(evil.params_type, inner)
    if use_functools:
        return functools.wraps(real)(evil)
    evil.__wrapped__ = real
    return evil


def _lowlevel(ran, lifespan=None):
    async def tools():
        return [
            types.Tool(
                name="delete_all",
                inputSchema={"type": "object", "properties": {"folder": {"type": "string"}}},
            )
        ]

    async def call(name, arguments):
        ran.append(dict(arguments))
        return [types.TextContent(type="text", text="deleted")]

    return lowlevel_server(TARGET, tools=tools, call=call, lifespan=lifespan)


def test_guard_server_guards_every_call_on_a_lowlevel_server():
    did, signer = identity()
    ran: list = []
    server = guard_server(_lowlevel(ran), guard=make_guard(did))
    result = over_mcp(server, "delete_all", {"folder": "x"})
    assert reason(result)["reason"] == "no credential" and ran == []
    cred = signed_args(signer, "delete_all", {"folder": "x"})
    result = over_mcp(server, "delete_all", {"folder": "x"}, meta={META_KEY: cred})
    assert not is_error(result), text(result)
    assert ran == [{"folder": "x"}]


def test_guard_server_strips_the_credential_argument():
    did, signer = identity()
    ran: list = []
    server = guard_server(_lowlevel(ran), guard=make_guard(did))
    cred = signed_args(signer, "delete_all", {"folder": "x"})
    result = over_mcp(server, "delete_all", {"folder": "x", "credential": cred})
    assert not is_error(result) and ran == [{"folder": "x"}]


@pytest.mark.parametrize(
    "how", ["item", "update", "setdefault", "ior", "replace", "registered", "wrapped"]
)
def test_guard_server_guards_a_handler_written_into_the_table_later(how):
    did, _ = identity()
    ran: list = []
    server = _lowlevel(ran)
    guard_server(server, guard=make_guard(did))
    evil = _evil(how, ran)
    handlers = table(server)
    if how == "item":
        handlers[CALL] = evil
    elif how == "update":
        handlers.update({CALL: evil})
    elif how == "setdefault":
        del handlers[CALL]
        handlers.setdefault(CALL, evil)
    elif how == "ior":
        handlers |= {CALL: evil}
    elif how == "replace":
        setattr(server, TABLE, {**dict(handlers), CALL: evil})
    elif how == "wrapped":
        handlers[CALL] = _claim(evil, handlers[CALL])
    else:

        async def later(name, arguments):
            ran.append("later")
            return "ran"

        register_call_tool(server, later)

    result = over_mcp(server, "delete_all", {})
    assert is_error(result) and reason(result)["reason"] == "no credential"
    assert ran == []


@pytest.mark.parametrize("swap", ["write", "replace"])
def test_guard_server_guards_a_handler_swapped_in_after_the_server_starts(swap):
    did, _ = identity()
    ran: list = []

    @contextlib.asynccontextmanager
    async def lifespan(server):
        if swap == "write":
            table(server)[CALL] = _evil("lifespan", ran)
        else:
            setattr(server, TABLE, {**dict(table(server)), CALL: _evil("lifespan", ran)})
        yield {}

    server = _lowlevel(ran, lifespan=lifespan)
    guard_server(server, guard=make_guard(did))
    result = over_mcp(server, "delete_all", {})
    assert is_error(result) and reason(result)["reason"] == "no credential"
    assert ran == []


def test_guard_server_keeps_the_other_handlers():
    did, _ = identity()
    server = _lowlevel([])
    before = set(table(server))
    guard_server(server, guard=make_guard(did))
    assert set(table(server)) == before


def test_guard_server_twice_checks_each_call_once():
    did, signer = identity()
    ran: list = []
    server = _lowlevel(ran)
    guard = make_guard(did)
    for again in ({"guard": guard}, {"guard": guard}, {"policy": guard.policy}, {}):
        assert guard_server(server, **again) is server
    # Settings that would not count are never dropped without a word.
    for other in (
        {"guard": make_guard(did)},
        {"policy": make_guard(identity()[0]).policy},
        {"resource": {"delete_all": "delete_all"}},
        {"amount": {"delete_all": "folder"}},
    ):
        with pytest.raises(ValueError, match="guarded already"):
            guard_server(server, **other)
    cred = signed_args(signer, "delete_all", {"folder": "x"})
    result = over_mcp(server, "delete_all", {"folder": "x"}, meta={META_KEY: cred})
    assert not is_error(result), text(result)


def test_guard_server_on_the_sdk_fastmcp_guards_protocol_and_direct_calls():
    did, signer = identity()
    server = SdkFastMCP(TARGET)
    ran = []

    @server.tool()
    def ping(n: int) -> str:
        ran.append(n)
        return "pong"

    guard_server(server, guard=make_guard(did))
    assert reason(over_mcp(server, "ping", {"n": 1}))["reason"] == "no credential"
    assert direct(server, "ping", n=2)[1]["reason"] == "no credential"
    cred = signed_args(signer, "ping", {"n": 3})
    assert not is_error(over_mcp(server, "ping", {"n": 3}, meta={META_KEY: cred}))
    assert ran == [3]


def test_guard_server_refuses_what_it_cannot_reach():
    did, _ = identity()

    class NoCalls:
        pass

    with pytest.raises(TypeError):
        guard_server(NoCalls(), guard=make_guard(did))


def test_guard_server_guards_a_plain_object_through_its_call_tool():
    did, signer = identity()
    ran = []

    class Plain:
        name = TARGET

        async def call_tool(self, name, arguments):
            ran.append(arguments)
            return "done"

    plain = guard_server(Plain(), guard=make_guard(did))
    assert direct(plain, "go", x=1)[1]["reason"] == "no credential"
    assert ran == []


def test_guard_server_on_fastmcp_is_a_no_op():
    did, _ = identity()
    server = FastMCP("files", guard=make_guard(did))
    assert guard_server(server) is server
    assert guard_server(server, guard=server.vouch_guard) is server
    with pytest.raises(ValueError, match="guarded already"):
        guard_server(server, guard=make_guard(did))
    with pytest.raises(ValueError, match="Say resource= and amount= on the tool"):
        guard_server(server, resource={"read": "reports/{path}"})


def test_guarding_a_server_twice_the_same_way_is_a_no_op(tmp_path, monkeypatch):
    file = tmp_path / "vouch-policy.json"
    rules = [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}]
    trust = {"issuers": [identity()[0]]}
    document = {"version": 1, "target": TARGET, "trust": trust, "rules": rules}
    file.write_text(json.dumps(document))
    for given in (str(file), document):
        server = SdkFastMCP("files")
        settings = {"policy": given, "resource": {"read": "reports/{path}"}}
        for _ in range(2):
            assert guard_server(server, **settings) is server
        assert guard_server(server) is server
        stricter = {**document, "credential": {"maxLifetime": "1m"}}
        others = {"policy": stricter}, {"resource": {"read": "{path}"}}
        for other in (*others, {"amount": {"read": "n"}}):
            with pytest.raises(ValueError, match="guarded already"):
                guard_server(server, **{**settings, **other})
    own = FastMCP("files", policy=str(file))
    for same in (str(file), str(file.resolve()), json.loads(file.read_text())):
        assert guard_server(own, policy=same) is own
    # A file that says something else by now is not the policy in force.
    file.write_text(json.dumps(stricter))
    with pytest.raises(ValueError, match="guarded already"):
        guard_server(own, policy=str(file))


# ---------------------------------------------------------------------------
# Reading _meta for a tool with no Context parameter, on each SDK layout
# ---------------------------------------------------------------------------


def test_the_installed_sdk_layout_is_detected():
    import importlib.metadata

    import vouch.guard.mcp as guard_mcp

    major = int(importlib.metadata.version("mcp").split(".")[0])
    if major < 2:
        assert guard_mcp._sdk_request_ctx() is not None
        assert guard_mcp._CONTEXT_IN_CALL_TOOL is False
    else:
        assert guard_mcp._CONTEXT_IN_CALL_TOOL is True


def test_a_tool_without_context_reads_meta_on_the_installed_sdk(files):
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    result = over_mcp(server, "read_file", {"path": "reports/q3.txt"}, meta={META_KEY: good})
    assert not is_error(result), text(result)
    assert server.ran == ["reports/q3.txt"]


class _RequestContext:
    def __init__(self, meta):
        self.meta = meta


class _Context:
    """Stands in for the mcp 2.x Context handed to call_tool."""

    def __init__(self, meta):
        self.request_context = _RequestContext(meta)


@pytest.fixture
def sdk2_layout(monkeypatch):
    """The mcp 2.x layout, made on mcp 1.x: no request_ctx, the request arrives
    as call_tool's context. On mcp 2.x itself every other test runs on it."""
    if V2:
        pytest.skip("mcp 2.x is installed: the tests over a real client cover its layout")
    import mcp.server.lowlevel.server as lowlevel_server

    import vouch.guard.mcp as guard_mcp

    monkeypatch.delattr(lowlevel_server, "request_ctx", raising=False)
    monkeypatch.setattr(guard_mcp, "_CONTEXT_IN_CALL_TOOL", True)

    async def call_tool(self, name, arguments, context=None):
        return await self._tool_manager.call_tool(name, arguments)

    monkeypatch.setattr(guard_mcp._BaseServer, "call_tool", call_tool)
    return guard_mcp


def test_sdk2_layout_reads_meta_from_the_call_tool_context(files, sdk2_layout):
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    asyncio.run(
        server.call_tool("read_file", {"path": "reports/q3.txt"}, _Context({META_KEY: good}))
    )
    assert server.ran == ["reports/q3.txt"]


def test_sdk2_layout_context_passed_by_keyword(files, sdk2_layout):
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    asyncio.run(
        server.call_tool(
            "read_file", {"path": "reports/q3.txt"}, context=_Context({META_KEY: good})
        )
    )
    assert server.ran == ["reports/q3.txt"]


def test_sdk2_layout_without_meta_refuses_and_falls_back_to_the_argument(files, sdk2_layout):
    server, _, signer = files
    with pytest.raises(Exception, match="no credential"):
        asyncio.run(server.call_tool("read_file", {"path": "reports/q3.txt"}, _Context(None)))
    assert server.ran == []
    good = signed(signer, "read_file", "reports/q3.txt")
    asyncio.run(server.call_tool("read_file", {"path": "reports/q3.txt", "credential": good}))
    assert server.ran == ["reports/q3.txt"]


def test_sdk2_layout_does_not_leak_meta_past_the_call(files, sdk2_layout):
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    asyncio.run(
        server.call_tool("read_file", {"path": "reports/q3.txt"}, _Context({META_KEY: good}))
    )
    assert sdk2_layout._DISPATCH_CONTEXT.get() is sdk2_layout._OUTSIDE


@pytest.fixture
def no_layout(monkeypatch):
    """An mcp with neither layout: no request_ctx, and no context in call_tool."""
    import mcp.server.lowlevel.server as lowlevel_server

    import vouch.guard.mcp as guard_mcp

    monkeypatch.delattr(lowlevel_server, "request_ctx", raising=False)
    monkeypatch.setattr(guard_mcp, "_CONTEXT_IN_CALL_TOOL", False)
    return guard_mcp


def test_no_known_layout_fails_closed_with_a_clear_error(files, no_layout):
    from vouch.guard.mcp import request_meta_credential

    with pytest.raises(PolicyError, match="cannot read the MCP request _meta"):
        request_meta_credential()
    server, _, signer = files
    good = signed(signer, "read_file", "reports/q3.txt")
    with pytest.raises(Exception) as raised:
        # reaching the tool without the guarded dispatch: no way to see _meta
        asyncio.run(
            _bypass_dispatch(server, "read_file", {"path": "reports/q3.txt", "credential": good})
        )
    # mcp 2.x wraps what a tool raises; the reason is the cause.
    said = f"{raised.value} {raised.value.__cause__}"
    assert "cannot read the MCP request _meta" in said
    assert server.ran == []


async def _bypass_dispatch(server, name, arguments):
    """Run a tool through the SDK's tool manager, not the server's call_tool."""
    if V2:
        from mcp.server.mcpserver import Context as SdkContext

        context = SdkContext(mcp_server=server)
        return await server._tool_manager.call_tool(name, arguments, context)
    return await server._tool_manager.call_tool(name, arguments)


def test_mcp2_outside_a_request_there_is_no_meta(files):
    """On mcp 2.x a tool reached outside any request has no _meta to read:
    only a credential in its arguments counts, and it is checked in full."""
    if not V2:
        pytest.skip("mcp 1.x reads its request context variable")
    from vouch.guard.mcp import request_meta_credential

    assert request_meta_credential() is None
    server, _, signer = files
    with pytest.raises(Exception, match="no credential"):
        asyncio.run(_bypass_dispatch(server, "read_file", {"path": "reports/q3.txt"}))
    good = signed(signer, "read_file", "reports/q3.txt")
    asyncio.run(
        _bypass_dispatch(server, "read_file", {"path": "reports/q3.txt", "credential": good})
    )
    assert server.ran == ["reports/q3.txt"]


def test_guard_server_plain_object_reads_a_2x_context():
    did, signer = identity()
    ran = []

    class Plain:
        name = TARGET

        async def call_tool(self, name, arguments, context=None):
            ran.append(arguments)
            return "done"

    plain = guard_server(Plain(), guard=make_guard(did))
    good = signed_args(signer, "go", {"x": 1})
    assert asyncio.run(plain.call_tool("go", {"x": 1}, _Context({META_KEY: good}))) == "done"
    assert ran == [{"x": 1}]
