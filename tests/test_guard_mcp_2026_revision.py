"""MCP 2026-07-28: each call stands on its own, so each one is checked on its own.

The revision drops the ``initialize`` handshake. A client may send a call with
no session at all, its protocol version and name riding in ``_meta``. It adds
``server/discover``, and a call that asks the client for more input (a
multi-round-trip call) and is then sent again with the answers. None of that
may let a call run without a credential of its own: a tampered one, a replayed
one, one under the wrong key, or an extra round that carries no credential.

The guard's half runs on both lines of the MCP SDK where it can; the parts
that only exist in the revision run on mcp 2.x.
"""

import asyncio
import copy
import json
import sys

import pytest

pytest.importorskip("mcp")

import mcp.types as types  # noqa: E402
from _guard_kit import identity  # noqa: E402
from _mcp_kit import V2, Context, SdkServer, connect, input_schema, is_error  # noqa: E402
from test_guard_mcp import META_KEY, TARGET, make_guard, signed_args  # noqa: E402

from vouch.guard.mcp import FastMCP, guard_server  # noqa: E402

only_v2 = pytest.mark.skipif(not V2, reason="the 2026-07-28 revision needs mcp 2.x")

#: What a 2026-07-28 client puts in ``_meta`` in place of a handshake.
ENVELOPE = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


def refusal(result):
    text = result.content[0].text
    return json.loads(text[text.find("{") :])["reason"]


def detail(result):
    text = result.content[0].text
    return json.loads(text[text.find("{") :]).get("detail")


@pytest.fixture
def files():
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did))
    ran = []

    @server.tool()
    def read_file(path: str) -> str:
        ran.append(path)
        return f"contents of {path}"

    return server, signer, ran


def call(server, arguments, credential=None, **client):
    async def go():
        async with connect(server, **client) as session:
            meta = None if credential is None else {META_KEY: credential}
            return await session.call_tool("read_file", arguments, meta=meta)

    return asyncio.run(go())


# -- the credential in _meta, on both lines ----------------------------------------------------


def test_a_credential_changed_after_it_was_signed_is_refused(files):
    server, signer, ran = files
    good = json.loads(signed_args(signer, "read_file", {"path": "a"}))
    # It names exactly the call that is sent, but it is not what was signed.
    for change, value, path in (
        ("resource", '{"path":"b"}', "b"),
        ("action", "write_file", "a"),
        ("target", "other", "a"),
    ):
        bad = copy.deepcopy(good)
        bad["credentialSubject"]["intent"][change] = value
        result = call(server, {"path": path}, bad)
        assert is_error(result), change
    bad = copy.deepcopy(good)
    bad["validUntil"] = "2099-01-01T00:00:00Z"
    assert is_error(call(server, {"path": "a"}, bad))
    assert ran == []
    assert not is_error(call(server, {"path": "a"}, good)) and ran == ["a"]


def test_a_credential_is_used_once_on_one_connection_or_another(files):
    server, signer, ran = files
    good = signed_args(signer, "read_file", {"path": "a"})
    assert not is_error(call(server, {"path": "a"}, good))
    again = call(server, {"path": "a"}, good)
    assert is_error(again) and refusal(again) == "credential already used"
    assert ran == ["a"]


def test_a_credential_under_the_wrong_key_is_refused(files):
    server, signer, ran = files
    _, stranger = identity()
    # Signed by an agent the policy does not trust.
    untrusted = call(server, {"path": "a"}, signed_args(stranger, "read_file", {"path": "a"}))
    assert is_error(untrusted) and ran == []
    # Signed by that agent, but saying it comes from the trusted one.
    forged = json.loads(signed_args(stranger, "read_file", {"path": "a"}))
    trusted = json.loads(signed_args(signer, "read_file", {"path": "a"}))
    forged["issuer"] = trusted["issuer"]
    forged["credentialSubject"]["id"] = trusted["credentialSubject"]["id"]
    forged["proof"]["verificationMethod"] = trusted["proof"]["verificationMethod"]
    assert is_error(call(server, {"path": "a"}, forged)) and ran == []


def test_the_sdks_own_server_guarded_after_it_was_built_checks_each_call_once():
    did, signer = identity()
    server = SdkServer(TARGET)
    ran = []

    @server.tool()
    def read_file(path: str) -> str:
        ran.append(path)
        return path

    guard_server(server, guard=make_guard(did))
    assert is_error(call(server, {"path": "a"})) and ran == []
    good = signed_args(signer, "read_file", {"path": "a"})
    result = call(server, {"path": "a"}, good)
    # A second check of the same call would find its credential used.
    assert not is_error(result), result.content[0].text
    assert ran == ["a"]


# -- no handshake ------------------------------------------------------------------------------


@only_v2
def test_a_call_with_no_handshake_needs_its_credential_too(files):
    server, signer, ran = files
    modern = {"mode": "2026-07-28"}
    refused = call(server, {"path": "a"}, **modern)
    assert is_error(refused) and refusal(refused) == "no credential" and ran == []
    good = signed_args(signer, "read_file", {"path": "a"})
    assert not is_error(call(server, {"path": "a"}, good, **modern)) and ran == ["a"]
    again = call(server, {"path": "a"}, good, **modern)
    assert refusal(again) == "credential already used" and ran == ["a"]


@pytest.fixture
def stateless():
    """A guarded server over HTTP with no sessions, made the way mcp 1.x made
    one: its web settings given to the server itself."""
    from starlette.testclient import TestClient

    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did), stateless_http=True, json_response=True)
    ran = []

    @server.tool()
    def read_file(path: str) -> str:
        ran.append(path)
        return path

    headers = {
        "accept": "application/json, text/event-stream",
        "content-type": "application/json",
        "mcp-protocol-version": "2026-07-28",
    }

    with TestClient(server.streamable_http_app(), base_url="http://127.0.0.1:8000") as client:

        def post(method, params, **more):
            body = {"jsonrpc": "2.0", "id": 7, "method": method, "params": params}
            sent = {**headers, "mcp-method": method, **more}
            answer = client.post("/mcp", json=body, headers=sent)
            assert answer.status_code == 200, answer.text
            assert "mcp-session-id" not in answer.headers
            assert answer.headers["content-type"].startswith("application/json")
            return answer.json()["result"]

        yield post, signer, ran


@only_v2
def test_a_lone_http_request_is_checked_like_any_call(stateless):
    post, signer, ran = stateless
    name = {"mcp-name": "read_file"}

    def read(path, credential=None):
        meta = dict(ENVELOPE)
        if credential is not None:
            meta[META_KEY] = credential
        params = {"name": "read_file", "arguments": {"path": path}, "_meta": meta}
        return post("tools/call", params, **name)

    assert read("a")["isError"] and ran == []
    good = signed_args(signer, "read_file", {"path": "a"})
    tampered = json.loads(good)
    tampered["credentialSubject"]["intent"]["resource"] = '{"path":"b"}'
    assert read("b", tampered)["isError"] and ran == []
    assert read("b", good)["isError"] and ran == []  # signed for another path
    assert not read("a", good)["isError"] and ran == ["a"]
    assert read("a", good)["isError"] and ran == ["a"]  # the same request again


@only_v2
def test_server_discover_says_what_to_sign_and_needs_no_credential(stateless, files):
    post, _, _ = stateless
    found = post("server/discover", {"_meta": ENVELOPE})
    assert "Vouch Credential" in found["instructions"]
    assert f'target = "{TARGET}"' in found["instructions"]
    server, _, _ = files

    async def go():
        async with connect(server) as client:
            return client.instructions

    assert "Vouch Credential" in (asyncio.run(go()) or "")


# -- a call that asks for more, and is sent again ----------------------------------------------


@pytest.fixture
def asking():
    """A tool that asks the client to confirm before it deletes."""
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did))
    ran = []

    @server.tool()
    def delete_file(path: str, ctx: Context) -> "str | types.InputRequiredResult":
        answers = ctx.input_responses or {}
        if "ok" not in answers:
            ran.append(("asked", path))
            ask = types.ElicitRequestFormParams(
                message=f"Delete {path}?", requested_schema={"type": "object", "properties": {}}
            )
            return types.InputRequiredResult(
                input_requests={"ok": types.ElicitRequest(params=ask)}, request_state="round-1"
            )
        ran.append(("deleted", path))
        return f"deleted {path}"

    def sign(path):
        return signed_args(signer, "delete_file", {"path": path})

    return server, sign, ran


YES = None if not V2 else {"ok": types.ElicitResult(action="accept", content={})}


async def _first_round(session, sign, path="a"):
    first = await session.call_tool(
        "delete_file", {"path": path}, meta={META_KEY: sign(path)}, allow_input_required=True
    )
    assert isinstance(first, types.InputRequiredResult)
    return first.request_state


@only_v2
def test_each_round_of_a_call_needs_a_credential_of_its_own(asking):
    server, sign, ran = asking

    async def go():
        async with connect(server) as client:
            session = client.session
            again = {"input_responses": YES, "allow_input_required": True}
            first = sign("a")
            got = await session.call_tool(
                "delete_file",
                {"path": "a"},
                meta={META_KEY: first},
                allow_input_required=True,
            )
            state = got.request_state
            # The answers alone, with no credential.
            bare = await session.call_tool(
                "delete_file", {"path": "a"}, request_state=state, **again
            )
            assert refusal(bare) == "no credential"
            # The first round's credential, used again.
            used = await session.call_tool(
                "delete_file", {"path": "a"}, meta={META_KEY: first}, request_state=state, **again
            )
            assert refusal(used) == "credential already used"
            assert ran == [("asked", "a")]
            # A credential of its own: the round runs.
            fresh = await session.call_tool(
                "delete_file",
                {"path": "a"},
                meta={META_KEY: sign("a")},
                request_state=state,
                **again,
            )
            assert not is_error(fresh) and fresh.content[0].text == "deleted a"

    asyncio.run(go())
    assert ran == [("asked", "a"), ("deleted", "a")]


@only_v2
def test_a_round_cannot_be_moved_to_other_arguments(asking):
    """A credential for other arguments, with the first round's state: the
    SDK's own seal on that state refuses it, and nothing is deleted."""
    server, sign, ran = asking
    from mcp.shared.exceptions import MCPError

    async def go():
        async with connect(server) as client:
            session = client.session
            state = await _first_round(session, sign)
            with pytest.raises(MCPError):
                await session.call_tool(
                    "delete_file",
                    {"path": "b"},
                    meta={META_KEY: sign("b")},
                    input_responses=YES,
                    request_state=state,
                    allow_input_required=True,
                )

    asyncio.run(go())
    assert ran == [("asked", "a")]


@only_v2
def test_a_client_that_sends_the_rounds_by_itself_cannot_stretch_one_credential(asking):
    """The SDK's Client answers and sends the call again with the same _meta.
    One credential covers one round: the second is refused, and nothing is
    deleted."""
    server, sign, ran = asking

    async def yes(context, params):
        return types.ElicitResult(action="accept", content={})

    async def go():
        async with connect(server, elicitation_callback=yes) as client:
            return await client.call_tool("delete_file", {"path": "a"}, meta={META_KEY: sign("a")})

    result = asyncio.run(go())
    assert is_error(result) and refusal(result) == "credential already used"
    assert detail(result) == "each round of a call needs a new credential"
    assert ran == [("asked", "a")]


@only_v2
@pytest.mark.parametrize("how", ["FastMCP", "guard_server"])
def test_a_later_round_without_a_credential_of_its_own_says_each_round_needs_one(how):
    """The refusal stays what it is, and says what to do: sign each round."""
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did)) if how == "FastMCP" else SdkServer(TARGET)
    ran = []

    @server.tool()
    def delete_file(path: str, ctx: Context) -> "str | types.InputRequiredResult":
        if "ok" not in (ctx.input_responses or {}):
            ask = types.ElicitRequestFormParams(
                message=f"Delete {path}?", requested_schema={"type": "object", "properties": {}}
            )
            return types.InputRequiredResult(
                input_requests={"ok": types.ElicitRequest(params=ask)}, request_state="round-1"
            )
        ran.append(path)
        return f"deleted {path}"

    if how == "guard_server":
        guard_server(server, guard=make_guard(did))

    def sign():
        return signed_args(signer, "delete_file", {"path": "a"})

    async def go():
        async with connect(server) as client:
            session = client.session
            plain = await session.call_tool("delete_file", {"path": "a"}, allow_input_required=True)
            first = sign()
            asked = await session.call_tool(
                "delete_file", {"path": "a"}, meta={META_KEY: first}, allow_input_required=True
            )
            again = {
                "input_responses": YES,
                "request_state": asked.request_state,
                "allow_input_required": True,
            }
            bare = await session.call_tool("delete_file", {"path": "a"}, **again)
            used = await session.call_tool(
                "delete_file", {"path": "a"}, meta={META_KEY: first}, **again
            )
            return plain, bare, used

    plain, bare, used = asyncio.run(go())
    assert refusal(plain) == "no credential" and detail(plain) is None
    assert refusal(bare) == "no credential"
    assert detail(bare) == "each round of a call needs a new credential"
    assert refusal(used) == "credential already used"
    assert detail(used) == "each round of a call needs a new credential"
    assert ran == []


# -- values the SDK works out before the tool runs ---------------------------------------------


def _resolver_forms():
    """Each way a tool can carry a value the SDK works out before it runs,
    as ``(form, the tool function, what the resolver did)``."""
    import dataclasses
    from typing import Annotated, List, Optional

    from mcp.server.mcpserver import Elicit, Resolve
    from pydantic import BaseModel, Field

    worked = []

    class Ok(BaseModel):
        sure: bool = True

    def ask(path: str):
        worked.append(path)
        return Elicit(f"Delete {path}?", Ok)

    class Order(BaseModel):
        path: str
        ok: Annotated[Ok, Resolve(ask)]

    @dataclasses.dataclass
    class Plain:
        ok: Annotated[Ok, Resolve(ask)]

    class Outer(BaseModel):
        orders: List[Order]

    def annotated(path: str, ok: Annotated[Ok, Resolve(ask)]) -> str:
        return path

    def in_a_union(path: str, ok: Optional[Annotated[Ok, Resolve(ask)]] = None) -> str:
        return path

    def in_a_list(path: str, oks: List[Annotated[Ok, Resolve(ask)]]) -> str:
        return path

    def as_a_default(path: str, ok: Ok = Resolve(ask)) -> str:  # type: ignore[assignment]  # noqa: B008
        return path

    def in_a_field_default(path: str, ok: Ok = Field(default=Resolve(ask))) -> str:  # noqa: B008
        return path

    def in_an_annotated_field(path: str, ok: Annotated[Ok, Field(default=Resolve(ask))]) -> str:
        return path

    def in_a_nested_model(order: Order) -> str:
        return order.path

    def deeper_in_nested_models(outer: Outer) -> str:
        return "x"

    def in_a_dataclass(plain: Plain) -> str:
        return "x"

    async def in_an_async_tool(path: str, ok: Annotated[Ok, Resolve(ask)]) -> str:
        return path

    class CallableTool:
        __name__ = "callable_tool"

        def __call__(self, path: str, ok: Annotated[Ok, Resolve(ask)]) -> str:
            return path

    def a_request_as_a_default(path: str, ok: Ok = Elicit("Sure?", Ok)) -> str:  # type: ignore[assignment]  # noqa: B008
        return path

    forms = [
        annotated,
        in_a_union,
        in_a_list,
        as_a_default,
        in_a_field_default,
        in_an_annotated_field,
        in_a_nested_model,
        deeper_in_nested_models,
        in_a_dataclass,
        in_an_async_tool,
        CallableTool(),
        a_request_as_a_default,
    ]
    return forms, worked


FORMS = (
    "annotated in_a_union in_a_list as_a_default in_a_field_default in_an_annotated_field "
    "in_a_nested_model deeper_in_nested_models in_a_dataclass in_an_async_tool callable_tool "
    "a_request_as_a_default"
).split()

#: The forms the SDK itself turns away when the tool is added.
SDK_REFUSES = ("in_a_union", "in_a_list")
#: The forms whose value the SDK works out by asking the client.
ASKS = ("annotated", "in_an_async_tool", "callable_tool")


def _form(name):
    forms, worked = _resolver_forms()
    return forms[FORMS.index(name)], worked


def _tool_names(server):
    async def go():
        async with connect(server) as client:
            return [t.name for t in (await client.list_tools()).tools]

    return asyncio.run(go())


def _add(server, fn, how):
    if how == "decorator":
        server.tool(name="t")(fn)
    else:
        server.add_tool(fn, name="t")


def _resolver_call(server, mode, meta, arguments=None):
    """Call ``t`` once, answering yes to anything the server asks: ``(the
    result, how many times the client was asked)``."""
    asked = []

    async def yes(context, params):
        asked.append(params)
        return types.ElicitResult(action="accept", content={"sure": True})

    async def go():
        async with connect(server, mode=mode, elicitation_callback=yes) as client:
            given = arguments or {"path": "a"}
            if mode == "legacy":
                return await client.call_tool("t", given, meta=meta)
            return await client.session.call_tool("t", given, meta=meta, allow_input_required=True)

    return asyncio.run(go()), len(asked)


_ARGUMENTS = {
    "in_a_nested_model": {"order": {"path": "a", "ok": {"sure": True}}},
    "deeper_in_nested_models": {"outer": {"orders": []}},
    "in_a_dataclass": {"plain": {"ok": {"sure": True}}},
}


@only_v2
@pytest.mark.parametrize("form", [f for f in FORMS if f not in SDK_REFUSES])
@pytest.mark.parametrize("how", ["decorator", "add_tool"])
@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
def test_a_value_the_sdk_works_out_is_worked_out_after_the_check(form, how, mode):
    """A value the SDK works out for a tool (``Annotated[T, Resolve(...)]``)
    is worked out after the call is checked: an unsigned call works nothing
    out and asks nothing. The value stays outside what is signed."""
    fn, worked = _form(form)
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did))
    _add(server, fn, how)
    assert _tool_names(server) == ["t"]
    arguments = _ARGUMENTS.get(form, {"path": "a"})
    refused, asked = _resolver_call(server, mode, None, arguments)
    assert is_error(refused) and refusal(refused) == "no credential"
    assert worked == [] and asked == 0
    meta = {META_KEY: signed_args(signer, "t", arguments)}
    signed, asked = _resolver_call(server, mode, meta, arguments)
    if form not in ASKS:
        assert not is_error(signed), signed.content[0].text
        assert worked == [] and asked == 0
    elif mode == "legacy":
        assert not is_error(signed), signed.content[0].text
        assert worked == ["a"] and asked == 1
    else:
        assert isinstance(signed, types.InputRequiredResult)
        assert worked == ["a"]


@only_v2
@pytest.mark.parametrize("form", SDK_REFUSES)
def test_a_form_the_sdk_turns_away_is_turned_away_when_added(form):
    fn, worked = _form(form)
    did, _signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did))
    with pytest.raises(Exception, match="Resolve"):
        server.add_tool(fn, name="t")
    assert _tool_names(server) == []
    assert worked == []


@only_v2
def test_a_prebuilt_tool_with_a_value_the_sdk_works_out_is_checked_first():
    from mcp.server.mcpserver.tools import Tool

    fn, worked = _form("annotated")
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did), tools=[Tool.from_function(fn, name="t")])
    refused, asked = _resolver_call(server, "legacy", None)
    assert is_error(refused) and refusal(refused) == "no credential"
    assert worked == [] and asked == 0
    signed, asked = _resolver_call(
        server, "legacy", {META_KEY: signed_args(signer, "t", {"path": "a"})}
    )
    assert not is_error(signed), signed.content[0].text
    assert worked == ["a"] and asked == 1


@only_v2
def test_an_unprotected_tool_may_have_one():
    fn, _worked = _form("annotated")
    did, _signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did))
    server.add_tool(fn, name="t", unprotected=True)
    assert _tool_names(server) == ["t"]


def test_a_tool_with_nothing_worked_out_first_is_unaffected():
    """Context, Field metadata, defaults, models and lists: all sent by the
    client or given by the SDK's own Context, so the tool registers and runs."""
    from typing import Annotated, List, Optional

    from pydantic import BaseModel, Field

    class Order(BaseModel):
        path: str
        count: int = 1

    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did))
    ran = []

    @server.tool()
    def place(
        order: Order,
        ctx: Context,
        note: Annotated[str, Field(description="a note")] = "",
        tags: Optional[List[str]] = None,
    ) -> str:
        ran.append((order.path, order.count, note, tags))
        return "placed"

    async def go(meta):
        async with connect(server) as client:
            listed = {t.name: t for t in (await client.list_tools()).tools}
            names = set(input_schema(listed["place"])["properties"])
            assert names == {"order", "note", "tags", "credential"}
            return await client.call_tool("place", {"order": {"path": "a"}}, meta=meta)

    good = signed_args(signer, "place", {"order": {"path": "a"}})
    result = asyncio.run(go({META_KEY: good}))
    assert not is_error(result), result.content[0].text
    assert ran == [("a", 1, "", None)]


@only_v2
def test_nothing_in_a_tool_runs_for_an_unsigned_call(asking):
    """A tool that does its asking in its body: an unsigned call is refused,
    the body never runs, and the client is never asked anything."""
    server, _sign, ran = asking
    asked = []

    async def yes(context, params):
        asked.append(params)
        return types.ElicitResult(action="accept", content={})

    async def go():
        async with connect(server, elicitation_callback=yes) as client:
            return await client.call_tool("delete_file", {"path": "a"})

    result = asyncio.run(go())
    assert is_error(result) and refusal(result) == "no credential"
    assert ran == [] and asked == []


@only_v2
@pytest.mark.parametrize("mode", ["legacy", "2026-07-28"])
def test_a_server_guarded_after_it_was_built_checks_before_any_resolver(mode):
    """guard_server checks each call before the SDK runs anything, resolvers
    included: an unsigned call works nothing out and asks nothing."""
    from typing import Annotated

    from mcp.server.mcpserver import Elicit, Resolve
    from pydantic import BaseModel

    class Ok(BaseModel):
        sure: bool = True

    worked, ran, asked = [], [], []

    def ask(path: str):
        worked.append(path)
        return Elicit(f"Delete {path}?", Ok)

    sdk = SdkServer(TARGET)

    @sdk.tool()
    def delete_file(path: str, ok: Annotated[Ok, Resolve(ask)]) -> str:
        ran.append(path)
        return f"deleted {path}"

    did, signer = identity()
    guard_server(sdk, guard=make_guard(did))

    async def yes(context, params):
        asked.append(params)
        return types.ElicitResult(action="accept", content={"sure": True})

    async def go(meta):
        async with connect(sdk, mode=mode, elicitation_callback=yes) as client:
            if mode == "legacy":
                return await client.call_tool("delete_file", {"path": "a"}, meta=meta)
            return await client.session.call_tool(
                "delete_file", {"path": "a"}, meta=meta, allow_input_required=True
            )

    refused = asyncio.run(go(None))
    assert is_error(refused) and refusal(refused) == "no credential"
    assert worked == [] and asked == [] and ran == []
    signed = asyncio.run(go({META_KEY: signed_args(signer, "delete_file", {"path": "a"})}))
    if mode == "legacy":
        assert not is_error(signed), signed.content[0].text
        assert worked == ["a"] and len(asked) == 1 and ran == ["a"]
    else:
        assert isinstance(signed, types.InputRequiredResult)
        assert worked == ["a"] and ran == []


# -- vouch connect, between a 2026-07-28 client and the server ---------------------------------


ASKING_SERVER = """
from vouch.guard.mcp import FastMCP
from mcp.server.mcpserver import Context
import mcp.types as types

mcp = FastMCP("files")


@mcp.tool(resource="reports/{path}")
def delete_report(path: str, ctx: Context) -> "str | types.InputRequiredResult":
    if "ok" not in (ctx.input_responses or {}):
        with open("asked", "a") as log:
            log.write(path + "\\n")
        ask = types.ElicitRequestFormParams(
            message=f"Delete {path}?", requested_schema={"type": "object", "properties": {}}
        )
        return types.InputRequiredResult(
            input_requests={"ok": types.ElicitRequest(params=ask)}, request_state="1"
        )
    with open("deleted", "a") as log:
        log.write(path + "\\n")
    return f"deleted {path}"


mcp.run()
"""


@only_v2
def test_connect_signs_each_round_for_a_client_with_no_handshake(tmp_path, monkeypatch):
    import inspect

    from mcp import Client, StdioServerParameters
    from test_connect import Place

    if "StdioServerParameters" not in str(inspect.signature(Client)):
        pytest.skip("this mcp's Client cannot start a program (mcp 2.1 and later can)")

    from vouch import autosign

    autosign.reset_default_signer()
    place = Place(tmp_path, monkeypatch)
    place.hand(action=["delete_report"])
    (place.server / "server.py").write_text(ASKING_SERVER)
    from vouch.cli import main as cli_main

    assert cli_main(["connect", "--save", *place.command]) == 0

    async def yes(context, params):
        return types.ElicitResult(action="accept", content={})

    async def go():
        import os

        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "vouch.cli", "connect", "files"],
            env=dict(os.environ),
        )
        async with Client(parameters, mode="2026-07-28", elicitation_callback=yes) as client:
            listed = {t.name: t for t in (await client.list_tools()).tools}
            shown = json.dumps(input_schema(listed["delete_report"]))
            assert "credential" not in shown
            return await client.call_tool("delete_report", {"path": "q3"})

    try:
        result = asyncio.run(asyncio.wait_for(go(), 60))
    finally:
        autosign.reset_default_signer()
    assert not is_error(result), result.content[0].text
    assert result.content[0].text == "deleted q3"
    assert (place.server / "asked").read_text() == "q3\n"
    assert (place.server / "deleted").read_text() == "q3\n"
