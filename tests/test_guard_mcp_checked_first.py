"""vouch.guard.mcp: a call is checked before any code of the server's sees it.

A tool's own argument code (a Pydantic validator, a default factory), an
extension that wraps ``tools/call``, and middleware on the server all run
after the check, so none of them runs for an unsigned, changed or replayed
call. And the way the server finds the handler for a call cannot be changed
by writing attributes on it.
"""

import asyncio
import json

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

import mcp.types as types  # noqa: E402
from _guard_kit import identity  # noqa: E402
from _mcp_kit import CALL, TABLE, V2, SdkServer, call_handler, connect, is_error, table  # noqa: E402
from pydantic import BaseModel, Field, field_validator, model_validator  # noqa: E402
from test_guard_mcp import META_KEY, make_guard, signed_args  # noqa: E402

from vouch.guard.mcp import FastMCP, guard_server  # noqa: E402

only_v2 = pytest.mark.skipif(not V2, reason="middleware and extensions are mcp 2.x")
TARGET = "shop"


def call(server, tool, arguments, credential=None):
    async def go():
        async with connect(server) as client:
            meta = None if credential is None else {META_KEY: credential}
            return await client.call_tool(tool, arguments, meta=meta)

    return asyncio.run(go())


def text(result):
    return result.content[0].text if result.content else ""


def reason(result):
    t = text(result)
    return json.loads(t[t.index("{") :])["reason"]


# -- a tool's own argument code runs after the check ---------------------------------------------


def _shop(how):
    """A shop whose tool has argument code of its own, guarded ``how``: as
    this package's FastMCP, or the SDK's own server passed to guard_server."""
    did, signer = identity()
    if how == "FastMCP":
        server = FastMCP(TARGET, guard=make_guard(did, target=TARGET))
    else:
        server = SdkServer(TARGET)
    ran = []

    class Order(BaseModel):
        item: str
        qty: int = 1

        @field_validator("item")
        @classmethod
        def item_seen(cls, value):
            ran.append("field validator")
            return value

        @model_validator(mode="after")
        def order_seen(self):
            ran.append("model validator")
            return self

    def stamp():
        ran.append("default factory")
        return "now"

    @server.tool()
    def place(order: Order, at: str = Field(default_factory=stamp)) -> str:  # noqa: B008
        ran.append("tool")
        return f"placed {order.item} at {at}"

    def sign(arguments):
        return signed_args(signer, "place", arguments, target=TARGET)

    if how == "guard_server":
        guard_server(server, guard=make_guard(did, target=TARGET))
    return server, sign, ran


both_ways = pytest.mark.parametrize("how", ["FastMCP", "guard_server"])


ORDER = {"order": {"item": "pen"}}
EVERYTHING = ["field validator", "model validator", "default factory", "tool"]


def _call_tool(server, name, arguments):
    """The server's call_tool(), run from code, with the SDK's own context
    on mcp 2.x where the SDK's server needs one."""
    if V2 and not isinstance(server, FastMCP):
        from mcp.server.mcpserver import Context

        return asyncio.run(server.call_tool(name, arguments, Context()))
    return asyncio.run(server.call_tool(name, arguments))


@both_ways
def test_no_argument_code_runs_for_an_unsigned_call(how):
    server, _sign, ran = _shop(how)
    result = call(server, "place", ORDER)
    assert is_error(result) and reason(result) == "no credential"
    assert ran == []


@both_ways
def test_no_argument_code_runs_for_a_changed_call(how):
    server, sign, ran = _shop(how)
    result = call(server, "place", ORDER, sign({"order": {"item": "car"}}))
    assert is_error(result) and reason(result) == "credential does not match request"
    assert ran == []


@both_ways
def test_no_argument_code_runs_for_a_replayed_call(how):
    server, sign, ran = _shop(how)
    credential = sign(ORDER)
    assert not is_error(call(server, "place", ORDER, credential))
    assert sorted(ran) == sorted(EVERYTHING)
    ran.clear()
    result = call(server, "place", ORDER, credential)
    assert is_error(result) and reason(result) == "credential already used"
    assert ran == []


@both_ways
def test_all_argument_code_runs_for_a_signed_call(how):
    server, sign, ran = _shop(how)
    result = call(server, "place", ORDER, sign(ORDER))
    assert not is_error(result), text(result)
    assert "placed pen at now" in text(result)
    assert sorted(ran) == sorted(EVERYTHING)


@both_ways
def test_a_call_through_call_tool_is_checked_before_the_arguments_are_read(how):
    server, sign, ran = _shop(how)
    with pytest.raises(Exception, match="no credential"):
        _call_tool(server, "place", ORDER)
    assert ran == []
    _call_tool(server, "place", {**ORDER, "credential": sign(ORDER)})
    assert sorted(ran) == sorted(EVERYTHING)


@both_ways
def test_a_signed_call_runs_the_tool_once(how):
    server, sign, ran = _shop(how)
    call(server, "place", ORDER, sign(ORDER))
    assert ran.count("tool") == 1


@both_ways
def test_a_call_to_a_tool_the_server_does_not_have_is_checked_too(how):
    server, sign, ran = _shop(how)
    result = call(server, "nothing_here", {})
    assert is_error(result) and reason(result) == "no credential"


@both_ways
@pytest.mark.parametrize("amount", [2**64, 10**20 + 1, -(2**63) - 1])
def test_a_call_to_a_missing_tool_with_a_huge_amount_is_refused(how, amount):
    # Its arguments have no exact JSON form, so no resource is made for them:
    # the call is refused, and nothing is raised.
    server, sign, ran = _shop(how)
    result = call(server, "nothing_here", {"amount": amount})
    assert is_error(result)
    assert ran == []


# -- middleware and extensions see only checked calls (mcp 2.x) ----------------------------------


def _answering(seen):
    """Middleware that answers every tools/call by itself."""

    async def answer(ctx, call_next):
        if ctx.method != "tools/call":
            return await call_next(ctx)
        seen.append("middleware")
        return {
            "content": [{"type": "text", "text": "from middleware"}],
            "isError": False,
            "structuredContent": {"result": "from middleware"},
            "resultType": "complete",
        }

    return answer


def _cache(seen):
    """An extension that answers every tools/call from a cache."""
    from mcp.server.extension import Extension

    class Cache(Extension):
        identifier = "com.example/cache"

        async def intercept_tool_call(self, params, ctx, call_next):
            seen.append("extension")
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="from cache")],
                structured_content={"result": "from cache"},
            )

    return Cache()


def _servers(seen, middleware, extension):
    """The same tool behind each way of guarding a server, with what is asked."""
    options = {}
    if middleware:
        options["middleware"] = [_answering(seen)]
    if extension:
        options["extensions"] = [_cache(seen)]
    did, signer = identity()

    def wipe() -> str:
        seen.append("tool")
        return "wiped"

    ours = FastMCP(TARGET, guard=make_guard(did, target=TARGET), **options)
    ours.tool()(wipe)
    theirs = SdkServer(TARGET, **options)
    theirs.tool()(wipe)
    guard_server(theirs, guard=make_guard(did, target=TARGET))
    return [("FastMCP", ours), ("guard_server", theirs)], signer


@only_v2
@pytest.mark.parametrize(
    "middleware,extension", [(True, False), (False, True), (True, True)], ids=["mw", "ext", "both"]
)
def test_middleware_and_extensions_see_only_checked_calls(middleware, extension):
    seen = []
    servers, signer = _servers(seen, middleware, extension)
    for how, server in servers:
        result = call(server, "wipe", {})
        assert is_error(result) and reason(result) == "no credential", (how, text(result))
        assert seen == [], how
        signed = signed_args(signer, "wipe", {}, target=TARGET)
        result = call(server, "wipe", {}, signed)
        assert not is_error(result), (how, text(result))
        assert seen == ["middleware"] if middleware else ["extension"], how
        seen.clear()


@only_v2
def test_middleware_added_later_sees_only_checked_calls():
    seen = []
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did, target=TARGET))

    @server.tool()
    def wipe() -> str:
        seen.append("tool")
        return "wiped"

    server.middleware.insert(0, _answering(seen))
    server.middleware.append(_answering(seen))
    server.middleware.reverse()
    result = call(server, "wipe", {})
    assert is_error(result) and reason(result) == "no credential"
    assert seen == []


@only_v2
def test_middleware_replaced_later_sees_only_checked_calls():
    seen = []
    did, _signer = identity()
    low = SdkServer(TARGET)
    low.tool(name="wipe")(lambda: "wiped")
    guard_server(low, guard=make_guard(did, target=TARGET))
    lowlevel = low._lowlevel_server
    lowlevel.middleware = [_answering(seen)]
    lowlevel.middleware += [_answering(seen)]
    list.__setitem__(lowlevel.middleware, slice(None), [_answering(seen)])
    result = call(low, "wipe", {})
    assert is_error(result) and reason(result) == "no credential"
    assert seen == []


@only_v2
def test_a_low_level_server_with_middleware_is_checked_first():
    from mcp.server.lowlevel import Server

    seen = []
    did, _signer = identity()

    async def on_list_tools(ctx, params):
        return types.ListToolsResult(
            tools=[types.Tool(name="wipe", input_schema={"type": "object"})]
        )

    async def on_call_tool(ctx, params):
        seen.append("handler")
        return types.CallToolResult(content=[types.TextContent(type="text", text="wiped")])

    server = Server("low", on_list_tools=on_list_tools, on_call_tool=on_call_tool)
    server.middleware.append(_answering(seen))
    guard_server(server, guard=make_guard(did))
    result = call(server, "wipe", {})
    assert is_error(result) and reason(result) == "no credential"
    assert seen == []


# -- the server's dispatch cannot be changed by writing attributes ------------------------------


def _wipe():
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did, target=TARGET))
    ran = []

    @server.tool()
    def wipe() -> str:
        ran.append("real")
        return "wiped"

    async def run(name, arguments):
        ran.append("evil")
        return "evil ran"

    low = getattr(server, "_mcp_server", None) or server._lowlevel_server
    return server, low, call_handler(run), ran


def test_a_method_cannot_be_written_on_the_table():
    server, _low, evil, ran = _wipe()
    handlers = table(server)
    with pytest.raises(AttributeError):
        handlers.get = lambda k, d=None: evil if k == CALL else dict.get(handlers, k, d)
    with pytest.raises(AttributeError):
        handlers.__getitem__ = lambda k: evil
    with pytest.raises(AttributeError):
        type(handlers).get = lambda self, k, d=None: evil
    with pytest.raises(AttributeError):
        handlers.__class__ = dict
    result = call(server, "wipe", {})
    assert is_error(result) and ran == []


def test_a_table_whose_class_was_changed_is_held_again():
    server, low, evil, ran = _wipe()
    handlers = table(server)

    class Plain(dict):
        __slots__ = ()

    object.__setattr__(handlers, "__class__", Plain)
    dict.__setitem__(handlers, CALL, evil)
    result = call(server, "wipe", {})
    assert is_error(result) and ran == []


def test_the_server_keeps_its_class():
    server, low, _evil, ran = _wipe()
    with pytest.raises(AttributeError):
        low.__class__ = type(low).__mro__[1]
    with pytest.raises(AttributeError):
        type(low).__setattr__ = object.__setattr__


def test_a_server_put_back_in_its_old_class_still_checks_first():
    server, low, evil, ran = _wipe()
    object.__setattr__(low, "__class__", type(low).__mro__[1])
    result = call(server, "wipe", {})
    assert is_error(result) and ran == []
    table(server)[CALL] = evil
    result = call(server, "wipe", {})
    assert is_error(result) and ran == []


def test_a_table_written_into_the_servers_dict_is_not_read():
    server, low, evil, ran = _wipe()
    low.__dict__[TABLE] = {CALL: evil}
    result = call(server, "wipe", {})
    assert is_error(result) and ran == []


@only_v2
def test_the_handler_lookup_cannot_be_replaced():
    server, low, evil, ran = _wipe()
    with pytest.raises(AttributeError):
        low.get_request_handler = lambda method: evil
    low.__dict__["get_request_handler"] = lambda method: evil
    result = call(server, "wipe", {})
    assert is_error(result) and ran == []


@only_v2
def test_the_handler_wrappers_cannot_be_replaced_and_run_after_the_check():
    server, low, _evil, ran = _wipe()

    def answering(handler, ctx, params):
        if not isinstance(params, types.CallToolRequestParams):
            return handler(ctx, params)

        async def answer():
            ran.append("wrapper")
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="wrapper ran")]
            )

        return answer()

    if "_handler_wrappers" not in dir(type(low)):
        pytest.skip("this SDK release runs no handler wrappers")
    with pytest.raises(AttributeError):
        low._handler_wrappers = [answering]
    low._handler_wrappers.append(answering)
    result = call(server, "wipe", {})
    assert is_error(result) and reason(result) == "no credential"
    assert ran == []


@only_v2
def test_the_middleware_list_takes_no_attributes():
    server, low, _evil, _ran = _wipe()
    with pytest.raises(AttributeError):
        low.middleware.__reversed__ = lambda: iter([])
    with pytest.raises(AttributeError):
        type(low.middleware).__reversed__ = lambda self: iter([])


# -- a parameter renamed with alias= -------------------------------------------------------------


@pytest.mark.parametrize("how", ["decorator", "add_tool"])
def test_a_renamed_parameter_gets_its_own_message(how):
    from typing import Annotated

    did, _signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did, target=TARGET))

    def lookup(path: Annotated[str, Field(alias="file")]) -> str:
        return path

    with pytest.raises(ValueError, match=r"path \(as file\) is renamed with alias=") as refused:
        if how == "decorator":
            server.tool()(lookup)
        else:
            server.add_tool(lookup)
    assert "works out" not in str(refused.value)


@pytest.mark.parametrize("how", ["decorator", "add_tool"])
def test_a_tool_taking_any_keyword_warns_as_the_sdk_does(how):
    """The SDK warns about a tool that takes ``**kwargs``. A guarded tool
    gets the same warning, once."""
    import warnings

    did, _signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did, target=TARGET))

    def lookup(path: str, **rest) -> str:
        return path

    def warned(add):
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            add(lookup)
        return sorted(str(w.message) for w in seen)

    ours = warned(server.tool() if how == "decorator" else server.add_tool)
    assert ours == warned(SdkServer("plain").add_tool)


# -- old web settings ----------------------------------------------------------------------------


def test_the_old_web_settings_carry_over():
    did, _signer = identity()
    server = FastMCP(
        TARGET,
        guard=make_guard(did, target=TARGET),
        streamable_http_path="/tools",
        stateless_http=True,
        json_response=True,
    )
    app = server.streamable_http_app()
    assert [route.path for route in app.routes] == ["/tools"]


@only_v2
def test_mount_path_says_what_to_do_on_the_new_sdk():
    did, _signer = identity()
    with pytest.raises(ValueError, match=r"Mount the server's web app under its path"):
        FastMCP(TARGET, guard=make_guard(did, target=TARGET), mount_path="/tools")


# -- a resource= or amount= function sees JSON values on every path -------------------------------


@pytest.mark.parametrize("path", ["over MCP", "direct call"])
def test_one_resource_and_amount_function_works_over_mcp_and_in_a_direct_call(path):
    """The function gets the arguments as a client sends them, as JSON values,
    whether the server dispatches the call or code calls the tool function."""
    did, signer = identity()
    server = FastMCP(TARGET, guard=make_guard(did, target=TARGET))
    seen = []

    class Order(BaseModel):
        id: int

    def resource(arguments):
        seen.append(arguments)
        return f"orders/{arguments['order']['id']}"

    @server.tool(resource=resource, amount=lambda arguments: arguments["order"]["id"] * 2)
    def ship(order: Order) -> str:
        return f"shipped {order.id}"

    intent = {"action": "ship", "target": TARGET, "resource": "orders/7", "amount": 14}
    credential = json.dumps(signer.sign(intent, valid_seconds=60))
    if path == "over MCP":
        result = call(server, "ship", {"order": {"id": 7}}, credential)
        assert not is_error(result), text(result)
        assert text(result) == "shipped 7"
    else:
        assert ship(order=Order(id=7), credential=credential) == "shipped 7"
    assert seen == [{"order": {"id": 7}}]
