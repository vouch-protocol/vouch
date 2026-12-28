"""One way to write an MCP test for both lines of the MCP SDK.

mcp 1.x speaks the protocol up to 2025-11-25; mcp 2.x speaks the 2026-07-28
revision (no ``initialize``, ``server/discover``, multi-round-trip calls) and
still serves older clients. The two differ in names, in how a low-level server
takes its handlers, and in how a client connects in memory. A test imports
what it needs from here and runs on whichever is installed.
"""

from __future__ import annotations

import contextlib
from typing import Any, AsyncIterator, Awaitable, Callable, List, Optional

import mcp.types as types

try:  # mcp 2.x
    from mcp.server import MCPServer as SdkServer
    from mcp.server.mcpserver import Context
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.server.mcpserver.tools import Tool

    V2 = True
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import Context  # type: ignore[no-redef]
    from mcp.server.fastmcp import FastMCP as SdkServer  # type: ignore[no-redef]
    from mcp.server.fastmcp.exceptions import ToolError  # type: ignore[no-redef]
    from mcp.server.fastmcp.tools import Tool  # type: ignore[no-redef]

    V2 = False

from mcp.server.lowlevel import Server

#: The SDK's own high-level server class, under its 1.x name.
SdkFastMCP = SdkServer

#: The key of ``tools/call`` in a low-level server's handler table, and the
#: attribute that holds the table.
CALL = "tools/call" if V2 else types.CallToolRequest
TABLE = "_request_handlers" if V2 else "request_handlers"

__all__ = [
    "CALL",
    "Context",
    "SdkFastMCP",
    "SdkServer",
    "Server",
    "TABLE",
    "Tool",
    "ToolError",
    "V2",
    "call_handler",
    "connect",
    "input_schema",
    "is_error",
    "lowlevel_server",
    "next_cursor",
    "register_call_tool",
    "server_args",
    "structured",
    "table",
]


@contextlib.asynccontextmanager
async def connect(server: Any, **options: Any) -> AsyncIterator[Any]:
    """A client connected in memory to ``server``: a high-level server or a
    low-level one. It has ``call_tool(name, arguments, meta=...)`` and
    ``list_tools()``. On mcp 2.x it speaks the 2026-07-28 revision.
    ``options`` go to the SDK's client, such as ``elicitation_callback=``."""
    if V2:
        from mcp import Client

        async with Client(server, **options) as client:
            yield client
    else:
        from mcp.shared.memory import create_connected_server_and_client_session

        async with create_connected_server_and_client_session(
            getattr(server, "_mcp_server", server), **options
        ) as session:
            yield session


def is_error(result: Any) -> bool:
    """Whether a tool result says it is an error."""
    value = getattr(result, "isError", None)
    return bool(getattr(result, "is_error", None) if value is None else value)


def structured(result: Any) -> Any:
    """A tool result's structured content, or None."""
    value = getattr(result, "structuredContent", None)
    return getattr(result, "structured_content", None) if value is None else value


def input_schema(tool: Any) -> Any:
    """A listed tool's input schema."""
    value = getattr(tool, "inputSchema", None)
    return getattr(tool, "input_schema", None) if value is None else value


def next_cursor(listed: Any) -> Optional[str]:
    """The cursor of the next page of a listing, or None."""
    value = getattr(listed, "nextCursor", None)
    return getattr(listed, "next_cursor", None) if value is None else value


def server_args(**kwargs: Any) -> dict:
    """What a high-level server takes when it is made. On mcp 2.x ``host``,
    ``port`` and ``transport_security`` are given when its web app is made,
    so they are left out here."""
    if V2:
        for name in ("host", "port", "transport_security", "stateless_http", "json_response"):
            kwargs.pop(name, None)
    return kwargs


def table(server: Any) -> Any:
    """A low-level server's request handler table."""
    return getattr(
        getattr(server, "_mcp_server", None) or getattr(server, "_lowlevel_server", None) or server,
        TABLE,
    )


def call_handler(run: Callable[[str, dict], Awaitable[Any]]) -> Any:
    """A ``tools/call`` handler, in the form the installed SDK keeps in its
    table, that awaits ``run(name, arguments)`` and returns what it gives
    (text, or a CallToolResult)."""

    def result(out: Any) -> Any:
        if not isinstance(out, types.CallToolResult):
            out = types.CallToolResult(content=[types.TextContent(type="text", text=str(out))])
        return out

    if V2:
        from mcp.server.lowlevel.server import HandlerEntry

        async def handler(ctx: Any, params: Any) -> Any:
            return result(await run(params.name, dict(params.arguments or {})))

        return HandlerEntry(types.CallToolRequestParams, handler)

    async def handler_v1(request: Any) -> Any:
        params = request.params
        return types.ServerResult(result(await run(params.name, dict(params.arguments or {}))))

    return handler_v1


def register_call_tool(server: Any, run: Callable[[str, dict], Awaitable[Any]]) -> None:
    """Register a ``tools/call`` handler the way the SDK's own API does."""
    if V2:
        entry = call_handler(run)
        server.add_request_handler("tools/call", types.CallToolRequestParams, entry.handler)
        return

    @server.call_tool()
    async def later(name: str, arguments: dict) -> Any:
        out = await run(name, arguments)
        if isinstance(out, types.CallToolResult):
            return out
        return [types.TextContent(type="text", text=str(out))]


def lowlevel_server(
    name: str,
    *,
    tools: Optional[Callable[[], Awaitable[List[Any]]]] = None,
    call: Optional[Callable[[str, dict], Awaitable[Any]]] = None,
    lifespan: Any = None,
    **kwargs: Any,
) -> Any:
    """A low-level SDK server. ``tools()`` returns the listed ``types.Tool``s;
    ``call(name, arguments)`` returns content blocks, text, or a CallToolResult.
    """
    if lifespan is not None:
        kwargs["lifespan"] = lifespan

    def content(out: Any) -> Any:
        if isinstance(out, types.CallToolResult):
            return out
        if isinstance(out, str):
            out = [types.TextContent(type="text", text=out)]
        return out

    if V2:
        if tools is not None:

            async def on_list_tools(ctx: Any, params: Any) -> Any:
                return types.ListToolsResult(tools=list(await tools()))

            kwargs["on_list_tools"] = on_list_tools
        if call is not None:

            async def on_call_tool(ctx: Any, params: Any) -> Any:
                out = content(await call(params.name, dict(params.arguments or {})))
                return (
                    out
                    if isinstance(out, types.CallToolResult)
                    else types.CallToolResult(content=list(out))
                )

            kwargs["on_call_tool"] = on_call_tool
        return Server(name, **kwargs)

    server = Server(name, **kwargs)
    if tools is not None:

        @server.list_tools()
        async def list_tools() -> Any:
            return list(await tools())

    if call is not None:

        @server.call_tool()
        async def call_tool(tool: str, arguments: dict) -> Any:
            return content(await call(tool, arguments))

    return server
