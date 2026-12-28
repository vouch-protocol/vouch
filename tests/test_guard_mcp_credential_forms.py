"""The `credential` argument of a guarded MCP tool: sent as text or as the JSON
object itself, and never confused with an argument of the tool's own. Runs on
mcp 1.x and 2.x, over a real client."""

from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp")

from _guard_kit import identity, policy  # noqa: E402
from _mcp_kit import SdkServer, connect, is_error, lowlevel_server  # noqa: E402

from vouch.crypto import jcs  # noqa: E402
from vouch.guard import Guard  # noqa: E402
from vouch.guard.mcp import FastMCP, guard_server  # noqa: E402
from vouch.replay import MemoryNonceTracker  # noqa: E402

META_KEY = "com.vouch-protocol/credential"
READ = {"path": "reports/q3"}


def make_guard(did, **sections):
    sections.setdefault("checks", {"revocation": False})
    rules = [{"did": did, "allow": [{"action": "*", "resource": "**"}]}]
    return Guard(
        policy({"issuers": [did]}, rules, target="files", **sections),
        replay_store=MemoryNonceTracker(),
    )


def sign(signer, tool, args):
    return signer.sign(
        {"action": tool, "target": "files", "resource": jcs.canonicalize_str(args)},
        valid_seconds=60,
    )


def over_mcp(server, tool, arguments, meta=None):
    """``(refused, text)`` of one call through an in-memory client."""

    async def run():
        async with connect(server) as session:
            kw = {} if meta is None else {"meta": meta}
            result = await session.call_tool(tool, arguments, **kw)
            schemas = {t.name: t for t in (await session.list_tools()).tools}
            return result, schemas

    result, schemas = asyncio.run(run())
    return is_error(result), result.content[0].text if result.content else "", schemas


def refusal(text):
    return json.loads(text[text.index("{") :])


@pytest.fixture
def files():
    did, signer = identity()
    server = FastMCP("files", guard=make_guard(did))
    ran = []

    @server.tool()
    def read_file(path: str) -> str:
        ran.append(path)
        return f"contents of {path}"

    return server, signer, ran


@pytest.mark.parametrize("form", [json.dumps, lambda c: json.dumps(c, indent=2), lambda c: c])
def test_a_credential_is_taken_as_text_or_as_the_object(files, form):
    server, signer, ran = files
    sent = {**READ, "credential": form(sign(signer, "read_file", READ))}
    refused, text, _ = over_mcp(server, "read_file", sent)
    assert (refused, text) == (False, "contents of reports/q3") and ran == ["reports/q3"]
    # The same credential a second time, in the other form, is still the same one.
    refused, text, _ = over_mcp(server, "read_file", sent)
    assert refused and refusal(text)["reason"] == "credential already used"


def test_an_object_with_letters_outside_ascii_verifies(files):
    server, signer, _ = files
    args = {"path": "बैठक/été/日本"}
    sent = {**args, "credential": sign(signer, "read_file", args)}
    refused, text, _ = over_mcp(server, "read_file", sent)
    assert (refused, text) == (False, "contents of बैठक/été/日本")


@pytest.mark.parametrize(
    "sent, reason, detail",
    [
        ({}, "no credential", None),
        ({"credential": None}, "no credential", None),
        ({"credential": ""}, "no credential", None),
        ({"credential": "{nope"}, "credential not readable", "not valid JSON"),
        ({"credential": []}, "credential not readable", "credential must be a JSON object"),
        ({"credential": 7}, "credential not readable", "credential must be a JSON object"),
        ({"credential": False}, "credential not readable", "credential must be a JSON object"),
        ({"credential": {}}, "credential did not verify", "no issuer"),
    ],
)
def test_what_else_may_come_in_the_argument(files, sent, reason, detail):
    server, _, ran = files
    refused, text, _ = over_mcp(server, "read_file", {**READ, **sent})
    payload = refusal(text)
    assert refused and (payload["reason"], payload.get("detail")) == (reason, detail)
    assert ran == []


def test_the_published_argument_stays_an_optional_string(files):
    server, _, _ = files
    _, _, tools = over_mcp(server, "read_file", READ)
    tool = tools["read_file"]
    schema = getattr(tool, "inputSchema", None) or tool.input_schema
    assert schema["properties"]["credential"]["type"] == "string"
    assert "credential" not in schema["required"]


def test_meta_wins_over_a_made_up_argument(files):
    server, signer, ran = files
    for made_up in ("please", {"token": "made up"}, 3):
        meta = {META_KEY: sign(signer, "read_file", READ)}
        refused, text, _ = over_mcp(server, "read_file", {**READ, "credential": made_up}, meta)
        assert not refused, text
    assert len(ran) == 3


def test_a_guarded_tool_cannot_have_a_credential_argument_of_its_own():
    did, signer = identity()
    server = FastMCP("files", guard=make_guard(did))

    def login(user: str, credential: str) -> str:
        return f"{user} {credential}"

    for register in (server.tool(), server.add_tool):
        with pytest.raises(ValueError, match="tool 'login' has a `credential` argument of its own"):
            register(login)
    server.tool(unprotected=True)(login)
    refused, text, _ = over_mcp(server, "login", {"user": "ram", "credential": "pw"})
    assert (refused, text) == (False, "ram pw")

    # A tool this package guarded already is recognised first: moving it to
    # another server is not mistaken for an argument of its own.
    @server.tool()
    def ping() -> str:
        return "pong"

    other = FastMCP("files", guard=make_guard(did))
    other.add_tool(ping)
    refused, text, _ = over_mcp(other, "ping", {"credential": sign(signer, "ping", {})})
    assert (refused, text) == (False, "pong")


def _sdk_server():
    got = []
    server = SdkServer("files")

    @server.tool()
    def login(user: str, credential: str = "none") -> str:
        got.append(credential)
        return f"{user} {credential}"

    @server.tool()
    def read_file(path: str) -> str:
        return path

    return server, got


def _lowlevel_server():
    import mcp.types as types

    got = []

    async def tools():
        text = {"type": "string"}
        login = {"type": "object", "properties": {"user": text, "credential": text}}
        read = {"type": "object", "properties": {"path": text}}
        return [
            types.Tool(name="login", inputSchema=login),
            types.Tool(name="read_file", inputSchema=read),
        ]

    async def run(name, arguments):
        got.append(arguments.get("credential", "none"))
        return [types.TextContent(type="text", text=json.dumps(arguments))]

    return lowlevel_server("files", tools=tools, call=run), got


@pytest.mark.parametrize("build", [_sdk_server, _lowlevel_server])
def test_guard_server_refuses_to_drop_the_tools_own_argument(build):
    did, signer = identity()
    server, got = build()
    guard_server(server, guard=make_guard(did))
    good = sign(signer, "login", {"user": "ram"})

    refused, text, _ = over_mcp(
        server, "login", {"user": "ram", "credential": "pw"}, {META_KEY: good}
    )
    payload = refusal(text)
    assert refused and payload["reason"] == "tool is not protected"
    assert "remove the tool's argument" in payload["detail"] and got == []

    # Nothing was used up, and a call that does not send the argument runs.
    sent = {"user": "ram", "credential": None}
    refused, text, _ = over_mcp(server, "login", sent, {META_KEY: good})
    assert not refused, text
    assert got == ["none"]
    # Sent only as the argument, it is read as the caller's credential.
    refused, text, _ = over_mcp(server, "login", {"user": "ram", "credential": "pw"})
    assert refused and refusal(text)["reason"] == "credential not readable"
    sent = {"user": "ram", "credential": sign(signer, "login", {"user": "ram"})}
    refused, text, _ = over_mcp(server, "login", sent)
    assert not refused, text
    assert got == ["none", "none"]
    # Other tools still take the credential in the argument.
    sent = {**READ, "credential": sign(signer, "read_file", READ)}
    refused, text, _ = over_mcp(server, "read_file", sent)
    assert not refused, text


@pytest.mark.parametrize("falsy", [0, False, [], {}])
@pytest.mark.parametrize("where", ["argument", "_meta"])
@pytest.mark.parametrize("kind", ["FastMCP", "guard_server"])
def test_a_credential_that_is_empty_but_sent_is_not_called_missing(kind, where, falsy):
    did, _ = identity()
    if kind == "FastMCP":
        server = FastMCP("files", guard=make_guard(did))

        @server.tool()
        def read_file(path: str) -> str:
            return path

    else:
        server, _ = _sdk_server()
        guard_server(server, guard=make_guard(did))
    arguments = dict(READ, credential=falsy) if where == "argument" else READ
    meta = {META_KEY: falsy} if where == "_meta" else None
    refused, text, _ = over_mcp(server, "read_file", arguments, meta)
    assert refused and "no credential" not in text
    assert ("no issuer" if falsy == {} else "credential must be a JSON object") in text


def test_a_callable_object_that_is_not_hashable_can_be_a_tool():
    import dataclasses

    @dataclasses.dataclass
    class Reader:
        root: str

        def __call__(self, path: str) -> str:
            return f"{self.root}/{path}"

    did, signer = identity()
    server = FastMCP("files", guard=make_guard(did))
    server.add_tool(Reader("share"), name="read_file")
    assert over_mcp(server, "read_file", READ)[0]
    good = dict(READ, credential=json.dumps(sign(signer, "read_file", READ)))
    assert over_mcp(server, "read_file", good)[:2] == (False, "share/reports/q3")


def test_the_tools_own_argument_refusal_is_in_the_audit_trail(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    did, signer = identity()
    server, got = _lowlevel_server()
    guard = make_guard(did)
    guard_server(server, guard=guard)
    good = sign(signer, "login", {"user": "ram"})
    secret = "4111-1111-1111-1111"
    refused, _text, _ = over_mcp(
        server, "login", {"user": "ram", "credential": secret}, {META_KEY: good}
    )
    assert refused and got == []
    lines = open(guard.audit_path, encoding="utf-8").read().splitlines()
    entries = [json.loads(line) for line in lines]
    assert [(e["action"], e["decision"], e["metadata"]["reason"]) for e in entries] == [
        ("login", "denied", "tool is not protected")
    ]
    assert "resource" not in entries[0] and secret not in "".join(lines)
