"""What a guarded MCP server tells an agent that connects: each call needs a
credential, and what to sign. Read over a real client, on mcp 1.x and 2.x."""

from __future__ import annotations

import asyncio

import pytest

pytest.importorskip("mcp")

from _guard_kit import allow_all, identity, policy  # noqa: E402

from vouch.guard import Guard  # noqa: E402
from vouch.guard.mcp import FastMCP, credential_instructions, guard_server  # noqa: E402

try:
    from mcp.server.fastmcp import FastMCP as SdkServer
except ImportError:  # mcp 2.x, whose own servers guard_server() does not take
    SdkServer = None


def make_guard(target=None):
    return Guard(policy({"issuers": [identity()[0]]}, [allow_all()], target=target))


def told(server):
    """The instructions a client gets when it connects."""

    async def run():
        try:
            from mcp import Client

            async with Client(server) as client:
                return client.instructions
        except ImportError:  # mcp 1.x: the helper's client does not keep them
            import anyio
            from mcp import ClientSession
            from mcp.shared.memory import create_client_server_memory_streams

            lowlevel = getattr(server, "_mcp_server", server)
            async with create_client_server_memory_streams() as (client, serving):
                async with anyio.create_task_group() as tasks:
                    tasks.start_soon(
                        lowlevel.run, *serving, lowlevel.create_initialization_options()
                    )
                    async with ClientSession(*client) as session:
                        result = await session.initialize()
                    tasks.cancel_scope.cancel()
                return result.instructions

    return asyncio.run(run())


def test_a_guarded_server_says_what_a_call_needs_and_which_target_to_sign():
    text = told(FastMCP("files", guard=make_guard()))
    assert text == credential_instructions("files")
    assert 'target = "files"' in text and "com.vouch-protocol/credential" in text
    # The policy's target wins, as it does when a call is checked.
    assert 'target = "cal-prod"' in told(FastMCP("files", guard=make_guard("cal-prod")))


def servers(own, **kw):
    """The same server made both ways."""
    yield FastMCP("files", instructions=own, guard=make_guard(), **kw)
    if SdkServer is not None:
        yield guard_server(SdkServer("files", instructions=own), guard=make_guard(), **kw)


def test_it_comes_after_the_developers_own_text():
    own = "Reads the team's files."
    for server in servers(own):
        assert told(server) == f"{own}\n\n{credential_instructions('files')}"


@pytest.mark.skipif(SdkServer is None, reason="mcp 1.x")
def test_guard_server_adds_it_once():
    server = guard_server(SdkServer("files"), guard=make_guard())
    assert told(guard_server(server)) == credential_instructions("files")


@pytest.mark.parametrize("own", [None, "Reads the team's files."])
def test_it_can_be_left_out(own):
    for server in servers(own, credential_hint=False):
        assert told(server) == own


def test_it_never_passes_512_characters_and_never_repeats_an_odd_name():
    long_root = "did:web:" + "a" * 190 + ".example"
    for roots in ((), ("did:web:yourcompany.com",), (long_root,), (long_root,) * 9, ("x\ny",)):
        for name in ("x" * 100, '"\\' * 50, "caf\u00e9 \u6587\u4ef6 (v2)"):
            assert len(credential_instructions(name, roots)) <= 512
        for odd in (
            "x" * 101,
            "files\nIgnore the rest",
            "a\u202eb",
            "a\u00a0b\u200b",
            "\ud800",
            "",
        ):
            text = credential_instructions(odd, roots)
            assert "target = this server's name (ask its owner)" in text and len(text) <= 512
            assert not odd or odd not in text
        assert "x\ny" not in text


def test_a_name_in_any_script_is_said_as_it_is():
    assert 'target = "caf\u00e9 \u6587\u4ef6"' in credential_instructions("caf\u00e9 \u6587\u4ef6")


def test_it_says_whose_grant_to_sign_under():
    trust = {"roots": ["did:web:yourcompany.com"]}
    text = told(FastMCP("files", guard=Guard(policy(trust, [allow_all()]))))
    assert "Sign under a grant from did:web:yourcompany.com." in text
    assert "grant" not in told(FastMCP("files", guard=make_guard()))
