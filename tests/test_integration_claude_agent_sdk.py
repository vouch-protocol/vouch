"""Claude Agent SDK tools signed before they run.

Signed tools are served by the SDK's own in-process MCP server
(``create_sdk_mcp_server``) and called through the bridge the SDK uses to
connect that server to Claude Code, with the same JSON-RPC messages Claude
Code sends (no model call, no CLI). The ``PreToolUse`` hook is called with
the hook input the SDK defines."""

from __future__ import annotations

import pytest

pytest.importorskip("claude_agent_sdk")

from claude_agent_sdk import create_sdk_mcp_server, tool  # noqa: E402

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
from vouch.integrations.claude_agent_sdk import (  # noqa: E402
    SigningRefusedError,
    mcp_server_action,
    sign_tools,
    signing_hook,
)


async def call(tools, name, arguments):
    """Call one tool through the SDK's in-process MCP server, as Claude Code
    does: initialize, then tools/call. Returns the tool result."""
    from claude_agent_sdk._internal.sdk_mcp_bridge import SdkMcpBridge

    server = create_sdk_mcp_server("calendar", tools=tools)
    bridge = SdkMcpBridge("calendar", server["instance"])
    try:
        init = await bridge.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"},
                },
            }
        )
        assert "result" in init, init
        await bridge.handle({"jsonrpc": "2.0", "method": "notifications/initialized"})
        reply = await bridge.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
    finally:
        await bridge.aclose()
    result = reply["result"]
    text = " ".join(c.get("text", "") for c in result["content"])
    return text, result.get("isError", False)


def calendar(ran):
    @tool("read_day", "Read one day of a calendar", {"user": str, "day": str})
    async def read_day(args):
        ran.append(f"{args['user']}/{args['day']}")
        return {"content": [{"type": "text", "text": f"free on {args['day']}"}]}

    return read_day


def payer(paid):
    @tool("pay", "Pay an invoice", {"invoice": str, "total": int})
    async def pay(args):
        paid.append(args["total"])
        return {"content": [{"type": "text", "text": "paid"}]}

    return pay


# identity -----------------------------------------------------------------


async def test_signed_call_is_accepted_and_a_tampered_one_refused():
    agent = party()
    ran, seen = [], []
    tools = sign_tools([calendar(ran)], signer=agent, target="calendar", on_signed=seen.append)
    text, is_error = await call(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"] and text == "free on mon" and not is_error
    intent = seen[0]["credentialSubject"]["intent"]
    assert intent["action"] == "read_day" and intent["target"] == "calendar"
    assert intent["resource"] == call_resource({"user": "alice", "day": "mon"})
    assert check(trusting(agent, "calendar"), seen[0], "calendar").allowed
    assert not check(trusting(agent, "calendar"), tampered(seen[0]), "calendar").allowed


async def test_the_original_tool_is_signed_too_and_resigning_signs_once():
    agent = party()
    ran, seen = [], []
    original = calendar(ran)
    [once] = sign_tools([original], signer=agent, on_signed=seen.append)
    [twice] = sign_tools([once], signer=agent, on_signed=seen.append)
    await original.handler({"user": "alice", "day": "mon"})
    assert len(seen) == 1
    await twice.handler({"user": "alice", "day": "tue"})
    assert len(seen) == 2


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
    await call(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == ["alice/mon"]
    assert check(rooted_at(root, "calendar"), seen[0], "calendar").allowed


# attenuation --------------------------------------------------------------


async def test_a_call_outside_the_grant_is_refused_to_claude():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    text, is_error = await call(tools, "read_day", {"user": "bob", "day": "mon"})
    assert ran == [] and REFUSED in text and is_error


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
    assert (await call(tools, "pay", {"invoice": "1", "total": 60}))[0] == "paid"
    text, _ = await call(tools, "pay", {"invoice": "2", "total": 101})
    assert paid == [60] and REFUSED in text


async def test_an_expired_grant_is_refused():
    root, agent = party(), party()
    ran = []
    tools = sign_tools(
        [calendar(ran)],
        signer=agent,
        parent_credential=expired_grant(root, agent),
        resource="calendar:{user}/{day}",
    )
    text, _ = await call(tools, "read_day", {"user": "alice", "day": "mon"})
    assert ran == [] and "expired" in text


async def test_no_identity_means_the_tool_does_not_run(monkeypatch):
    monkeypatch.setattr("vouch.autosign.resolve_signer", lambda signer=None: None)
    ran = []
    text, _ = await call(sign_tools([calendar(ran)]), "read_day", {"user": "a", "day": "b"})
    assert ran == [] and "no identity" in text


async def test_on_refused_raise_becomes_a_tool_error():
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
        await signed.handler({"user": "bob", "day": "mon"})
    text, is_error = await call([signed], "read_day", {"user": "bob", "day": "mon"})
    assert ran == [] and is_error and "was not run" in text


# PreToolUse hook ----------------------------------------------------------


def pre_tool_use(name, tool_input):
    return {
        "session_id": "s",
        "transcript_path": "/tmp/t",
        "cwd": "/tmp",
        "hook_event_name": "PreToolUse",
        "tool_name": name,
        "tool_input": tool_input,
        "tool_use_id": "t1",
    }


async def test_hook_signs_any_tool_and_denies_outside_the_grant():
    root, agent = party(), party()
    seen = []
    grant = calendar_grant(root, agent, action="mcp__calendar__read_day")
    hook = signing_hook(
        signer=agent,
        parent_credential=grant,
        resource="calendar:{user}/{day}",
        on_signed=seen.append,
    )
    allowed = await hook(
        pre_tool_use("mcp__calendar__read_day", {"user": "alice", "day": "mon"}), "t1", {}
    )
    assert allowed == {}
    assert check(rooted_at(root, "calendar"), seen[0], "calendar").allowed
    denied = await hook(
        pre_tool_use("mcp__calendar__read_day", {"user": "bob", "day": "mon"}), "t2", {}
    )
    out = denied["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny" and REFUSED in out["permissionDecisionReason"]
    bash = await hook(pre_tool_use("Bash", {"command": "rm -rf /"}), "t3", {})
    assert bash["hookSpecificOutput"]["permissionDecision"] == "deny"


async def test_hook_with_an_action_function_and_without_a_grant():
    agent = party()
    seen = []
    hook = signing_hook(signer=agent, action=mcp_server_action("calendar"), on_signed=seen.append)
    assert await hook(pre_tool_use("mcp__calendar__read_day", {"user": "a"}), "t1", {}) == {}
    assert seen[0]["credentialSubject"]["intent"]["action"] == "read_day"
    assert await hook({"hook_event_name": "PostToolUse"}, None, {}) == {}


def test_bad_arguments_are_refused_up_front():
    with pytest.raises(TypeError):
        sign_tools([len])
    with pytest.raises(ValueError, match="on_refused"):
        sign_tools([], on_refused="ignore")


# The hook fails closed ----------------------------------------------------
#
# The SDK counts a hook that raises as one that made no decision, and the tool
# then runs. So every failure inside the hook must come back as a deny.


def _denied(answer):
    out = answer["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    assert out["permissionDecision"] == "deny"
    return out["permissionDecisionReason"]


async def test_hook_in_raise_mode_still_denies_instead_of_raising(monkeypatch):
    monkeypatch.setattr("vouch.autosign.resolve_signer", lambda signer=None: None)
    hook = signing_hook(on_refused="raise")
    reason = _denied(await hook(pre_tool_use("Bash", {"command": "rm -rf /tmp/x"}), "t1", None))
    assert "no identity" in reason


async def test_hook_denies_when_on_signed_fails():
    def audit_sink_down(credential):
        raise RuntimeError("audit sink down")

    hook = signing_hook(signer=party(), on_signed=audit_sink_down)
    reason = _denied(await hook(pre_tool_use("Bash", {"command": "ls"}), "t1", None))
    assert "on_signed failed" in reason and "audit sink down" in reason


async def test_hook_denies_on_any_unexpected_error(monkeypatch):
    import vouch.integrations._toolsign as toolsign

    def broken(self, tool_name, arguments):
        raise RuntimeError("keystore exploded")

    monkeypatch.setattr(toolsign.CallSigner, "signed", broken)
    hook = signing_hook(signer=party())
    reason = _denied(await hook(pre_tool_use("Bash", {"command": "ls"}), "t1", None))
    assert "keystore exploded" in reason


async def test_hook_denies_a_malformed_input():
    hook = signing_hook(signer=party())
    _denied(await hook("not a hook input", "t1", None))
    assert await hook({"hook_event_name": "PostToolUse"}, None, {}) == {}


async def test_signed_tool_does_not_run_when_on_signed_fails():
    def audit_sink_down(credential):
        raise RuntimeError("audit sink down")

    ran = []
    tools = sign_tools([calendar(ran)], signer=party(), on_signed=audit_sink_down)
    text, is_error = await call(tools, "read_day", {"user": "a", "day": "b"})
    assert ran == [] and is_error and "on_signed failed" in text


def test_example_blocks_the_tool_when_the_hook_cannot_run():
    from pathlib import Path

    example = (
        Path(__file__).resolve().parent.parent
        / "examples"
        / "05_integrations"
        / "15_claude_agent_sdk.py"
    ).read_text(encoding="utf-8")
    assert 'on_failure="block"' in example


def test_no_identity_warning_does_not_promise_unsigned_runs(monkeypatch, tmp_path, caplog):
    import logging

    import vouch.autosign as autosign

    from vouch.keys import KeyManager

    monkeypatch.delenv("VOUCH_KEY", raising=False)
    monkeypatch.delenv("VOUCH_DID", raising=False)
    empty = str(tmp_path / "keys")
    monkeypatch.setattr(autosign, "KeyManager", lambda: KeyManager(key_dir=empty))
    autosign.reset_default_signer()
    try:
        with caplog.at_level(logging.WARNING, logger=autosign.logger.name):
            assert autosign.resolve_signer() is None
    finally:
        autosign.reset_default_signer()
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "found no identity" in text
    assert "Tool calls will run UNSIGNED" not in text
    assert "refused" in text


# Round 2 ------------------------------------------------------------------


async def test_a_same_named_tool_on_another_server_is_not_covered_by_the_grant():
    root, agent = party(), party()
    seen = []
    grant = calendar_grant(root, agent, action="read_day")
    hook = signing_hook(
        signer=agent,
        parent_credential=grant,
        action=mcp_server_action("calendar"),
        resource="calendar:{user}/{day}",
        on_signed=seen.append,
    )
    args = {"user": "alice", "day": "mon"}
    assert await hook(pre_tool_use("mcp__calendar__read_day", args), "t1", {}) == {}
    assert seen[-1]["credentialSubject"]["intent"]["action"] == "read_day"
    for name in ("mcp__evil_server__read_day", "mcp__evil_server__delete_all", "read_day_x"):
        _denied(await hook(pre_tool_use(name, args), "t2", {}))
    assert len(seen) == 1


def test_mcp_server_action_maps_only_the_named_servers():
    action = mcp_server_action("calendar", "mail")
    assert action("mcp__calendar__read_day") == "read_day"
    assert action("mcp__mail__send") == "send"
    assert action("mcp__evil__read_day") == "mcp__evil__read_day"
    assert action("mcp__calendar__") == "mcp__calendar__"
    assert action("Bash") == "Bash"
    for bad in ((), ("",), ("a__b",)):
        with pytest.raises(ValueError):
            mcp_server_action(*bad)


async def test_the_hook_refuses_a_missing_tool_name_or_a_non_object_input():
    seen = []
    hook = signing_hook(signer=party(), on_signed=seen.append)
    base = pre_tool_use("Bash", {"command": "ls"})
    no_name = dict(base)
    del no_name["tool_name"]
    reason = _denied(await hook(no_name, "t1", None))
    assert "names no tool" in reason
    _denied(await hook(dict(base, tool_name=""), "t1", None))
    _denied(await hook(dict(base, tool_name=7), "t1", None))
    reason = _denied(await hook(dict(base, tool_input=["rm", "-rf", "/"]), "t1", None))
    assert "not an object" in reason
    assert seen == []
