#!/usr/bin/env python3
"""
15_claude_agent_sdk.py - Signed tool calls in the Claude Agent SDK

A person lets an agent read one calendar. Every tool call the agent makes is
signed with the agent's identity, under that grant. A call outside the grant
does not run, and Claude is told why.

Two ways in, both shown here:

- sign_tools signs your own @tool tools before create_sdk_mcp_server serves
  them.
- signing_hook is a PreToolUse hook that signs every tool call, built-in and
  MCP tools included.

Running the agent itself needs Claude Code and an API key, so this example
builds the options you would pass to query() and then makes the same calls
Claude would make, offline.

Run: pip install "vouch-protocol[claude-agent-sdk]" && python 15_claude_agent_sdk.py
"""

import asyncio

from claude_agent_sdk import ClaudeAgentOptions, HookMatcher, create_sdk_mcp_server, tool

import vouch
from vouch import Signer, generate_identity
from vouch.integrations.claude_agent_sdk import mcp_server_action, sign_tools, signing_hook


@tool("read_day", "Read one day of a calendar", {"user": str, "day": str})
async def read_day(args):
    return {"content": [{"type": "text", "text": f"{args['user']} is free on {args['day']}"}]}


async def main():
    person = Signer.from_keypair(generate_identity())
    agent_id = Signer.from_keypair(generate_identity())
    grant = vouch.delegate(
        action="read_day",
        target="calendar",
        resource="calendar:alice",
        to=agent_id.did,
        signer=person,
    )

    # 1. Your own tools, signed before the in-process MCP server serves them.
    [signed_read_day] = sign_tools(
        [read_day], signer=agent_id, parent_credential=grant, resource="calendar:{user}/{day}"
    )
    calendar = create_sdk_mcp_server("calendar", tools=[signed_read_day])

    # 2. Or every tool call, through a PreToolUse hook. Claude Code names an
    # MCP tool mcp__<server>__<tool>; mcp_server_action("calendar") signs a
    # calendar tool as read_day, and the same name on any other server under
    # its full name, so the grant never covers it.
    hook = signing_hook(
        signer=agent_id,
        parent_credential=grant,
        action=mcp_server_action("calendar"),
        resource="calendar:{user}/{day}",
    )
    options = ClaudeAgentOptions(
        mcp_servers={"calendar": calendar},
        allowed_tools=["mcp__calendar__read_day"],
        # on_failure="block": a hook that cannot run stops the tool instead of
        # letting it through unsigned.
        hooks={"PreToolUse": [HookMatcher(hooks=[hook], on_failure="block")]},
    )
    print(f"Options ready for query(): {sorted(options.mcp_servers)}")

    for user in ("alice", "bob"):
        answer = await signed_read_day.handler({"user": user, "day": "monday"})
        print(f"tool, {user}: {answer['content'][0]['text']}")

        decision = await hook(
            {
                "hook_event_name": "PreToolUse",
                "tool_name": "mcp__calendar__read_day",
                "tool_input": {"user": user, "day": "monday"},
            },
            "t1",
            None,
        )
        verdict = decision.get("hookSpecificOutput", {}).get("permissionDecision", "signed")
        print(f"hook, {user}: {verdict}")


if __name__ == "__main__":
    asyncio.run(main())
