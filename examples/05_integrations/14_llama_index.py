#!/usr/bin/env python3
"""
14_llama_index.py - Signed tool calls in a LlamaIndex agent

A person lets an agent read one calendar. Every tool call the agent makes is
signed with the agent's identity, under that grant. A call outside the grant
does not run, and the model is told why.

The model here is LlamaIndex's MockFunctionCallingLLM, a stand-in that asks
for one tool call, so the example runs offline. Pass a real LLM to the
FunctionAgent and nothing else changes.

Run: pip install "vouch-protocol[llama-index]" && python 14_llama_index.py
"""

import asyncio

from llama_index.core.agent.workflow import FunctionAgent
from llama_index.core.base.llms.types import ChatMessage, MessageRole, ToolCallBlock
from llama_index.core.llms.mock import MockFunctionCallingLLM

import vouch
from vouch import Signer, generate_identity
from vouch.guard import Call, Guard
from vouch.integrations.llama_index import sign_tools
from vouch.policy import Policy


def stand_in_model(arguments):
    """Asks for one read_day call, then repeats what the tool answered."""

    def respond(messages, **kwargs):
        results = [m for m in messages if m.role == MessageRole.TOOL]
        if results:
            return ChatMessage(role=MessageRole.ASSISTANT, content=str(results[-1].content))
        call = ToolCallBlock(tool_call_id="c1", tool_name="read_day", tool_kwargs=arguments)
        return ChatMessage(role=MessageRole.ASSISTANT, blocks=[call])

    return MockFunctionCallingLLM(response_generator=respond)


def read_day(user: str, day: str) -> str:
    """Read one day of a calendar."""
    return f"{user} is free on {day}"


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

    signed = []
    tools = sign_tools(
        [read_day],
        signer=agent_id,
        parent_credential=grant,
        resource="calendar:{user}/{day}",
        on_signed=signed.append,
    )

    for user in ("alice", "bob"):
        agent = FunctionAgent(tools=tools, llm=stand_in_model({"user": user, "day": "monday"}))
        result = await agent.run(user_msg=f"Is {user} free on Monday?")
        print(f"{user}: {result}")

    guard = Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": "calendar",
                # A did:key names only its Ed25519 key, so the guard pins both
                # keys of the person and of the agent, for the post-quantum proofs.
                "trust": {
                    "roots": [person.did],
                    "keys": {
                        s.did: {
                            "ed25519": s.get_public_key_multikey(),
                            "mldsa": s.public_key_mldsa_multikey(),
                        }
                        for s in (person, agent_id)
                    },
                },
                "network": {"didResolution": False},
                "checks": {"revocation": False},
                "rules": [{"did": "*", "allow": [{"action": "read_day", "resource": "**"}]}],
            },
            env={},
        )
    )
    decision = guard.check(signed[0], Call("read_day", "calendar:alice/monday", target="calendar"))
    print(f"The calendar accepts the signed call: {decision.allowed}")


if __name__ == "__main__":
    asyncio.run(main())
