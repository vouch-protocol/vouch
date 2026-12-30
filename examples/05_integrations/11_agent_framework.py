#!/usr/bin/env python3
"""
11_agent_framework.py - Signed tool calls in the Microsoft Agent Framework

A person lets an agent read one calendar. Every tool call the agent makes is
signed with the agent's identity, under that grant. A call outside the grant
does not run, and the model is told why.

The model here is a stand-in that asks for one tool call, so the example
runs offline. Swap in a real chat client (OpenAIChatClient and the like) and
nothing else changes.

Run: pip install "vouch-protocol[agent-framework]" && python 11_agent_framework.py
"""

import asyncio

from agent_framework import (
    Agent,
    BaseChatClient,
    ChatResponse,
    Content,
    FunctionInvocationLayer,
    Message,
    tool,
)

import vouch
from vouch import Signer, generate_identity
from vouch.guard import Call, Guard
from vouch.integrations.agent_framework import sign_tools
from vouch.policy import Policy


class StandInModel(FunctionInvocationLayer, BaseChatClient):
    """Asks for one read_day call, then repeats what the tool answered."""

    def __init__(self, arguments):
        super().__init__()
        self.arguments, self.turn = arguments, 0

    def _inner_get_response(self, *, messages, stream, options, **kwargs):
        async def respond():
            self.turn += 1
            if self.turn == 1:
                call = Content.from_function_call(
                    call_id="c1", name="read_day", arguments=self.arguments
                )
                return ChatResponse(messages=[Message(role="assistant", contents=[call])])
            answer = messages[-1].contents[0].result
            return ChatResponse(messages=[Message(role="assistant", contents=[str(answer)])])

        return respond()


@tool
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
        agent = Agent(client=StandInModel({"user": user, "day": "monday"}), tools=tools)
        result = await agent.run(f"Is {user} free on Monday?")
        print(f"{user}: {result.text}")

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
