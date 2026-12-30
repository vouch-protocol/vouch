#!/usr/bin/env python3
"""
12_pydantic_ai.py - Signed tool calls in Pydantic AI

A person lets an agent read one calendar. Every tool call the agent makes is
signed with the agent's identity, under that grant. A call outside the grant
does not run, and the model is told why.

The model here is Pydantic AI's FunctionModel, a stand-in that asks for one
tool call, so the example runs offline. Pass a real model name
("openai:gpt-5", "anthropic:claude-opus-5-5") and nothing else changes.

Run: pip install "vouch-protocol[pydantic-ai]" && python 12_pydantic_ai.py
"""

from pydantic_ai import Agent
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel

import vouch
from vouch import Signer, generate_identity
from vouch.guard import Call, Guard
from vouch.integrations.pydantic_ai import sign_tools
from vouch.policy import Policy


def stand_in_model(arguments):
    """Asks for one read_day call, then repeats what the tool answered."""

    def respond(messages, info):
        for message in messages:
            for part in getattr(message, "parts", []):
                if isinstance(part, ToolReturnPart):
                    return ModelResponse(parts=[TextPart(str(part.content))])
        return ModelResponse(parts=[ToolCallPart("read_day", arguments)])

    return FunctionModel(respond)


def read_day(user: str, day: str) -> str:
    """Read one day of a calendar."""
    return f"{user} is free on {day}"


def main():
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
    toolset = sign_tools(
        [read_day],
        signer=agent_id,
        parent_credential=grant,
        resource="calendar:{user}/{day}",
        on_signed=signed.append,
    )

    for user in ("alice", "bob"):
        agent = Agent(stand_in_model({"user": user, "day": "monday"}), toolsets=[toolset])
        result = agent.run_sync(f"Is {user} free on Monday?")
        print(f"{user}: {result.output}")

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
    main()
