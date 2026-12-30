#!/usr/bin/env python3
"""
13_strands.py - Signed tool calls in AWS Strands Agents

A person lets an agent read one calendar. Every tool call the agent makes is
signed with the agent's identity, under that grant. A call outside the grant
does not run, and the model is told why.

The model here is a stand-in that asks for one tool call, so the example
runs offline. Swap in a real model (BedrockModel, AnthropicModel and the
like) and nothing else changes. To sign the tools an MCP server provides as
well, register signing_middleware with agent.add_middleware instead.

Run: pip install "vouch-protocol[strands]" && python 13_strands.py
"""

import json

from strands import Agent, tool
from strands.models.model import Model

import vouch
from vouch import Signer, generate_identity
from vouch.guard import Call, Guard
from vouch.integrations.strands import sign_tools
from vouch.policy import Policy


class StandInModel(Model):
    """Asks for one read_day call, then repeats what the tool answered."""

    def __init__(self, arguments):
        self.arguments = arguments

    def update_config(self, **config):
        pass

    def get_config(self):
        return {}

    async def structured_output(self, *args, **kwargs):
        raise NotImplementedError
        yield

    async def stream(self, messages, tool_specs=None, system_prompt=None, **kwargs):
        results = [b["toolResult"] for m in messages for b in m["content"] if "toolResult" in b]
        yield {"messageStart": {"role": "assistant"}}
        if not results:
            start = {"toolUse": {"name": "read_day", "toolUseId": "c1"}}
            yield {"contentBlockStart": {"start": start}}
            yield {
                "contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(self.arguments)}}}
            }
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
            return
        yield {"contentBlockDelta": {"delta": {"text": results[-1]["content"][0]["text"]}}}
        yield {"contentBlockStop": {}}
        yield {"messageStop": {"stopReason": "end_turn"}}


@tool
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
    tools = sign_tools(
        [read_day],
        signer=agent_id,
        parent_credential=grant,
        resource="calendar:{user}/{day}",
        on_signed=signed.append,
    )

    for user in ("alice", "bob"):
        model = StandInModel({"user": user, "day": "monday"})
        agent = Agent(model=model, tools=tools, callback_handler=None)
        print(f"{user}: {str(agent(f'Is {user} free on Monday?')).strip()}")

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
