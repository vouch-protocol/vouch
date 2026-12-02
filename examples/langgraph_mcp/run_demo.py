#!/usr/bin/env python3
"""Run the whole demo with one command.

A LangGraph agent calls a calendar MCP server. Every call carries a Vouch
Protocol credential, and the server checks it against the grant the company
gave the agent before it runs anything.

    python run_demo.py                            # scripted stand-in model, no API key
    python run_demo.py --model openai:gpt-4o-mini # a real model (needs its API key)
    python run_demo.py --dir PATH                 # put the demo files in PATH

It sets up the company, the agent and the grant (setup_demo.py), starts the
calendar server over stdio (calendar_server.py), and lets the agent work. Then
someone replays a signed call, and the company revokes the grant.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from langchain_core.messages import HumanMessage
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from agent import build_agent, load_signed_tools, make_model
from agent_signing import SignEachCall
from setup_demo import load_signer, read_json, revoke_agent, setup

HERE = Path(__file__).resolve().parent

QUESTION_1 = (
    "What is on my work calendar? Then add Team lunch Thu 12:30 to it, "
    "and show me my personal calendar too."
)
QUESTION_2 = "Check my work calendar again, please."

#: What the calendar server decides in the scripted run: verdict, tool,
#: resource, and how the reason starts.
EXPECTED = [
    ("ALLOW", "read_events", "calendar/work", "signed by"),
    ("DENY", "add_event", "calendar/work", "outside the grant"),
    ("DENY", "read_events", "calendar/personal", "outside the grant"),
    ("DENY", "read_events", "calendar/work", "credential already used"),
    ("DENY", "read_events", "calendar/work", "grant revoked"),
]

Decision = Tuple[str, str, str, str]
Say = Callable[[str], None]


def short(did: str) -> str:
    return f"{did[:16]}...{did[-6:]}"


def text_of(content: Any) -> str:
    """The text of a tool result or message, whatever shape it came in."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(text_of(part) for part in content)
    if isinstance(content, dict):
        return str(content.get("text", ""))
    return str(getattr(content, "text", ""))


def shown_call(name: str, args: Dict[str, Any]) -> str:
    return f"{name}({', '.join(f'{k}={v!r}' for k, v in args.items())})"


def refusal_reason(text: str) -> str:
    """The reason in a refusal, or the text as it is."""
    try:
        refusal = json.loads(text[text.index("{") :])
    except ValueError:
        return text.strip()
    return refusal.get("reason", text) if isinstance(refusal, dict) else text


class Steps:
    """Numbers each call the agent makes and prints what the server answered."""

    def __init__(self, say: Say) -> None:
        self.say = say
        self.count = 0
        self._numbers: Dict[str, int] = {}

    def call(self, name: str, args: Dict[str, Any], call_id: Optional[str] = None) -> None:
        self.count += 1
        if call_id:
            self._numbers[call_id] = self.count
        self.say(f"[{self.count}] The model calls {shown_call(name, args)}")

    def answer(self, text: str, refused: bool, call_id: Optional[str] = None) -> None:
        # A real model may make several calls at once; say which one this answers.
        number = self._numbers.get(call_id or "", self.count)
        to = "" if number == self.count else f" (to [{number}])"
        if refused:
            self.say(f"    calendar server{to}: DENY   {refusal_reason(text)}")
            return
        self.say(f"    calendar server{to}: ALLOW")
        for line in text.strip().splitlines():
            self.say(f"      {line}")


async def ask(agent: Any, question: str, steps: Steps) -> None:
    """One question to the agent, printing each step as it happens."""
    steps.say(f"\nYou: {question}")
    start = {"messages": [HumanMessage(question)]}
    async for update in agent.astream(start, stream_mode="updates"):
        for node, change in update.items():
            for message in (change or {}).get("messages", []):
                if node == "model" and getattr(message, "tool_calls", None):
                    for call in message.tool_calls:
                        steps.call(call["name"], call["args"], call.get("id"))
                elif node == "model":
                    steps.say(f"Agent: {text_of(message.content)}")
                elif node == "tools":
                    refused = getattr(message, "status", "success") == "error"
                    steps.answer(text_of(message.content), refused, message.tool_call_id)


async def replay(session: ClientSession, signing: SignEachCall, steps: Steps) -> None:
    """Someone copies a call that worked off the wire and sends it again."""
    worked = [call for call in signing.sent if call.allowed]
    if not worked:
        steps.say("\nNo call was allowed, so there is nothing to replay.")
        return
    first = worked[0]
    steps.count += 1
    steps.say(
        f"\n[{steps.count}] Someone copies the first call that worked off the wire and "
        f"sends it again,\n    credential and all: {shown_call(first.name, first.arguments)}"
    )
    result = await session.call_tool(first.name, first.arguments, meta=first.meta)
    steps.answer(text_of(result.content), bool(result.isError))


def read_decisions(log: Path) -> List[Decision]:
    """The calendar server's decisions, from its log: verdict, tool, resource, reason."""
    decisions = []
    for line in log.read_text(encoding="utf-8").splitlines():
        parts = re.split(r"\s{2,}", line.strip(), maxsplit=4)
        if len(parts) == 5:
            decisions.append((parts[1], parts[2], parts[3], parts[4]))
    return decisions


def as_expected(decisions: List[Decision]) -> bool:
    if len(decisions) != len(EXPECTED):
        return False
    return all(
        got[:3] == want[:3] and got[3].startswith(want[3]) for got, want in zip(decisions, EXPECTED)
    )


async def run(folder: Path, model_spec: Optional[str] = None, say: Say = print) -> List[Decision]:
    """Run the demo in ``folder`` and return the calendar server's decisions."""
    model = make_model(model_spec)
    made = setup(folder)
    folder = folder.resolve()
    intent = made["grant"]["credentialSubject"]["intent"]
    say("Vouch Protocol: a LangGraph agent calling an MCP server, with a credential on every call")
    say(f"\nDemo folder: {folder}")
    say(f"  company  {short(made['company'])}  (the calendar server trusts it)")
    say(f"  agent    {short(made['agent'])}")
    say(
        f"  grant    the company lets the agent {intent['action']} on {intent['resource']},"
        f" until {made['grant']['validUntil']}"
    )
    say(f"  model    {model_spec or 'scripted stand-in (no API key needed)'}")

    signer = load_signer(folder / "agent")
    grant = read_json(folder / "agent" / "grant.json")
    server = StdioServerParameters(
        command=sys.executable, args=[str(HERE / "calendar_server.py"), str(folder)]
    )
    with open(folder / "server" / "stderr.log", "w", encoding="utf-8") as errlog:
        async with stdio_client(server, errlog=errlog) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools, signing = await load_signed_tools(session, signer, grant)
                say(f"\nThe agent loaded the calendar tools: {', '.join(t.name for t in tools)}.")
                say("Each call it makes is signed by its own key, carries the company's grant,")
                say("and travels in the MCP request's _meta. The model never sees the credential.")
                agent = build_agent(model, tools)
                steps = Steps(say)

                await ask(agent, QUESTION_1, steps)
                await replay(session, signing, steps)

                revoke_agent(folder)
                say(
                    "\nThe company revokes the agent's grant: it sets the grant's bit on its"
                    "\nrevocation list, signs the list again and publishes it."
                )
                await ask(agent, QUESTION_2, steps)

    decisions = read_decisions(folder / "server" / "calendar.log")
    say("\nThe calendar server's own log (server/calendar.log):")
    for line in (folder / "server" / "calendar.log").read_text(encoding="utf-8").splitlines():
        say(f"  {line}")
    return decisions


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", help="provider:model, for example openai:gpt-4o-mini")
    parser.add_argument(
        "--dir", help="an empty folder for the demo files (default: a new temp folder)"
    )
    args = parser.parse_args()
    folder = Path(args.dir) if args.dir else Path(tempfile.mkdtemp(prefix="vouch-langgraph-mcp-"))

    decisions = asyncio.run(run(folder, args.model))
    allowed = sum(1 for d in decisions if d[0] == "ALLOW")
    summary = f"{allowed} ALLOW, {len(decisions) - allowed} DENY"
    if args.model:
        print(f"\nDone: {summary}.")
        return 0
    if as_expected(decisions):
        print(f"\nDone: {summary}, as expected.")
        return 0
    print(f"\nUnexpected decisions ({summary}). Expected, in order:")
    for want in EXPECTED:
        print(f"  {want[0]:<5}  {want[1]}  {want[2]}  {want[3]}...")
    return 1


if __name__ == "__main__":
    sys.exit(main())
