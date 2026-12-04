"""Tests for the LangGraph and MCP demo.

Run from this folder, with the demo's requirements installed:

    pytest test_demo.py
"""

from __future__ import annotations

import asyncio
import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, Optional

import pytest

pytest.importorskip("langgraph")
pytest.importorskip("langchain_mcp_adapters")

from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

from agent_signing import CREDENTIAL_META_KEY  # noqa: E402
from run_demo import EXPECTED, as_expected, read_decisions, run  # noqa: E402
from setup_demo import load_signer, read_json, setup  # noqa: E402
from vouch import Signer  # noqa: E402
from vouch.delegation.grants import chain_links  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402

HERE = Path(__file__).resolve().parent
READ_WORK = {"action": "read_events", "target": "calendar", "resource": "calendar/work"}


def test_scripted_run_makes_the_five_decisions(tmp_path: Path) -> None:
    decisions = asyncio.run(run(tmp_path / "demo", say=lambda _line: None))

    assert as_expected(decisions), decisions
    verdicts = [(d[0], d[1], d[2]) for d in decisions]
    assert verdicts == [(v, tool, resource) for v, tool, resource, _ in EXPECTED]
    assert decisions[1][3] == "outside the grant: it covers read_events, not add_event"
    assert decisions[2][3] == "outside the grant: it covers calendar/work, not calendar/personal"
    assert decisions[3][3] == "credential already used"
    assert decisions[4][3] == "grant revoked"


@asynccontextmanager
async def calendar_server(folder: Path) -> AsyncIterator[ClientSession]:
    params = StdioServerParameters(
        command=sys.executable, args=[str(HERE / "calendar_server.py"), str(folder)]
    )
    with open(folder / "server" / "stderr.log", "w", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


def _stranger() -> Signer:
    identity = generate_identity()
    return Signer(private_key=identity.private_key_jwk, did=identity.did)


def _attacks(folder: Path) -> Dict[str, Optional[Dict[str, Any]]]:
    """Credentials for read_events on calendar/work that must all be refused."""
    agent = load_signer(folder / "agent")
    company_did = read_json(folder / "agent" / "grant.json")["issuer"]

    # Someone other than the company grants the agent the same scope.
    stranger = _stranger()
    stranger_grant = stranger.sign({**READ_WORK, "delegatee": agent.get_did()}, valid_seconds=3600)
    # The same grant, relabelled as the company's: its signature no longer fits.
    forged_grant = {**stranger_grant, "issuer": company_did}

    def under(grant: Dict[str, Any]) -> Dict[str, Any]:
        return agent.sign(READ_WORK, delegation_chain=chain_links([grant], READ_WORK))

    return {
        "missing": None,
        "signed without a grant": agent.sign(READ_WORK),
        "under a stranger's grant": under(stranger_grant),
        "under a forged company grant": under(forged_grant),
    }


@pytest.mark.parametrize(
    "attack, refusal",
    [
        ("missing", "no credential"),
        ("signed without a grant", "no grant: "),
        ("under a stranger's grant", "no grant from a trusted company"),
        ("under a forged company grant", "credential did not verify"),
    ],
)
def test_server_refuses(tmp_path: Path, attack: str, refusal: str) -> None:
    folder = tmp_path / "demo"
    setup(folder)
    credential = _attacks(folder)[attack]
    meta = None if credential is None else {CREDENTIAL_META_KEY: credential}

    async def call() -> Any:
        async with calendar_server(folder) as session:
            return await session.call_tool("read_events", {"calendar": "work"}, meta=meta)

    result = asyncio.run(call())

    assert result.isError
    reason = json.loads(result.content[0].text.split(": ", 1)[1])["reason"]
    assert reason.startswith(refusal), reason
    [decision] = read_decisions(folder / "server" / "calendar.log")
    assert decision[:3] == ("DENY", "read_events", "calendar/work")
