"""The agent side: sign every MCP tool call, and send the credential with it.

``SignEachCall`` is a tool interceptor for langchain-mcp-adapters. Hand it to
``load_mcp_tools`` and every tool call the agent makes is signed by the
agent's key, carries the company's grant, and travels in the MCP request's
``_meta`` field::

    signing = SignEachCall(session, signer=agent, grant=grant)
    tools = await load_mcp_tools(session, tool_interceptors=[signing])

The model never sees the credential and cannot choose it. It is not a tool
argument, so it is not in any schema the model is shown, and the model's
arguments cannot reach ``_meta``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional

from mcp import ClientSession
from mcp.types import CallToolResult, TextContent

from vouch import Signer
from vouch.delegation.grants import chain_links

#: Where the credential goes in the MCP request's ``_meta``.
CREDENTIAL_META_KEY = "com.vouch-protocol/credential"
#: Where each tool says what to sign, in the server's tool listing.
INTENT_META_KEY = "com.vouch-protocol/intent"


@dataclass
class SentCall:
    """One call as it went out on the wire, and whether the server ran it."""

    name: str
    arguments: Dict[str, Any]
    meta: Dict[str, Any]
    allowed: Optional[bool] = None


class SignEachCall:
    """A langchain-mcp-adapters tool interceptor that signs each call."""

    def __init__(
        self,
        session: ClientSession,
        *,
        signer: Signer,
        grant: Dict[str, Any],
        valid_seconds: int = 60,
    ) -> None:
        """
        Args:
            session: The MCP session the tools were loaded from.
            signer: The agent's signer (its own key).
            grant: The grant the company gave the agent.
            valid_seconds: How long each credential stays valid. One call
                needs only a moment.
        """
        self._session = session
        self._signer = signer
        self._grant = grant
        self._valid_seconds = valid_seconds
        self._intents: Optional[Dict[str, Dict[str, str]]] = None
        #: Every call sent, in order (the demo replays one of them).
        self.sent: List[SentCall] = []

    async def __call__(
        self, request: Any, handler: Callable[[Any], Awaitable[Any]]
    ) -> CallToolResult:
        try:
            intent = await self._intent_for(request.name, request.args)
        except (KeyError, ValueError):
            intent = None
        if intent is None:
            return _error(f"the server does not say what to sign for {request.name}")

        # The agent signs exactly the call the model made, with its own key,
        # and attaches the company's grant. It does not judge the call itself:
        # the server checks every call against the grant.
        credential = self._signer.sign(
            intent,
            delegation_chain=chain_links([self._grant], intent),
            valid_seconds=self._valid_seconds,
        )
        meta = {CREDENTIAL_META_KEY: credential}
        sent = SentCall(request.name, dict(request.args), meta)
        self.sent.append(sent)

        # langchain-mcp-adapters lets an interceptor change a call's name,
        # arguments and HTTP headers. The credential goes in _meta instead,
        # which works on every transport (stdio too), so the call is sent on
        # the session directly rather than through ``handler``.
        result = await self._session.call_tool(request.name, request.args, meta=meta)
        sent.allowed = not result.isError
        return result

    async def _intent_for(self, name: str, args: Dict[str, Any]) -> Optional[Dict[str, str]]:
        """The intent to sign for this call, from what the server published."""
        if self._intents is None:
            listed = await self._session.list_tools()
            self._intents = {
                tool.name: (tool.meta or {}).get(INTENT_META_KEY) for tool in listed.tools
            }
        spec = self._intents.get(name)
        if not isinstance(spec, dict):
            return None
        resource = spec["resource"].format_map({k: str(v) for k, v in args.items()})
        return {"action": name, "target": spec["target"], "resource": resource}


def _error(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], isError=True)
