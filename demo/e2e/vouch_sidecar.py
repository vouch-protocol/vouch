"""The Vouch part: a thin MCP client to the signing sidecar.

This is the *entire* integration surface an agent needs. The agent process
never imports a private key, never touches signing code, and never links the
Vouch SDK. It holds one handle to this sidecar and calls ``sign`` / ``verify``
over the Model Context Protocol.

The sidecar itself is the published ``vouch-mcp-signer`` server, run as a
separate child process. The key is written to a key file only that child is
pointed at (``VOUCH_KEY``), and the child signs only what its policy file
allows (``--policy``). A prompt-injected model in the agent process cannot
exfiltrate a key it never holds.

Everything below is protocol plumbing you write once. Compare its size to
``agent.py`` to see the real integration cost.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from contextlib import AsyncExitStack
from typing import Any, Dict, Optional

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class VouchSidecar:
    """An async handle to a Vouch signing sidecar spoken to over MCP (stdio).

    Use as an async context manager. On enter it writes the identity's key file
    and a policy file into a private temporary folder, launches the
    ``vouch-mcp-signer`` server as a child process pointed at them
    (``VOUCH_KEY`` and ``--policy``), then opens an MCP session to it.
    """

    def __init__(self, identity: Any, rules: Dict[str, Any]) -> None:
        # The identity (a vouch.keys.KeyPair) goes to the key file the child
        # reads. The agent code that imports this class receives a
        # VouchSidecar instance, never the key.
        self._identity = identity
        self._rules = rules
        self._stack: Optional[AsyncExitStack] = None
        self._session: Optional[ClientSession] = None

    async def __aenter__(self) -> "VouchSidecar":
        from vouch.keys import keyfile

        self._stack = AsyncExitStack()
        folder = self._stack.enter_context(tempfile.TemporaryDirectory(prefix="vouch-demo-"))
        os.chmod(folder, 0o700)
        key_path = os.path.join(folder, "agent.key.json")
        keyfile.save(key_path, keyfile.from_key_pair(self._identity))
        policy_path = os.path.join(folder, "vouch-policy.json")
        policy = {
            "version": 1,
            "rules": [{"did": self._identity.did, "allow": self._rules["allow"]}],
        }
        fd = os.open(policy_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(policy, handle)
        # The child inherits the parent env so it finds Python and the vouch
        # package; the key file path is the only key setting it gets.
        child_env = {k: v for k, v in os.environ.items() if not k.startswith("VOUCH_")}
        child_env.update(
            VOUCH_KEY=key_path,
            VOUCH_DID=self._identity.did,
            VOUCH_DIR=os.path.join(folder, "vouch-dir"),
        )
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "vouch.servers.mcp_signer", "--policy", policy_path],
            env=child_env,
        )
        # Send the child's server logs to nowhere so the demo output stays clean.
        errlog = open(os.devnull, "w")
        self._stack.callback(errlog.close)
        read, write = await self._stack.enter_async_context(stdio_client(params, errlog=errlog))
        self._session = await self._stack.enter_async_context(ClientSession(read, write))
        await self._session.initialize()
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._stack is not None:
            await self._stack.aclose()
            self._stack = None
            self._session = None

    async def _call(self, tool: str, **args: object) -> str:
        assert self._session is not None, "sidecar not started"
        result = await self._session.call_tool(tool, args)
        parts = getattr(result, "content", None) or []
        for part in parts:
            text = getattr(part, "text", None)
            if text is not None:
                return text
        return str(result)

    # ---- the four calls an agent actually makes ------------------------------

    async def get_identity(self) -> str:
        """This agent's DID, per the sidecar."""
        return await self._call("get_identity")

    async def sign(
        self,
        action: str,
        target: str,
        resource: Optional[str] = None,
        post_quantum: bool = False,
    ) -> str:
        """Sign one intent. Returns a Vouch Credential as compact JSON."""
        args: dict = {"action": action, "target": target}
        if resource is not None:
            args["resource"] = resource
        if post_quantum:
            args["post_quantum"] = True
        return await self._call("sign", **args)

    async def verify(self, credential_json: str, public_key: Optional[str] = None) -> str:
        """Verify a credential someone presented. Returns a readable verdict."""
        args: dict = {"credential_json": credential_json}
        if public_key is not None:
            args["public_key"] = public_key
        return await self._call("verify", **args)

    async def create_session(self, purpose: str, valid_seconds: int = 3600) -> str:
        """Issue a trust-decaying session voucher (Heartbeat Protocol)."""
        return await self._call("create_session", purpose=purpose, valid_seconds=valid_seconds)
