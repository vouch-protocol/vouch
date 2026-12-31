"""The server side: check the Vouch Protocol credential that comes with each MCP call.

The agent sends its credential in the MCP request's ``_meta`` field, under
``com.vouch-protocol/credential``. The model never sees it: it is neither a
tool argument nor part of any result.

Use it in place of ``@mcp.tool()``::

    gate = CallGate.from_env()

    @gate.tool(mcp, resource="calendar/{calendar}")
    def read_events(calendar: str, ctx: Context) -> str:
        ...

Before the tool body runs, the gate checks, in order:

1. a credential came with the call;
2. it acts under a grant, and the grant comes from a trusted company;
3. the grant covers this exact tool and resource;
4. the company has not revoked the grant (its signed revocation list);
5. then the full verification, by Vouch Protocol's MCP guard: the issuer is
   one this server knows, the credential is for this exact call, the server's
   rules allow it, every signature and the chain to the company check out, it
   is fresh, and it has not been used before.

Steps 2 to 4 read the credential before it is verified, so they can only
refuse, and they say why in plain words. Step 5 is what lets a call through.
Every decision goes to the log as one ALLOW or DENY line.
"""

from __future__ import annotations

import functools
import inspect
import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from mcp.server.fastmcp import Context
from mcp.server.fastmcp.exceptions import ToolError

from vouch.delegation.attenuation import capability_view, non_expansion
from vouch.delegation.grants import chain_capability
from vouch.guard import Call, Guard, load_policy
from vouch.status.list import check_credential_status

#: Where the agent puts its credential in the MCP request's ``_meta``.
CREDENTIAL_META_KEY = "com.vouch-protocol/credential"
#: Where each tool tells agents what to sign, in the tool listing's ``_meta``.
INTENT_META_KEY = "com.vouch-protocol/intent"

logger = logging.getLogger("calendar.decisions")


class CallGate:
    """Checks each tool call's credential before the tool runs."""

    def __init__(
        self,
        guard: Guard,
        *,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
        log_path: Optional[str] = None,
    ) -> None:
        """
        Args:
            guard: Vouch Protocol's guard, from the policy (rules, trusted
                issuers, trusted roots, the companies whose grants count, and
                the target).
            status_fetch: ``url -> signed revocation list``. Leave it out in
                production and lists are fetched over https.
            log_path: A file that gets one line per decision.
        """
        policy = guard.policy
        if not policy.trust.roots or not policy.target:
            raise ValueError(
                "the policy needs trust.roots (the companies whose grants count) and a target"
            )
        self.target = policy.target
        self._roots = frozenset(policy.trust.roots)
        self._status_fetch = status_fetch
        self._pins = dict(policy.trust.keys)
        self._guard = guard
        self._resources: Dict[str, str] = {}
        self._log_path = log_path

    @classmethod
    def from_env(cls) -> "CallGate":
        """The policy file (VOUCH_POLICY), plus an optional local copy of one
        revocation list (STATUS_LIST_URL and STATUS_LIST_FILE) and a decision
        log (CALENDAR_LOG)."""
        url, path = os.environ.get("STATUS_LIST_URL"), os.environ.get("STATUS_LIST_FILE")
        fetch = _local_status_list(url, Path(path)) if url and path else None
        guard = Guard(load_policy(), status_fetch=fetch)
        return cls(guard, status_fetch=fetch, log_path=os.environ.get("CALENDAR_LOG"))

    def _pinned_key(self, did: str, method: str) -> Optional[str]:
        """The company's pinned key for one proof of its revocation list. The
        list carries two proofs, Ed25519 and ML-DSA, and a did:key names only
        the Ed25519 key, so both come from the policy's pins."""
        pin = self._pins.get(did)
        if pin is None:
            return None
        if method.split("#", 1)[-1] == pin.ed25519:
            return pin.ed25519
        return pin.mldsa

    # -- registering tools ---------------------------------------------------

    def tool(self, server: Any, *, resource: str) -> Callable[[Any], Any]:
        """Register a tool on ``server`` whose calls are checked first.

        ``resource`` is a template over the tool's arguments, for example
        ``"calendar/{calendar}"``. It is published in the tool listing, so the
        agent knows what to sign, and the gate fills it in from each call's
        arguments to know what is being asked. The tool must take a
        ``ctx: Context`` parameter: that is where the credential arrives.
        """

        def register(fn: Callable[..., Any]) -> Any:
            name = fn.__name__
            if "ctx" not in inspect.signature(fn).parameters:
                raise TypeError(f"{name} needs a ctx: Context parameter for the credential")
            self._resources[name] = resource

            @functools.wraps(fn)
            def checked(*args: Any, **kwargs: Any) -> Any:
                ctx = kwargs.get("ctx")
                arguments = {k: v for k, v in kwargs.items() if k != "ctx"}
                self.check(ctx, name, arguments)
                return fn(*args, **kwargs)

            meta = {INTENT_META_KEY: {"target": self.target, "resource": resource}}
            return server.tool(meta=meta)(checked)

        return register

    # -- the decision ----------------------------------------------------------

    def check(self, ctx: Optional[Context], tool: str, arguments: Dict[str, Any]) -> None:
        """Refuse the call (raise a ToolError) unless its credential covers it."""
        resource = "-"
        credential = None
        try:
            resource = self._resources[tool].format_map({k: str(v) for k, v in arguments.items()})
            credential = _credential_from(ctx)
            refusal = self._decide(tool, resource, arguments, credential)
        except Exception:  # noqa: BLE001 - anything unreadable is a refusal
            refusal = "credential not readable"
        caller = _issuer(credential) if isinstance(credential, dict) else None
        if refusal is None:
            self._log("ALLOW", tool, resource, f"signed by {_short(caller)} under the grant")
            return
        self._log("DENY ", tool, resource, refusal)
        raise ToolError(json.dumps({"error": "refused", "reason": refusal}))

    def _decide(
        self, tool: str, resource: str, arguments: Dict[str, Any], credential: Any
    ) -> Optional[str]:
        """None when the call may run, else the reason it may not."""
        # 1. A credential came with the call.
        if credential is None:
            return "no credential"
        if not isinstance(credential, dict):
            return "credential not readable"

        # 2. It acts under a grant from a trusted company.
        grants = _grants_of(credential)
        if not grants:
            return "no grant: the credential does not act under a grant"
        if _issuer(grants[0]) not in self._roots:
            return "no grant from a trusted company"

        # 3. The grant covers this exact tool and resource.
        granted = chain_capability(grants, include_time=False)
        asked = {"action": tool, "target": self.target, "resource": resource}
        wider = non_expansion(granted, capability_view({"credentialSubject": {"intent": asked}}))
        if wider is not None:
            return _outside_grant(wider, granted.get("intent", {}), asked)

        # 4. The company has not revoked the grant.
        status = check_credential_status(
            grants[0], fetch=self._status_fetch, key_resolver=self._pinned_key
        )
        if not status.ok:
            return "grant revoked" if status.reason == "revoked" else f"grant {status.reason}"

        # 5. Full verification, by Vouch Protocol's guard.
        decision = self._guard.check(credential, Call(tool, resource, transport="mcp"))
        if not decision.allowed:
            return decision.reason + (f" ({decision.detail})" if decision.detail else "")
        return None

    def _log(self, verdict: str, tool: str, resource: str, reason: str) -> None:
        line = f"{time.strftime('%H:%M:%S')}  {verdict}  {tool:<11}  {resource:<17}  {reason}"
        logger.info(line)
        if self._log_path:
            with open(self._log_path, "a", encoding="utf-8") as log:
                log.write(line + "\n")


def _credential_from(ctx: Optional[Context]) -> Any:
    """The credential in this request's ``_meta``, or None."""
    meta = ctx.request_context.meta if ctx is not None else None
    extra = (meta.model_extra or {}) if meta is not None else {}
    return extra.get(CREDENTIAL_META_KEY)


def _grants_of(credential: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The grants a credential acts under, the company's first."""
    subject = credential.get("credentialSubject")
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    if not isinstance(chain, list):
        return []
    grants = [link.get("parentCredential") if isinstance(link, dict) else None for link in chain]
    return grants if grants and all(isinstance(g, dict) for g in grants) else []


def _issuer(credential: Dict[str, Any]) -> Optional[str]:
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) else None


def _outside_grant(dimension: str, granted: Dict[str, Any], asked: Dict[str, Any]) -> str:
    if dimension in ("action", "target", "resource"):
        return f"outside the grant: it covers {granted.get(dimension)}, not {asked.get(dimension)}"
    return f"outside the grant on {dimension}"


def _short(did: Optional[str]) -> str:
    if not did:
        return "-"
    return did if len(did) <= 28 else f"{did[:14]}...{did[-6:]}"


def _local_status_list(url: str, path: Path) -> Callable[[str], Dict[str, Any]]:
    """A status list fetcher that serves one list from a local file.

    It reads the file on every call, so a revocation shows at once. Any other
    URL is an error, which counts as "status unavailable" and refuses.
    """

    def fetch(asked: str) -> Dict[str, Any]:
        if asked != url:
            raise LookupError("this server only reads its company's revocation list")
        return json.loads(path.read_text(encoding="utf-8"))

    return fetch
