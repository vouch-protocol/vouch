"""The protection wrapper behind ``vouch.mcp.FastMCP`` and ``vouch.mcp.protect``.

One place decides whether a tool call may run. Everything else in this package
is plumbing that routes calls through here.

The steps, in order, all before the tool body:

1. Locate the credential.
2. Confirm the issuer it names is trusted. This comes before anything is
   fetched, so a stranger's credential cannot make the server fetch a DID
   document or a status list.
3. Confirm the intent it claims is *this* call, not a similar one, and that
   Shield's rules allow it, before it is verified, so a presentation to the
   wrong call or a call the rules refuse does not use it up.
4. Verify it (proof, issuer binding, purpose, validity window, the
   delegation chain from a trusted starting point, unless revocation checking
   is off its credentialStatus through a status list the issuer signed, and
   that this server has not accepted the same credential before), then
   compare the verified intent again.
5. Ask Shield.

Any failure returns a structured refusal with a fixed reason. Refusals never
carry fetched data or fetch errors. No exception reaches the tool body, and no
partial success lets it run.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import logging
import os
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from vouch import jcs
from vouch.shield import Shield, ShieldConfig
from vouch.verifier import Verifier

logger = logging.getLogger(__name__)

#: The tool argument carrying the credential.
CREDENTIAL_ARG = "credential"

__all__ = [
    "GuardConfig",
    "Refusal",
    "ToolGuard",
    "compute_resource",
    "CREDENTIAL_ARG",
]


class VouchMcpConfigError(RuntimeError):
    """Raised when a protected server is not configured to protect anything."""


@dataclass(frozen=True)
class Refusal:
    """A structured refusal. Returned to the caller in place of a tool result."""

    reason: str
    tool: str
    detail: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out = {"error": "refused", "reason": self.reason, "tool": self.tool}
        if self.detail:
            out["detail"] = self.detail
        return out


def compute_resource(
    args: Dict[str, Any], resource_fn: Optional[Callable[[Dict[str, Any]], str]]
) -> str:
    """The resource string this call binds to.

    Default is the JCS canonicalisation of the whole argument dict, so a
    credential authorises exactly one call with exactly these arguments. A tool
    that opts into ``resource=`` is deliberately loosening that; see the README.
    """
    payload = {k: v for k, v in args.items() if k != CREDENTIAL_ARG}
    if resource_fn is not None:
        value = resource_fn(payload)
        if not isinstance(value, str) or not value:
            raise ValueError("resource= callable must return a non-empty string")
        return value
    return jcs.canonicalize_str(payload)


@dataclass
class GuardConfig:
    """Configuration for a protected server. Read from the environment.

    ``trusted_roots`` are the starting points a delegation chain must begin
    at. When it is None, the trusted issuers are the trusted starting points.
    """

    rules_path: str
    trusted_issuers: frozenset
    target: str
    check_revocation: bool = True
    trusted_roots: Optional[frozenset] = None

    def chain_roots(self) -> List[str]:
        """The trusted starting points for a delegation chain."""
        roots = self.trusted_roots if self.trusted_roots is not None else self.trusted_issuers
        return sorted(roots)

    @classmethod
    def from_env(cls, *, server_name: str, env: Optional[Dict[str, str]] = None) -> "GuardConfig":
        """Build from environment. Raises rather than starting unprotected."""
        source = os.environ if env is None else env

        rules_path = source.get("VOUCH_RULES")
        if not rules_path:
            raise VouchMcpConfigError(
                "VOUCH_RULES is not set. A Vouch-protected MCP server needs a "
                "Shield rules file to know what it may do. Point VOUCH_RULES at "
                "one, or use vouch.mcp.FastMCP(..., rules_path=...). Refusing to "
                "start unprotected."
            )

        raw_issuers = source.get("VOUCH_TRUSTED_ISSUERS", "")
        issuers = frozenset(d.strip() for d in raw_issuers.split(",") if d.strip())
        if not issuers:
            raise VouchMcpConfigError(
                "VOUCH_TRUSTED_ISSUERS is not set. Without it no credential can "
                "be accepted, so every call would be refused. Set it to a "
                "comma-separated list of DIDs. Refusing to start unprotected."
            )

        target = source.get("VOUCH_TARGET") or server_name
        check_revocation = source.get("VOUCH_CHECK_REVOCATION", "1") not in ("0", "false", "no")

        # VOUCH_TRUSTED_ROOTS names the starting points a delegation chain may
        # begin at; without it the trusted issuers are those starting points.
        trusted_roots: Optional[frozenset] = None
        raw_roots = source.get("VOUCH_TRUSTED_ROOTS")
        if raw_roots is not None:
            from vouch.trusted_roots import TrustedRootError, normalize_root

            try:
                trusted_roots = frozenset(
                    normalize_root(r.strip()) for r in raw_roots.split(",") if r.strip()
                )
            except TrustedRootError as exc:
                raise VouchMcpConfigError(f"VOUCH_TRUSTED_ROOTS: {exc}") from None

        return cls(
            rules_path=rules_path,
            trusted_issuers=issuers,
            target=target,
            check_revocation=check_revocation,
            trusted_roots=trusted_roots,
        )


class ToolGuard:
    """Decides whether one tool call may run, and wraps functions to enforce it."""

    def __init__(
        self,
        config: GuardConfig,
        *,
        shield: Optional[Shield] = None,
        status_fetch: Optional[Callable[[str], Dict[str, Any]]] = None,
    ) -> None:
        """
        Args:
          config: The guard configuration.
          shield: A Shield to ask; by default one built from ``config``.
          status_fetch: Optional ``url -> status list credential`` fetcher for
            revocation checks. By default status lists are fetched through
            vouch.ssrf (https only, public addresses, no redirects, bounded).
        """
        self._config = config
        self._shield = shield or Shield(
            ShieldConfig(rules_path=config.rules_path, require_signature=False)
        )
        self._verifier = Verifier(allow_did_resolution=True, status_fetch=status_fetch)
        if not self._shield.rules.ok:
            # Loud, but still deny-all rather than a crash: a running server
            # that refuses everything is easier to diagnose than one that will
            # not start, and it cannot be mistaken for a permissive one.
            logger.error(
                "Vouch: rules did not load (%s). Every call will be refused.",
                self._shield.rules.malformed_reason,
            )

    @property
    def config(self) -> GuardConfig:
        return self._config

    @property
    def shield(self) -> Shield:
        return self._shield

    # -- the decision ------------------------------------------------------

    def check(
        self,
        tool_name: str,
        args: Dict[str, Any],
        *,
        resource_fn: Optional[Callable[[Dict[str, Any]], str]] = None,
    ) -> Optional[Refusal]:
        """Return None if the call may run, or a Refusal if it may not.

        Emits exactly one structured decision line to the log, whichever way it
        goes, so an operator can read the server's behaviour from stderr.
        """
        refusal, did, resource = self._decide(tool_name, args, resource_fn)
        verdict = "DENY " if refusal is not None else "ALLOW"
        detail = ""
        if refusal is not None:
            detail = refusal.reason + (f" ({refusal.detail})" if refusal.detail else "")
        logger.log(
            logging.WARNING if refusal is not None else logging.INFO,
            "%s  %s  %s  %s  %s",
            verdict,
            did,
            tool_name,
            resource,
            detail,
        )
        return refusal

    def _decide(
        self,
        tool_name: str,
        args: Dict[str, Any],
        resource_fn: Optional[Callable[[Dict[str, Any]], str]],
    ) -> "tuple[Optional[Refusal], str, str]":
        """The decision itself. Returns (refusal or None, did, resource)."""
        did = "-"
        try:
            resource = compute_resource(args, resource_fn)
        except Exception:
            resource = "-"

        raw = args.get(CREDENTIAL_ARG)

        # 1. Locate and parse the credential.
        if not raw:
            return Refusal("no credential", tool_name), did, resource
        from vouch.keys import _json_too_deep
        from vouch.nesting import MAX_NESTING, too_deep

        if isinstance(raw, str):
            if _json_too_deep(raw, MAX_NESTING):
                return Refusal("no credential", tool_name, "nested too deeply"), did, resource
            try:
                credential = json.loads(raw)
            except (json.JSONDecodeError, RecursionError) as exc:
                detail = (
                    f"not valid JSON: {exc}" if isinstance(exc, ValueError) else "not valid JSON"
                )
                return Refusal("no credential", tool_name, detail), did, resource
        elif isinstance(raw, dict):
            if too_deep(raw):
                return Refusal("no credential", tool_name, "nested too deeply"), did, resource
            credential = raw
        else:
            return (
                Refusal("no credential", tool_name, "credential must be a JSON object"),
                did,
                resource,
            )
        if not isinstance(credential, dict):
            return (
                Refusal("no credential", tool_name, "credential must be a JSON object"),
                did,
                resource,
            )

        # 2. Trusted issuer, read from the credential before anything is
        #    fetched (a did:web document or a status list). The claim is only
        #    used to narrow: step 3 confirms the verified issuer is the same.
        claimed = _claimed_issuer(credential)
        if claimed is None:
            return Refusal("credential did not verify", tool_name, "no issuer"), did, resource
        did = _printable(claimed) or "-"
        if claimed not in self._config.trusted_issuers:
            return Refusal("untrusted issuer", tool_name, _printable(claimed)), did, resource

        # 3. The credential must be for *this* call. A credential for
        #    read_file reports/q3.txt must not authorise reports/q4.txt. The
        #    intent the credential claims is compared before it is verified,
        #    so a presentation to the wrong call is refused without the
        #    replay store remembering the credential (it stays usable for the
        #    call it was made for). Step 4 compares the verified intent again.
        try:
            expected_resource = compute_resource(args, resource_fn)
        except Exception as exc:
            return (
                Refusal("credential does not match request", tool_name, str(exc)),
                did,
                resource,
            )
        subject = credential.get("credentialSubject")
        claimed_intent = subject.get("intent") if isinstance(subject, dict) else None
        mismatch = self._intent_mismatch(claimed_intent, tool_name, expected_resource)
        if mismatch is not None:
            return mismatch, did, resource
        # Shield on the claimed issuer and intent, also before verification, so
        # a call the rules refuse does not use the credential up either. (The
        # same question is asked again on the verified values in step 5.)
        decision = self._shield.check(
            claimed,
            action=tool_name,
            target=self._config.target,
            resource=expected_resource,
        )
        if not decision.allow:
            return Refusal(decision.reason, tool_name), did, resource

        # 4. Verify it. Resolves the issuer key from did:key offline or
        #    did:web, then checks proof, issuer binding, proof purpose, the
        #    validity window, a delegation chain against the trusted starting
        #    points, (unless turned off) credentialStatus, and that this
        #    verifier has not accepted the same credential before.
        try:
            outcome = self._verifier.check_vouch_credential(
                credential,
                trusted_roots=self._config.chain_roots(),
                check_status=self._config.check_revocation,
            )
        except Exception:  # noqa: BLE001 - a verifier failure is a refusal
            return (
                Refusal("credential did not verify", tool_name, _FIXED_DETAIL),
                did,
                resource,
            )
        is_valid, passport = outcome
        if not is_valid or passport is None:
            return _verify_refusal(getattr(outcome, "reason", None), tool_name), did, resource
        if passport.iss != claimed:
            return (
                Refusal("credential did not verify", tool_name, _FIXED_DETAIL),
                did,
                resource,
            )
        mismatch = self._intent_mismatch(passport.intent, tool_name, expected_resource)
        if mismatch is not None:
            return mismatch, did, resource

        # 5. Shield.
        decision = self._shield.check(
            passport.iss,
            action=tool_name,
            target=self._config.target,
            resource=expected_resource,
        )
        if not decision.allow:
            return Refusal(decision.reason, tool_name), did, resource

        return None, did, resource

    def _intent_mismatch(
        self, intent: Any, tool_name: str, expected_resource: str
    ) -> Optional[Refusal]:
        """A refusal when ``intent`` is not exactly this call, else None."""
        intent = intent if isinstance(intent, dict) else {}
        if intent.get("action") != tool_name:
            return Refusal(
                "credential does not match request",
                tool_name,
                f"intent.action is {_short(intent.get('action'))}, called {tool_name!r}",
            )
        if intent.get("target") != self._config.target:
            return Refusal(
                "credential does not match request",
                tool_name,
                f"intent.target is {_short(intent.get('target'))}, "
                f"this server is {self._config.target!r}",
            )
        if intent.get("resource") != expected_resource:
            return Refusal(
                "credential does not match request",
                tool_name,
                "intent.resource does not match these arguments",
            )
        return None

    # -- wrapping ----------------------------------------------------------

    def wrap(
        self,
        fn: Callable[..., Any],
        *,
        tool_name: str,
        resource_fn: Optional[Callable[[Dict[str, Any]], str]] = None,
    ) -> Callable[..., Any]:
        """Return a function with a ``credential`` parameter that guards ``fn``.

        The wrapper carries a signature with ``credential`` appended, so the MCP
        SDK generates a schema that requires it. The argument is consumed here
        and never reaches ``fn``.

        A refusal is raised as an MCP ``ToolError`` carrying the structured
        reason, which the protocol reports to the client with ``isError`` set.
        Returning it as an ordinary value would leave a refusal looking like a
        result, which a model could read straight past; an error cannot be
        mistaken for data. The tool body still never sees an exception, because
        it is never entered.
        """
        guard = self

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = _bind(fn, args, kwargs)
                # Verification can fetch a DID document or a status list and
                # checks signatures: run it on a worker thread, so a slow
                # host never holds up the server's event loop.
                refusal = await asyncio.to_thread(
                    guard.check, tool_name, bound, resource_fn=resource_fn
                )
                if refusal is not None:
                    raise _tool_error(refusal)
                bound.pop(CREDENTIAL_ARG, None)
                return await fn(**bound)

        else:

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                bound = _bind(fn, args, kwargs)
                refusal = guard.check(tool_name, bound, resource_fn=resource_fn)
                if refusal is not None:
                    raise _tool_error(refusal)
                bound.pop(CREDENTIAL_ARG, None)
                return fn(**bound)

        _attach_credential_parameter(wrapper, fn)
        wrapper.__vouch_protected__ = True
        return wrapper


_FIXED_DETAIL = "signature, issuer binding, or validity window failed"

# Verifier reasons that are about status, mapped to fixed refusal reasons.
_STATUS_REFUSALS = {
    "revoked": "credential revoked",
    "suspended": "credential suspended",
    "status_unavailable": "revocation status unavailable",
    "this credential was already used": "credential already used",
}


def _claimed_issuer(credential: Dict[str, Any]) -> Optional[str]:
    issuer = credential.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) and issuer else None


def _short(value: Any) -> str:
    """A bounded repr of an unverified value, for a refusal detail."""
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _printable(value: str) -> Optional[str]:
    """``value`` for a log line or refusal detail, or None if it is not a plain DID."""
    if len(value) > 256 or any(not ch.isprintable() or ch.isspace() for ch in value):
        return None
    return value


def _verify_refusal(reason: Optional[str], tool_name: str) -> Refusal:
    """A fixed refusal for a failed verification. Nothing fetched is echoed."""
    if reason in _STATUS_REFUSALS:
        return Refusal(_STATUS_REFUSALS[reason], tool_name)
    if isinstance(reason, str) and reason.startswith("the chain's starting point"):
        return Refusal("credential did not verify", tool_name, "delegation chain is not trusted")
    return Refusal("credential did not verify", tool_name, _FIXED_DETAIL)


def _tool_error(refusal: Refusal) -> Exception:
    """An MCP ToolError carrying the refusal as JSON.

    A ToolError is an anticipated failure, so the SDK hands its text to the
    caller. Any other exception counts as a crash, and mcp 2.x would then tell
    the caller only "Error executing tool <name>", losing the reason.
    """
    payload = json.dumps(refusal.to_dict(), separators=(",", ":"))
    try:
        from mcp.server.mcpserver.exceptions import ToolError  # mcp >= 2.0
    except ImportError:
        try:
            from mcp.server.fastmcp.exceptions import ToolError  # type: ignore[no-redef]  # mcp 1.x
        except ImportError:  # pragma: no cover - SDK always present in practice
            return PermissionError(payload)
    return ToolError(payload)


def _bind(fn: Callable[..., Any], args: Sequence[Any], kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """Normalise a call to a plain dict of argument names to values."""
    bound = dict(kwargs)
    if args:
        names = [
            name
            for name, param in inspect.signature(fn).parameters.items()
            if param.kind
            in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        for name, value in zip(names, args):
            bound[name] = value
    return bound


def _attach_credential_parameter(wrapper: Callable[..., Any], fn: Callable[..., Any]) -> None:
    """Give ``wrapper`` ``fn``'s signature plus a required ``credential``."""
    signature = inspect.signature(fn)
    parameters: List[inspect.Parameter] = [
        p
        for p in signature.parameters.values()
        if p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    ]
    parameters.append(
        inspect.Parameter(CREDENTIAL_ARG, inspect.Parameter.KEYWORD_ONLY, annotation=str)
    )
    wrapper.__signature__ = signature.replace(parameters=parameters)

    annotations = dict(getattr(fn, "__annotations__", {}))
    annotations[CREDENTIAL_ARG] = str
    wrapper.__annotations__ = annotations

    doc = inspect.getdoc(fn) or ""
    wrapper.__doc__ = (
        f"{doc}\n\n"
        "Requires a Vouch Credential authorising exactly this call, passed as "
        "`credential` (the JSON returned by vouch-mcp's `sign`)."
    ).strip()
