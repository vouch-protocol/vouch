"""
Vouch Protocol Google ADK Integration.

Provides a Security Sidecar for Google Agent Development Kit (ADK) agents.
Handles cryptographic signing of tool calls, risk analysis, and audit
logging (to Google Cloud Logging when you turn it on).

A tool call that cannot be signed does not run: the wrapper raises
``SigningRefusedError`` (a ``PermissionError``) instead of running it
unsigned. Pass ``parent=`` (a grant from ``vouch.delegate``) to sign every
call under a delegation.

Example:
    >>> from vouch.integrations.adk import VouchIntegrator, RiskPolicy
    >>>
    >>> integrator = VouchIntegrator()
    >>> protected_tools = integrator.sign_tools([transfer_funds, get_balance])
    >>>
    >>> # Now use protected_tools with your ADK agent
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, Optional, Tuple

from vouch._operator_grant import OperatorGrantError, signer_grant
from vouch._wrapped import SIGNED, mark, own_mark, settings_of
from vouch.crypto import jcs
from vouch.autosign import (
    NO_IDENTITY_PROBLEM,
    AmountField,
    IntentField,
    SigningRefusedError,
    _intent_field,
    _parent_intent,
    call_amount,
    with_own_defaults,
    call_arguments,
    identity_problem,
    is_async_callable,
    resolve_signer,
    sign_intent,
    to_wrap,
    settings_action,
    with_earlier,
)
from vouch.signer import ParentCredential, Signer

# Configure module logger
logger = logging.getLogger(__name__)


class RiskLevel(Enum):
    """Risk classification for tool calls.

    Attributes:
        LOW: Read-only operations (get, search, read)
        MEDIUM: Standard state changes (default)
        HIGH: Financial or destructive operations
        BLOCKED: Zero-tolerance actions that should never execute
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    BLOCKED = "blocked"


@dataclass
class RiskEvaluation:
    """Result of risk policy evaluation.

    Attributes:
        level: The assessed risk level
        reason: Human-readable explanation
        cooldown_remaining: Seconds until action is allowed (for rate-limited)
    """

    level: RiskLevel
    reason: str
    cooldown_remaining: float = 0.0


class RiskPolicy:
    """Configurable risk evaluation engine for tool calls.

    Evaluates tool names and arguments against configurable rules
    to determine the risk level of any given action.

    Example:
        >>> policy = RiskPolicy(
        ...     custom_rules={"delete_account": RiskLevel.BLOCKED},
        ...     high_patterns=[r".*password.*", r".*credential.*"],
        ... )
        >>> result = policy.evaluate("delete_account", {})
        >>> assert result.level == RiskLevel.BLOCKED
    """

    # Default patterns for risk classification
    LOW_PATTERNS = [
        r"^get_.*",
        r"^read_.*",
        r"^search_.*",
        r"^list_.*",
        r"^fetch_.*",
        r"^query_.*",
        r"^check_.*",
        r"^verify_.*",
    ]

    HIGH_PATTERNS = [
        r".*transfer.*",
        r".*payment.*",
        r".*pay_.*",
        r".*delete.*",
        r".*remove.*",
        r".*update.*",
        r".*modify.*",
        r".*create_.*(?:user|account|admin).*",
        r".*send_(?:money|funds|crypto).*",
        r".*withdraw.*",
    ]

    BLOCKED_PATTERNS = [
        r".*drop_database.*",
        r".*truncate.*",
        r".*format_disk.*",
        r".*rm_rf.*",
        r".*sudo.*",
        r".*exec_shell.*",
    ]

    def __init__(
        self,
        custom_rules: Optional[dict[str, RiskLevel]] = None,
        low_patterns: Optional[list[str]] = None,
        high_patterns: Optional[list[str]] = None,
        blocked_patterns: Optional[list[str]] = None,
        cooldown_seconds: float = 60.0,
        enable_cooldown: bool = True,
    ):
        """Initialize the risk policy.

        Args:
            custom_rules: Explicit tool_name -> RiskLevel mappings
            low_patterns: Additional regex patterns for LOW risk
            high_patterns: Additional regex patterns for HIGH risk
            blocked_patterns: Additional regex patterns for BLOCKED
            cooldown_seconds: Cooldown period for HIGH risk actions
            enable_cooldown: Whether to enforce cooldowns
        """
        self.custom_rules = custom_rules or {}
        self.cooldown_seconds = cooldown_seconds
        self.enable_cooldown = enable_cooldown

        # Compile regex patterns
        self._low_patterns = [
            re.compile(p, re.IGNORECASE) for p in (self.LOW_PATTERNS + (low_patterns or []))
        ]
        self._high_patterns = [
            re.compile(p, re.IGNORECASE) for p in (self.HIGH_PATTERNS + (high_patterns or []))
        ]
        self._blocked_patterns = [
            re.compile(p, re.IGNORECASE) for p in (self.BLOCKED_PATTERNS + (blocked_patterns or []))
        ]

        # Track last execution time for HIGH risk tools (for rate limiting)
        self._last_high_risk_call: dict[str, float] = {}

    def evaluate(self, tool_name: str, args: dict[str, Any]) -> RiskEvaluation:
        """Evaluate the risk level of a tool call.

        Args:
            tool_name: Name of the tool being called
            args: Arguments passed to the tool

        Returns:
            RiskEvaluation with level, reason, and cooldown info
        """
        # Check custom rules first (highest priority)
        if tool_name in self.custom_rules:
            level = self.custom_rules[tool_name]
            return RiskEvaluation(
                level=level,
                reason=f"Custom rule: {tool_name} -> {level.value}",
            )

        # Check BLOCKED patterns
        for pattern in self._blocked_patterns:
            if pattern.match(tool_name):
                return RiskEvaluation(
                    level=RiskLevel.BLOCKED,
                    reason=f"Blocked pattern match: {pattern.pattern}",
                )

        # Check HIGH patterns
        for pattern in self._high_patterns:
            if pattern.match(tool_name):
                # Check cooldown
                cooldown_remaining = self._check_cooldown(tool_name)
                if cooldown_remaining > 0:
                    return RiskEvaluation(
                        level=RiskLevel.HIGH,
                        reason=f"High-risk pattern match: {pattern.pattern} (cooldown active)",
                        cooldown_remaining=cooldown_remaining,
                    )
                return RiskEvaluation(
                    level=RiskLevel.HIGH,
                    reason=f"High-risk pattern match: {pattern.pattern}",
                )

        # Check arguments for sensitive data patterns
        args_str = str(args).lower()
        sensitive_patterns = ["password", "secret", "token", "credential", "api_key"]
        for sensitive in sensitive_patterns:
            if sensitive in args_str:
                return RiskEvaluation(
                    level=RiskLevel.HIGH,
                    reason=f"Sensitive argument detected: {sensitive}",
                )

        # Check LOW patterns
        for pattern in self._low_patterns:
            if pattern.match(tool_name):
                return RiskEvaluation(
                    level=RiskLevel.LOW,
                    reason=f"Low-risk pattern match: {pattern.pattern}",
                )

        # Default to MEDIUM
        return RiskEvaluation(
            level=RiskLevel.MEDIUM,
            reason="Default classification",
        )

    def _check_cooldown(self, tool_name: str) -> float:
        """Check if a tool is in cooldown period.

        Returns:
            Remaining cooldown seconds, or 0 if not in cooldown
        """
        if not self.enable_cooldown:
            return 0.0

        last_call = self._last_high_risk_call.get(tool_name, 0)
        elapsed = time.time() - last_call

        if elapsed < self.cooldown_seconds:
            return self.cooldown_seconds - elapsed
        return 0.0

    def record_high_risk_call(self, tool_name: str) -> None:
        """Record that a HIGH risk tool was executed (for cooldown tracking)."""
        self._last_high_risk_call[tool_name] = time.time()


@dataclass
class AuditLogEntry:
    """Structured audit log entry for tool calls."""

    tool_name: str
    args: dict[str, Any]
    risk_level: str
    risk_reason: str
    timestamp: str
    agent_id: str
    vouch_signature: Any
    execution_allowed: bool
    error: Optional[str] = None
    args_hash: Optional[str] = None


class VouchIntegrator:
    """Security middleware for Google ADK agents.

    Wraps tool functions to provide:
    - Cryptographic signing of every tool call: a Vouch Credential whose
      intent is the tool's name (action), ``target``, and the JCS form of the
      call's arguments, named by parameter (resource, unless ``resource=``
      says otherwise)
    - Risk-based policy enforcement
    - Audit logging: to this module's logger, and to Google Cloud Logging
      when ``enable_cloud_logging=True``

    A call that cannot be signed (no identity, a call outside the grant, a
    key that fails) is not run: ``SigningRefusedError`` is raised. A tool
    never runs unsigned.

    The tool gets ``_vouch_signature`` (the credential) and
    ``_vouch_risk_level`` only when it declares those parameters (or
    ``**kwargs``); any other tool is called with its own arguments only.
    ``async def`` tools stay async.

    Example:
        >>> integrator = VouchIntegrator(
        ...     risk_policy=RiskPolicy(cooldown_seconds=30),
        ... )
        >>>
        >>> @tool
        >>> def transfer_funds(amount: int, to_account: str) -> str:
        ...     return f"Transferred ${amount} to {to_account}"
        >>>
        >>> protected = integrator.sign_tools([transfer_funds])
    """

    def __init__(
        self,
        private_key: Optional[str] = None,
        did: Optional[str] = None,
        risk_policy: Optional[RiskPolicy] = None,
        log_name: str = "agent-audit-log",
        enable_cloud_logging: bool = False,
        block_high_risk: bool = False,
        target: Optional[IntentField] = None,
        signer: Optional[Signer] = None,
        parent: Optional[ParentCredential] = None,
        resource: Optional[IntentField] = None,
        amount: Optional[AmountField] = None,
        valid_seconds: Optional[int] = None,
    ):
        """Initialize the Vouch integrator.

        Args:
            private_key: JWK JSON string. Falls back to the key VOUCH_KEY names.
            did: Agent DID. Falls back to VOUCH_DID env var.
            risk_policy: Custom risk policy. Uses default if not provided.
            log_name: Google Cloud Logging log name.
            enable_cloud_logging: Send each audit entry, with the call's
                credential, to Google Cloud Logging. Off by default: nothing
                leaves the process unless you turn it on.
            block_high_risk: If True, HIGH risk actions are blocked (not just logged).
            target: The ``intent.target`` each call is signed for: a string,
                a template such as ``"calendar:{user}"`` filled from the
                call's arguments, or a function of the arguments. Default:
                the granted target under ``parent``, else ``"adk:tool"``.
            signer: A Signer to use. Without one (and without a key), the
                identity ``vouch init`` saved is used.
            parent: A delegation grant (or the grant chain this agent was
                handed). Every call is signed under it, and a call outside it
                is refused and not run.
            resource: What each call acts on (a string, template or
                function, like ``target``). Default: the JCS form of the
                call's arguments. Under a grant that narrows the resource,
                pass a template that names the arguments, for example
                ``"calendar:{user}/{day}"``.
            amount: The argument that holds what a call spends, or a function
                of the arguments that returns it, signed as
                ``intent.amount``. Required under a grant that caps spend
                (``maxSpend``).
            valid_seconds: How long each call's credential stays valid.
        """
        self._own_signer = signer is not None or private_key is not None
        if private_key is None:
            from vouch.integrations._common import _key_from_env

            private_key, env_did = _key_from_env(did)
            did = did or env_did
        self._private_key = private_key
        did = did or os.getenv("VOUCH_DID")
        self._policy = risk_policy or RiskPolicy()
        self._log_name = log_name
        self._enable_cloud_logging = enable_cloud_logging
        self._block_high_risk = block_high_risk
        self._target = target
        self._parent = parent
        self._resource = resource
        self._amount = amount
        self._valid_seconds = valid_seconds

        # Initialize signer
        self._signer: Optional[Signer] = signer
        if self._signer is None and self._private_key and did:
            try:
                self._signer = Signer(private_key=self._private_key, did=did)
            except Exception as e:
                logger.warning(f"Failed to initialize Vouch signer: {e}")
        if self._signer is None and not self._private_key:
            self._signer = resolve_signer()
        self._did = self._signer.get_did() if self._signer is not None else (did or "unsigned")

        # Initialize Google Cloud Logging (lazy)
        self._cloud_logger = None

    def _get_cloud_logger(self):
        """Lazily initialize Google Cloud Logging client."""
        if self._cloud_logger is not None:
            return self._cloud_logger

        if not self._enable_cloud_logging:
            return None

        try:
            from google.cloud import logging as cloud_logging

            client = cloud_logging.Client()
            self._cloud_logger = client.logger(self._log_name)
            return self._cloud_logger
        except ImportError:
            logger.warning(
                "google-cloud-logging not installed. Install with: pip install google-cloud-logging"
            )
            return None
        except Exception as e:
            logger.warning(f"Failed to initialize Cloud Logging: {e}")
            return None

    def sign_tools(self, tools: list[Callable]) -> list[Callable]:
        """Wrap a list of tool functions with Vouch security.

        Args:
            tools: List of tool functions to sign

        Returns:
            List of wrapped tool functions with same signatures

        Raises:
            TypeError: a tool is not callable.
        """
        return [self._wrap_tool(tool) for tool in tools]

    def _wrap_tool(self, tool: Callable) -> Callable:
        """Wrap a single tool function with security middleware."""
        if not callable(tool):
            raise TypeError(f"cannot protect a {type(tool).__name__}: it is not callable")
        own = own_mark(tool, SIGNED)
        if own is not None and own.facts.get("integrator") is self:
            return tool
        # What is given here is put in place; a grant, a signer or a cap the
        # tool is signed with already stays when this integrator names none.
        signing = with_earlier(
            {
                "signer": self._signer if self._own_signer else None,
                "parent": self._parent,
                "target": self._target,
                "resource": self._resource,
                "amount": self._amount,
                "valid_seconds": self._valid_seconds,
            },
            settings_of(tool),
        )
        tool = to_wrap(tool, True)
        tool_name = getattr(tool, "__name__", None) or getattr(tool, "name", None) or "tool"
        accepts = _accepted_injections(tool)

        def before(args: tuple, kwargs: Dict[str, Any]) -> Tuple[Dict[str, Any], RiskLevel]:
            """Evaluate, sign and log one call; raise when it must not run.
            Returns the extra keyword arguments to inject."""
            call_args = call_arguments(tool, args, kwargs, skip=_INJECTED)

            # Step 1: Evaluate risk
            risk_eval = self._policy.evaluate(tool_name, call_args)

            # Step 2: Check if action is allowed
            execution_allowed = True
            error_msg = None

            if risk_eval.level == RiskLevel.BLOCKED:
                execution_allowed = False
                error_msg = f"Action blocked by policy: {risk_eval.reason}"
            elif risk_eval.level == RiskLevel.HIGH:
                if self._block_high_risk:
                    execution_allowed = False
                    error_msg = f"High-risk action blocked: {risk_eval.reason}"
                elif risk_eval.cooldown_remaining > 0:
                    execution_allowed = False
                    error_msg = (
                        f"High-risk action in cooldown. Wait {risk_eval.cooldown_remaining:.0f}s"
                    )

            # Step 3: Sign this exact call: the tool, the target, and the
            # arguments by name (their JCS form is the resource).
            timestamp = datetime.now(timezone.utc).isoformat()
            canonical = _canonical_args(call_args)
            args_hash = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            vouch_signature: Any = "unsigned"
            signing_refused = False
            if execution_allowed:
                credential, refusal = self._sign_call(
                    tool_name,
                    call_args,
                    risk_eval,
                    signing,
                    with_own_defaults(tool, {}, _INJECTED),
                )
                if credential is not None:
                    vouch_signature = credential
                else:
                    # Never run unsigned: a call that cannot be signed is refused.
                    execution_allowed = False
                    signing_refused = True
                    error_msg = refusal

            # Step 4: Create audit log entry
            log_entry = AuditLogEntry(
                tool_name=tool_name,
                args=self._sanitize_args(call_args),
                risk_level=risk_eval.level.value,
                risk_reason=risk_eval.reason,
                timestamp=timestamp,
                agent_id=self._did,
                vouch_signature=vouch_signature,
                execution_allowed=execution_allowed,
                error=error_msg,
                args_hash=args_hash,
            )

            # Step 5: Send to Cloud Logging
            self._log_to_cloud(log_entry, risk_eval.level)

            # Step 6: Execute or block
            if not execution_allowed:
                if signing_refused:
                    raise SigningRefusedError(error_msg)
                raise PermissionError(error_msg)

            # Record high-risk execution for cooldown
            if risk_eval.level == RiskLevel.HIGH:
                self._policy.record_high_risk_call(tool_name)

            # Step 7: Hand the signature to a tool that asks for it, and only then.
            extra: Dict[str, Any] = {}
            if "_vouch_signature" in accepts:
                extra["_vouch_signature"] = vouch_signature
            if "_vouch_risk_level" in accepts:
                extra["_vouch_risk_level"] = risk_eval.level.value
            return extra, risk_eval.level

        if is_async_callable(tool):

            @functools.wraps(tool)
            async def async_wrapper(*args, **kwargs) -> Any:
                extra, _ = before(args, kwargs)
                return await tool(*args, **{**kwargs, **extra})

            self._mark(async_wrapper)
            return async_wrapper

        @functools.wraps(tool)
        def wrapper(*args, **kwargs) -> Any:
            extra, _ = before(args, kwargs)
            return tool(*args, **{**kwargs, **extra})

        self._mark(wrapper)
        return wrapper

    def _mark(self, wrapper: Callable) -> None:
        """No other signing call may take this wrapper off: it also holds the
        risk policy and the audit log."""
        mark(wrapper, SIGNED, None, integrator=self)

    def _sign_call(
        self,
        tool_name: str,
        call_args: Dict[str, Any],
        risk_eval: RiskEvaluation,
        signing: Dict[str, Any],
        defaults: Dict[str, Any],
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        """Sign one call with ``signing`` (the integrator's settings, and the
        tool's earlier ones): ``(credential, "")``, or ``(None, why it was not
        signed)``. The reason starts with the tool's name."""
        signer = signing.get("signer") or self._signer
        resource_field = signing.get("resource")
        call_args = {
            k: v for k, v in call_args.items() if k not in signing.get("skip_arguments", ())
        }
        filled = {**defaults, **call_args}
        if signer is None:
            return None, (
                f"{tool_name} was not run: there is no identity to sign it "
                f"({identity_problem() or NO_IDENTITY_PROBLEM})"
            )
        try:
            parent, under, _ = signer_grant(signer, signing.get("parent"))
        except OperatorGrantError as e:
            return None, f"{tool_name} was not run: {e}"
        try:
            default_target = signing.get("default_target") or (lambda _: "adk:tool")
            target = (
                _intent_field(signing.get("target"), filled)
                or _parent_intent(parent).get("target")
                or default_target(call_args)
            )
            default_resource = signing.get("default_resource") or _canonical_args
            resource = _intent_field(resource_field, filled) or default_resource(call_args)
            extra: Dict[str, Any] = {"riskLevel": risk_eval.level.value}
            spend = call_amount(signing.get("amount"), filled, parent)
            if spend is not None:
                extra["amount"] = spend
            credential = sign_intent(
                settings_action(signing, tool_name),
                target=target,
                resource=resource,
                signer=signer,
                parent=parent,
                valid_seconds=signing.get("valid_seconds"),
                extra=extra,
                post_quantum=bool(signing.get("post_quantum")),
            )
            if credential is not None and signing.get("on_signed") is not None:
                signing["on_signed"](credential)
        except Exception as e:  # noqa: BLE001 - any signing failure refuses the call
            hint = ""
            if parent is not None and resource_field is None:
                hint = (
                    ". Pass resource= (for example 'calendar:{user}/{day}') to say which "
                    "resource this call acts on"
                )
            return None, f"{tool_name} was not run: it cannot be signed{under} ({e}){hint}"
        if credential is None:
            return None, (
                f"{tool_name} was not run: there is no identity to sign it "
                f"({identity_problem() or NO_IDENTITY_PROBLEM})"
            )
        return credential, ""

    def _sanitize_args(self, args: dict[str, Any]) -> dict[str, Any]:
        """Remove sensitive data from args before logging."""
        sanitized = {}
        sensitive_keys = {"password", "secret", "token", "api_key", "credential", "key"}

        for key, value in args.items():
            if any(s in key.lower() for s in sensitive_keys):
                sanitized[key] = "[REDACTED]"
            elif isinstance(value, str) and len(value) > 100:
                sanitized[key] = value[:100] + "...[truncated]"
            else:
                sanitized[key] = value

        return sanitized

    def _log_to_cloud(self, entry: AuditLogEntry, risk_level: RiskLevel) -> None:
        """Send structured log to Google Cloud Logging with retry."""
        cloud_logger = self._get_cloud_logger()
        if not cloud_logger:
            # Fall back to standard logging
            logger.info(f"Audit: {entry.tool_name} | Risk: {entry.risk_level}")
            return

        # Map risk level to GCP severity
        severity_map = {
            RiskLevel.LOW: "INFO",
            RiskLevel.MEDIUM: "NOTICE",
            RiskLevel.HIGH: "CRITICAL",
            RiskLevel.BLOCKED: "ALERT",
        }
        severity = severity_map.get(risk_level, "DEFAULT")

        # Prepare structured log
        struct = {
            "args_hash": entry.args_hash,
            "tool_name": entry.tool_name,
            "risk_level": entry.risk_level,
            "risk_reason": entry.risk_reason,
            "timestamp": entry.timestamp,
            "agent_id": entry.agent_id,
            "vouch_signature": entry.vouch_signature,
            "execution_allowed": entry.execution_allowed,
        }
        if entry.error:
            struct["error"] = entry.error

        # Retry logic for transient failures
        max_retries = 3
        for attempt in range(max_retries):
            try:
                cloud_logger.log_struct(struct, severity=severity)
                return
            except Exception as e:
                if attempt == max_retries - 1:
                    logger.error(
                        f"Failed to log to Cloud Logging after {max_retries} attempts: {e}"
                    )
                else:
                    time.sleep(0.1 * (attempt + 1))  # Exponential backoff


_INJECTED = ("_vouch_signature", "_vouch_risk_level")


def _accepted_injections(tool: Callable) -> frozenset:
    """Which of the injected keywords ``tool`` accepts by name (or through **kwargs)."""
    try:
        params = inspect.signature(tool).parameters
    except (TypeError, ValueError):
        return frozenset()
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return frozenset(_INJECTED)
    return frozenset(name for name in _INJECTED if name in params)


def _canonical_args(call_args: Dict[str, Any]) -> str:
    """The JCS form of a call's arguments. A value JCS cannot hold (an object)
    is put in as its ``repr``, so the hash still changes when it does."""
    try:
        return jcs.canonicalize_str(call_args)
    except (TypeError, ValueError):
        return jcs.canonicalize_str({k: _plain(v) for k, v in call_args.items()})


def _plain(value: Any) -> Any:
    try:
        jcs.canonicalize_str(value)
        return value
    except (TypeError, ValueError):
        return repr(value)


# Convenience function for quick setup
def protect_tools(
    tools: list[Callable],
    block_high_risk: bool = False,
) -> list[Callable]:
    """Quick helper to protect a list of tools with default settings.

    Args:
        tools: List of tool functions
        block_high_risk: Whether to block HIGH risk actions. Risk comes from
            the tool's name (``RiskPolicy`` patterns: names containing
            transfer, payment, delete, update and the like are HIGH) and from
            sensitive words in its arguments, so with this on such a tool is
            refused with ``PermissionError``.

    Returns:
        Protected tool list ready for ADK agent

    Example:
        >>> from vouch.integrations.adk import protect_tools
        >>> protected = protect_tools([my_tool_1, my_tool_2])
    """
    integrator = VouchIntegrator(block_high_risk=block_high_risk)
    return integrator.sign_tools(tools)
