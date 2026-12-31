"""
Vouch Protocol Google ADK Integration.

Provides a Security Sidecar for Google Agent Development Kit (ADK) agents.
Handles cryptographic signing of tool calls, risk analysis, and audit
logging (to Google Cloud Logging when you turn it on).

A tool call that cannot be signed does not run: the wrapper raises
``SigningRefusedError`` (a ``PermissionError``) instead of running it
unsigned. Pass ``parent_credential=`` (a grant from ``vouch.delegate``) to sign every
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
from typing import TYPE_CHECKING, Any, Callable, Dict, NamedTuple, Optional, Tuple, Union

from vouch._corecall import WholeNumberError, exact_canonical_text
from vouch._person import offer_identity_soon
from vouch._template import WIDE_FIELD
from vouch._wrapped import SIGNED, mark, own_mark, post_quantum_setting, settings_of
from vouch.autosign import (
    AmountField,
    GuardCheck,
    IntentField,
    Ready,
    SigningRefusedError,
    _current_credential,
    _intent_field,
    _parent_intent,
    _resource_hint,
    arun_signed,
    call_amount,
    cannot_sign,
    card_resource,
    with_own_defaults,
    by_keyword,
    call_arguments,
    check_fits,
    check_layout,
    check_signable,
    find_signer,
    guard_setting,
    intent_of,
    no_signer_reason,
    is_async_callable,
    proofs_for,
    resolve_signer,
    sign_intent,
    signing_grant,
    tell_signed,
    through_args,
    to_wrap,
    what_a_function_takes,
    settings_action,
    with_earlier,
    run_signed,
    without_skipped,
)
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.agent import AgentIdentity
    from vouch.guard import Guard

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


#: One call as the risk policy judged it: its arguments by name, the
#: evaluation, why the policy stops it (None: it may run), and whether it
#: passed its arguments by position into a decorator's ``*args``.
_Judged = Tuple[Dict[str, Any], RiskEvaluation, Optional[str], Union[bool, str]]


class _SignedCall(NamedTuple):
    """What signing one judged call gave: why it must not run (``error_msg``
    from the policy, ``refusal`` from signing or the guard), or the signed
    call the guard still has to check."""

    timestamp: str
    args_hash: Optional[str]
    error_msg: Optional[str]
    refusal: Union[str, SigningRefusedError]
    check: Optional[GuardCheck]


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
    never runs unsigned on its own: only the computer's admin account can let
    such calls run (see ``vouch unsigned``), and never under a grant.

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
        parent_credential: Optional[ParentCredential] = None,
        resource: Optional[IntentField] = None,
        amount: Optional[AmountField] = None,
        valid_seconds: Optional[int] = None,
        post_quantum: Optional[bool] = None,
        guard: Optional[Guard] = None,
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
                the granted target under ``parent_credential``, else ``"adk:tool"``.
            signer: A Signer or an AgentIdentity to use. Without one (and without a key), the
                identity ``vouch init`` saved is used. Pass a helper made
                with ``AgentIdentity.helper`` itself, and each call is signed
                under the job card it holds.
            parent_credential: A delegation grant (or the grant chain this agent was
                handed). Every call is signed under it, and a call outside it
                is refused and not run. Default: the grant ``signer`` holds,
                else the one ``VOUCH_GRANT`` names.
            resource: What each call acts on (a string, template or
                function, like ``target``). Default: the JCS form of the
                call's arguments. Under a grant that narrows the resource,
                pass a template that names the arguments, for example
                ``"calendar:{user}/{day}"``. Not used under a job card, where
                a call is signed for the hash of its arguments.
            amount: The argument that holds what a call spends, or a function
                of the arguments that returns it, signed as
                ``intent.amount``. Required under a grant that caps spend
                (``maxSpend``).
            valid_seconds: How long each call's credential stays valid.
            post_quantum: True signs each call with both proofs, Ed25519 and
                ML-DSA, False with the Ed25519 key alone. Default: both
                proofs, or Ed25519 alone for a helper under its job card.
            guard: A ``vouch.Guard`` that checks each call under a job card
                here, after it is signed and before the tool runs. A call it
                refuses is logged as one that did not run. Leave it out when
                a server with its own guard checks the call.
        """
        self._own_signer = signer is not None or private_key is not None
        key_from = "the private_key given" if private_key is not None else "VOUCH_KEY"
        if private_key is None and did is not None:  # the DID of the key VOUCH_KEY holds
            from vouch.integrations._common import _key_from_env

            private_key, _ = _key_from_env(did)
        self._private_key = private_key
        did = did or os.getenv("VOUCH_DID")
        self._policy = risk_policy or RiskPolicy()
        self._log_name = log_name
        self._enable_cloud_logging = enable_cloud_logging
        self._block_high_risk = block_high_risk
        self._target = target
        self._parent = parent_credential
        self._resource = resource
        self._amount = amount
        self._valid_seconds = valid_seconds
        self._post_quantum = post_quantum_setting(post_quantum)
        self._guard = guard_setting(guard)

        # Initialize signer
        # A signer given stays as it is: an AgentIdentity may hold a grant to
        # sign under. One that holds no key stays too: each call is refused,
        # and is never signed by another identity.
        self._signer: Optional[Union[Signer, AgentIdentity]] = signer
        #: Why this integrator's own key cannot sign, said when a call is refused.
        self._signer_problem: Optional[str] = None
        if self._signer is None and self._private_key and did:
            try:
                self._signer = Signer(private_key=self._private_key, did=did)
            except Exception as e:
                self._signer_problem = f"{key_from} cannot sign: {e}"
                logger.warning(f"Failed to initialize Vouch signer: {e}")
        elif self._signer is None and self._private_key:
            self._signer_problem = f"{key_from} has no DID to sign as: pass did="
        found = None if self._signer is None else resolve_signer(self._signer)
        if self._signer is None and not self._private_key:
            # The process's own identity: looked up on each call, as @signed
            # does, so one switched or saved since is used.
            found = resolve_signer()
        get_did = getattr(found, "get_did", None)
        self._did = get_did() if get_did is not None else (did or "unsigned")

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
                "parent_credential": self._parent,
                "target": self._target,
                "resource": self._resource,
                "amount": self._amount,
                "valid_seconds": self._valid_seconds,
                "post_quantum": self._post_quantum,
                "guard": self._guard,
            },
            settings_of(tool),
        )
        tool = to_wrap(tool, True)
        tool_name = getattr(tool, "__name__", None) or getattr(tool, "name", None) or "tool"
        check_layout(  # its arguments are signed, logged and checked against the risk policy
            tool,
            tool_name,
            skip=_INJECTED,
            always=True,
            advice="give sign_tools a function whose arguments Python can read",
        )
        accepts = _accepted_injections(tool)

        def judge(args: tuple, kwargs: Dict[str, Any]) -> _Judged:
            """Check one call against the tool and the risk policy: its
            arguments by name, the evaluation, and why the policy stops it
            (None: it may run), and whether it passed its arguments by
            position into a decorator's ``*args``. A call that does not fit the tool fails here
            with Python's TypeError, before anything is signed or logged, and
            leaves no credential current."""
            _current_credential.set(None)
            check_fits(tool, args, {**kwargs, **dict.fromkeys(accepts)}, False)
            call_args = call_arguments(tool, args, kwargs, skip=_INJECTED)

            # Step 1: Evaluate risk
            risk_eval = self._policy.evaluate(tool_name, call_args)

            # Step 2: Check if action is allowed
            error_msg = None
            if risk_eval.level == RiskLevel.BLOCKED:
                error_msg = f"Action blocked by policy: {risk_eval.reason}"
            elif risk_eval.level == RiskLevel.HIGH:
                if self._block_high_risk:
                    error_msg = f"High-risk action blocked: {risk_eval.reason}"
                elif risk_eval.cooldown_remaining > 0:
                    error_msg = (
                        f"High-risk action in cooldown. Wait {risk_eval.cooldown_remaining:.0f}s"
                    )
            return call_args, risk_eval, error_msg, through_args(tool, args)

        def sign(judged: _Judged) -> _SignedCall:
            """Sign one call the policy has judged."""
            call_args, risk_eval, error_msg, through = judged

            # Step 3: Sign this exact call: the tool, the target, and the
            # arguments by name (their JCS form is the resource).
            timestamp = datetime.now(timezone.utc).isoformat()
            refusal: Union[str, SigningRefusedError] = ""
            args_hash: Optional[str] = None
            check: Optional[GuardCheck] = None
            try:
                canonical = _canonical_args(call_args)
                args_hash = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            except ValueError:
                # A whole number outside the 64-bit range: the call has no
                # exact form to sign, so it never runs. The text names no
                # value: it goes into the log.
                if error_msg is None:
                    error_msg = f"{tool_name} was not run: an argument {WIDE_FIELD}"
                    refusal = error_msg
            if error_msg is None:
                check, refusal = self._sign_call(
                    tool_name,
                    call_args,
                    risk_eval,
                    signing,
                    with_own_defaults(tool, {}, _INJECTED),
                    through,
                )
                if check is not None:
                    check = check._replace(takes=what_a_function_takes(tool))
            return _SignedCall(timestamp, args_hash, error_msg, refusal, check)

        def steps(
            judged: _Judged, signed: _SignedCall, args: tuple, kwargs: Dict[str, Any]
        ) -> Tuple[Callable[[], Ready], Callable[[SigningRefusedError], Any]]:
            """What :func:`vouch.autosign.run_signed` runs: the tool once the
            call is logged, and what to do with a call the guard refuses:
            log it, then raise."""

            def run() -> Any:
                return tool(*args, **{**kwargs, **before(judged, signed)})

            return lambda: (signed.check, run), lambda e: before(judged, signed._replace(refusal=e))

        def before(judged: _Judged, signed: _SignedCall) -> Dict[str, Any]:
            """Log one call the policy has judged, once it is signed and the
            guard has checked it; raise when it must not run. Returns the
            extra keyword arguments to inject."""
            call_args, risk_eval, _, _ = judged
            timestamp, args_hash, error_msg, refusal, check = signed
            vouch_signature: Any = "unsigned"
            agent_id = self._did
            if check is not None and check.credential is not None:
                # Signed by whom: maybe an identity saved since.
                vouch_signature, agent_id = check.credential, check.credential["issuer"]
            if refusal:
                # Never run unsigned: a call that cannot be signed is refused.
                error_msg = str(refusal)
            execution_allowed = error_msg is None

            # Step 4: Create audit log entry
            log_entry = AuditLogEntry(
                tool_name=tool_name,
                args=self._sanitize_args(call_args),
                risk_level=risk_eval.level.value,
                risk_reason=risk_eval.reason,
                timestamp=timestamp,
                agent_id=agent_id,
                vouch_signature=vouch_signature,
                execution_allowed=execution_allowed,
                error=error_msg,
                args_hash=args_hash,
            )

            # Step 5: Send to Cloud Logging
            self._log_to_cloud(log_entry, risk_eval.level)

            # Step 6: Execute or block
            if not execution_allowed:
                if isinstance(refusal, SigningRefusedError):
                    raise refusal
                if refusal:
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
            return extra

        if is_async_callable(tool):

            @functools.wraps(tool)
            async def async_wrapper(*args, **kwargs) -> Any:
                judged = judge(args, kwargs)
                asking = signing.get("signer") is None and self._signer is None
                if judged[2] is None and asking and not self._private_key:
                    # Only for a call the policy lets run.
                    await offer_identity_soon(tool_name, None, signing.get("parent_credential"))
                return await arun_signed(*steps(judged, sign(judged), args, kwargs))

            self._mark(async_wrapper)
            return async_wrapper

        @functools.wraps(tool)
        def wrapper(*args, **kwargs) -> Any:
            judged = judge(args, kwargs)
            return run_signed(*steps(judged, sign(judged), args, kwargs))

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
        through: Union[bool, str] = False,
    ) -> Tuple[Optional[GuardCheck], Union[str, SigningRefusedError]]:
        """Sign one call with ``signing`` (the integrator's settings, and the
        tool's earlier ones): ``(the signed call, "")``, which the ``guard``
        given still has to check, or ``(None, why it was not signed)``, as
        text or as the error that says so. The reason starts with the tool's
        name. The signed call holds no credential when no identity can sign it
        and a person let such calls run unsigned. A
        call refused for its own arguments never runs. ``through``: the call
        passed its arguments by position into a decorator's ``*args`` (see
        :func:`vouch.autosign.through_args`), which is refused."""
        _current_credential.set(None)  # no earlier credential may stand in for this call's

        def cannot(
            cause: str, parent_credential: Any = None, error: Optional[BaseException] = None
        ) -> Tuple[Optional[GuardCheck], Union[str, SigningRefusedError]]:
            try:
                parent_credential = (
                    signing.get("parent_credential")
                    if parent_credential is None
                    else parent_credential
                )
                cannot_sign(tool_name, cause, parent_credential, error)
            except SigningRefusedError as e:
                return None, e
            return checked(None, parent_credential), ""  # a person let such calls run unsigned

        def checked(credential: Optional[Dict[str, Any]], parent_credential: Any) -> GuardCheck:
            return GuardCheck(
                signing.get("guard"),
                signer,
                parent_credential,
                tool_name,
                settings_action(signing, tool_name),
                lambda: call_args,
                credential,
            )

        resource_field = signing.get("resource")
        signer = signing.get("signer") or self._signer  # None: the process's own identity
        try:
            given_under = signing_grant(
                tool_name,
                signer,
                signing.get("parent_credential"),
                action=settings_action(signing, tool_name),
                target=signing.get("target"),
            )
        except SigningRefusedError as e:
            return None, e
        parent_credential, under = given_under.parent, given_under.words
        # What the call is signed for comes from its own arguments first: a
        # call refused for them never runs, whatever the admin account set.
        not_run = f"{tool_name} was not run: it cannot be signed{under}"
        if through:  # the arguments themselves are signed
            moved = through if isinstance(through, str) else "arguments"
            return None, f"{not_run}: {by_keyword(tool_name, moved)}"
        try:
            call_args = without_skipped(
                call_args, signing.get("skip_arguments", ()), parent_credential
            )
            filled = {**defaults, **call_args}
            default_target = signing.get("default_target") or (lambda _: "adk:tool")
            target = (
                _intent_field(signing.get("target"), filled)
                or _parent_intent(parent_credential).get("target")
                or default_target(call_args)
            )
            default_resource = signing.get("default_resource") or _canonical_args
            action = settings_action(signing, tool_name)
            resource = (
                card_resource(parent_credential, action, target, call_args)
                or _intent_field(resource_field, filled)
                or default_resource(call_args)
            )
            extra: Dict[str, Any] = {"riskLevel": risk_eval.level.value}
            spend = call_amount(signing.get("amount"), filled, parent_credential)
            if spend is not None:
                extra["amount"] = spend
            # Whatever the signer would refuse in them refuses the call here.
            check_signable(intent_of(action, target, resource, extra=extra))
        except Exception as e:  # noqa: BLE001 - arguments that cannot be signed refuse the call
            hint = (
                "" if resource_field is not None else _resource_hint(parent_credential, call_args)
            )
            # The refusal goes into the log, so a number's digits stay out of it.
            why = f"a value {WIDE_FIELD}" if isinstance(e, WholeNumberError) else e
            return None, f"{not_run} ({why}){hint}"
        if signer is None and self._private_key:  # this integrator's own key cannot sign
            return cannot(self._no_signer_reason())
        try:
            found, _ = find_signer(tool_name, signer, under=given_under)
        except SigningRefusedError as e:
            return None, str(e)
        if found is None:
            return checked(None, parent_credential), ""  # a person let such calls run unsigned
        try:
            credential = sign_intent(
                action,
                target=target,
                resource=resource,
                signer=found,
                parent_credential=parent_credential,
                valid_seconds=signing.get("valid_seconds"),
                extra=extra,
                **proofs_for(signing.get("post_quantum"), parent_credential, signer),
            )
        except Exception as e:  # noqa: BLE001 - any signing failure refuses the call
            hint = (
                "" if resource_field is not None else _resource_hint(parent_credential, call_args)
            )
            return cannot(f"it cannot be signed{under} ({e}){hint}", parent_credential, e)
        if signing.get("on_signed") is not None:
            try:
                tell_signed(signing["on_signed"], credential, tool_name)
            except SigningRefusedError as e:
                return None, str(e)
            except Exception as e:  # noqa: BLE001 - a failed audit refuses the call
                return None, f"{tool_name} was not run: it cannot be signed{under} ({e})"
        return checked(credential, parent_credential), ""

    def _no_signer_reason(self) -> str:
        """Why a call has no identity to sign it: this integrator's own key
        when it holds one, else what looking for the identity found."""
        if self._signer_problem is not None:
            return f"it could not be signed ({self._signer_problem})"
        return no_signer_reason()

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
    is put in as its ``repr``, so the hash still changes when it does.

    Raises:
      ValueError: an argument holds a whole number outside the 64-bit range,
        or a float whose JSON text reads back as another whole number. Write
        such an amount as text.
    """
    try:
        return exact_canonical_text(call_args, floats=True)
    except (TypeError, ValueError) as exc:
        _whole_number_refused(exc)
        return exact_canonical_text({k: _plain(v) for k, v in call_args.items()}, floats=True)


def _plain(value: Any) -> Any:
    try:
        exact_canonical_text(value, floats=True)
        return value
    except (TypeError, ValueError) as exc:
        _whole_number_refused(exc)
        return repr(value)


def _whole_number_refused(exc: BaseException) -> None:
    """Raise ``exc`` again when it is the refusal of a whole number outside
    the 64-bit range: its text form would match a text argument."""
    if isinstance(exc, WholeNumberError):
        raise exc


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
