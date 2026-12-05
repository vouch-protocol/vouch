"""
Signing one tool call, shared by the agent framework wrappers.

The Microsoft Agent Framework, Pydantic AI, Strands Agents, LlamaIndex and
Claude Agent SDK wrappers all do the same thing at the moment a tool is
about to run:

1. Sign the call as a Vouch Credential, with the agent's identity: the tool's
   name is the action, plus a target and the call's resource.
2. Under a grant (``parent=``), sign it as a link of that grant's chain, with
   the call's ``amount`` when the grant caps spend (``maxSpend``).
3. When the call cannot be signed (no identity, outside the grant, over the
   cap, an expired grant, a key that fails), the tool does not run. The model
   gets the refusal as the tool's answer, or the wrapper raises
   :class:`SigningRefusedError` when ``on_refused="raise"``.

A tool never runs unsigned. This module keeps that logic in one place, so
every wrapper refuses the same calls with the same words.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Union

from vouch.autosign import (
    NO_IDENTITY_PROBLEM,
    AmountField,
    IntentField,
    OnSigned,
    SigningRefusedError,
    _intent_field,
    _parent_intent,
    call_amount,
    call_arguments,
    identity_problem,
    is_async_callable,
    mark_signed,
    resolve_signer,
    sign_intent,
)
from vouch.signer import ParentCredential, Signer

__all__ = [
    "CallSigner",
    "SigningRefusedError",
    "refusal_text",
    "wrap_callable",
    "ON_REFUSED",
]

#: What a wrapper does with a call it cannot sign: answer the model with the
#: refusal (the default), or raise :class:`SigningRefusedError`.
ON_REFUSED = ("answer", "raise")

#: How the intent's action can be given: a fixed name, or a function of the
#: tool's name.
ActionField = Union[str, Callable[[str], str]]


def refusal_text(error: BaseException) -> str:
    """What a refused tool call answers the model: the tool did not run, and why."""
    return f"Refused by Vouch Protocol, so the tool did not run: {error}"


class CallSigner:
    """The signing settings of one wrapper, and the code that signs a call.

    Args:
        framework: Short name of the framework, used in the default target
            (``"<framework>:tool"``).
        signer: Who signs. Without one, the identity ``vouch init`` saved (or
            the one ``VOUCH_KEY`` names) is used. With no identity at all,
            every call is refused.
        parent: The grant, or grant chain (root first), every call is signed
            under. A call outside it is refused and does not run.
        action: The intent's action: a name, or a function of the tool's
            name. Default: the tool's name.
        target: A string, a template such as ``"calendar:{user}"`` filled
            from the call's arguments, or a function of the arguments.
            Default: the granted target under ``parent``, else
            ``"<framework>:tool"``.
        resource: Like ``target``. Default: the JCS form of the call's
            arguments, which a Vouch Protocol guard compares by default. Under
            a grant that narrows the resource, pass a template that names the
            arguments, for example ``"calendar:{user}/{day}"``.
        amount: The argument that holds what the call spends, or a function
            of the arguments. Signed as ``intent.amount``. Required under a
            grant that caps spend (``maxSpend``).
        valid_seconds: How long each call's credential stays valid.
        post_quantum: Sign each call with the post-quantum proof set
            (Ed25519 and ML-DSA-44, plus SLH-DSA when the signer holds that
            key), for a verifier that pins the agent's post-quantum key or
            requires one. Needs a signer with its keys in this process.
        on_signed: Receives each credential (one argument).
        on_refused: ``"answer"`` (the default) or ``"raise"``.

    Raises:
        ValueError: ``on_refused`` or ``action`` is not one of the forms above.
    """

    def __init__(
        self,
        framework: str,
        *,
        signer: Optional[Signer] = None,
        parent: Optional[ParentCredential] = None,
        action: Optional[ActionField] = None,
        target: Optional[IntentField] = None,
        resource: Optional[IntentField] = None,
        amount: Optional[AmountField] = None,
        valid_seconds: Optional[int] = None,
        on_signed: Optional[OnSigned] = None,
        on_refused: str = "answer",
        post_quantum: bool = False,
    ) -> None:
        if on_refused not in ON_REFUSED:
            raise ValueError("on_refused is 'answer' or 'raise'")
        if action is not None and not (isinstance(action, str) or callable(action)):
            raise ValueError("action is a name or a function of the tool's name")
        self.framework = framework
        self.signer = signer
        self.parent = parent
        self.action = action
        self.target = target
        self.resource = resource
        self.amount = amount
        self.valid_seconds = valid_seconds
        self.post_quantum = bool(post_quantum)
        self.on_signed = on_signed
        self.on_refused = on_refused

    @property
    def default_target(self) -> str:
        return f"{self.framework}:tool"

    def action_for(self, tool_name: str) -> str:
        """The intent's action for a call to ``tool_name``."""
        if self.action is None:
            return tool_name
        if isinstance(self.action, str):
            return self.action
        value = self.action(tool_name)
        if not isinstance(value, str) or not value:
            raise ValueError("an action function must return a non-empty string")
        return value

    def sign(self, tool_name: str, arguments: Any) -> Dict[str, Any]:
        """Sign one call to ``tool_name`` with ``arguments`` (a mapping).

        Returns the credential. The credential is also published as
        :func:`vouch.current_credential` for the tool body to read.

        Raises:
            SigningRefusedError: the call cannot be signed, so it must not run.
        """
        under = " under the grant" if self.parent is not None else ""
        try:
            name = self.action_for(tool_name)
        except Exception as e:  # noqa: BLE001 - any failure refuses the call
            raise SigningRefusedError(f"{tool_name} was not run: {e}") from e
        signer = resolve_signer(self.signer)
        if signer is None:
            raise SigningRefusedError(
                f"{name} was not run: there is no identity to sign it{under} "
                f"({identity_problem() or NO_IDENTITY_PROBLEM})"
            )
        named: Dict[str, Any] = dict(arguments) if isinstance(arguments, Mapping) else {}
        try:
            credential = self._sign(name, named, signer)
        except Exception as e:  # noqa: BLE001 - any signing failure refuses the call
            hint = ""
            if self.parent is not None and self.resource is None:
                hint = (
                    ". Pass resource= (for example 'calendar:{user}/{day}') to say which "
                    "resource this call acts on"
                )
            raise SigningRefusedError(
                f"{name} was not run: it cannot be signed{under} ({e}){hint}"
            ) from e
        if self.on_signed is not None:
            try:
                self.on_signed(credential)
            except Exception as e:  # noqa: BLE001 - a failed callback refuses the call
                # on_signed is often the audit sink. A call whose record could
                # not be kept does not run.
                raise SigningRefusedError(
                    f"{name} was not run: on_signed failed after signing ({e})"
                ) from e
        return credential

    def _sign(self, name: str, named: Dict[str, Any], signer: Signer) -> Dict[str, Any]:
        from vouch.guard import call_resource

        target = (
            _intent_field(self.target, named)
            or _parent_intent(self.parent).get("target")
            or self.default_target
        )
        resource = _intent_field(self.resource, named) or call_resource(named)
        extra: Dict[str, Any] = {}
        spend = call_amount(self.amount, named, self.parent)
        if spend is not None:
            extra["amount"] = spend
        credential = sign_intent(
            name,
            target=target,
            resource=resource,
            signer=signer,
            parent=self.parent,
            valid_seconds=self.valid_seconds,
            extra=extra or None,
            post_quantum=self.post_quantum,
        )
        if credential is None:  # pragma: no cover - the signer was resolved above
            raise SigningRefusedError(NO_IDENTITY_PROBLEM)
        return credential

    def refused(self, error: SigningRefusedError) -> str:
        """The tool's answer to a refused call; raises instead under
        ``on_refused="raise"``."""
        if self.on_refused == "raise":
            raise error
        return refusal_text(error)


def wrap_callable(
    fn: Callable[..., Any],
    tool_name: str,
    signing: CallSigner,
    *,
    is_context: Optional[Callable[[Any], bool]] = None,
    skip: Iterable[str] = (),
) -> Callable[..., Any]:
    """Wrap a tool function so each call is signed before it runs.

    The call's arguments are named by parameter (``f("alice")`` and
    ``f(user="alice")`` sign alike). Arguments that are the framework's own
    run context (``is_context``) or named in ``skip`` are not signed. An
    ``async def`` stays async. A refused call returns the refusal text (or
    raises, under ``on_refused="raise"``) and the function does not run.

    A function that is signed already is unwrapped first, so its call is
    signed once, with these settings.
    """
    while already_signed(fn) and getattr(fn, "__vouch_original__", None) is not None:
        fn = fn.__vouch_original__

    def sign_call(args: tuple, kwargs: Dict[str, Any]) -> Optional[str]:
        arguments = call_arguments(fn, args, kwargs, skip=skip)
        if is_context is not None:
            arguments = {k: v for k, v in arguments.items() if not is_context(v)}
        try:
            signing.sign(tool_name, arguments)
        except SigningRefusedError as e:
            return signing.refused(e)
        return None

    if is_async_callable(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            refusal = sign_call(args, kwargs)
            if refusal is not None:
                return refusal
            return await fn(*args, **kwargs)

        wrapper: Callable[..., Any] = async_wrapper
    else:

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            refusal = sign_call(args, kwargs)
            if refusal is not None:
                return refusal
            return fn(*args, **kwargs)

        wrapper = sync_wrapper

    mark_signed(wrapper, fn)
    return wrapper


def already_signed(fn: Any) -> bool:
    """True when ``fn`` is a Vouch Protocol signing wrapper."""
    return bool(getattr(fn, "__vouch_signed__", False))
