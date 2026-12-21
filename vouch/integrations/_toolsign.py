"""
Signing one tool call, shared by the agent framework wrappers.

The Microsoft Agent Framework, Pydantic AI, Strands Agents, LlamaIndex and
Claude Agent SDK wrappers all do the same thing at the moment a tool is
about to run:

1. Sign the call as a Vouch Credential, with the agent's identity: the tool's
   name is the action, plus a target and the call's resource.
2. Under a grant (``parent=``, or the file ``VOUCH_GRANT`` names), sign it as a link of that grant's chain, with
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
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple, Union

from vouch._operator_grant import signer_grant
from vouch._wrapped import settings_of, signed_outside
from vouch.autosign import (
    NO_IDENTITY_PROBLEM,
    AmountField,
    IntentField,
    OnSigned,
    SigningRefusedError,
    _current_credential,
    _intent_field,
    _parent_intent,
    call_amount,
    with_own_defaults,
    call_arguments,
    identity_problem,
    is_async_callable,
    has_options,
    mark_signed,
    resolve_signer,
    sign_intent,
    to_wrap,
    with_earlier,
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
        # What a tool that was signed before brings along (see over()).
        self._skip: Tuple[str, ...] = ()
        self._default_target: Optional[Callable[[Dict[str, Any]], str]] = None
        self._default_resource: Optional[Callable[[Dict[str, Any]], str]] = None

    def _given(self) -> Dict[str, Any]:
        return {
            "signer": self.signer,
            "parent": self.parent,
            "action": self.action,
            "target": self.target,
            "resource": self.resource,
            "amount": self.amount,
            "valid_seconds": self.valid_seconds,
            "on_signed": self.on_signed,
            "post_quantum": self.post_quantum or None,
        }

    @property
    def has_options(self) -> bool:
        """True when a setting was given that a tool signed earlier lacks."""
        return has_options(*self._given().values())

    def settings(self, tool_name: str) -> Dict[str, Any]:
        """These settings for the mark of a wrapper that signs ``tool_name``
        (see :func:`vouch._wrapped.settings_of`)."""
        return {
            **self._given(),
            "action": tool_name if self.action is None else self.action,
            "tool_name": tool_name,
            "skip_arguments": self._skip,
            "default_target": self._target_by_default,
            "default_resource": self._resource_by_default,
            "required": True,
        }

    def over(self, earlier: Any) -> "CallSigner":
        """These settings for a tool that may be signed already: every
        setting that was not given is the one the tool is signed with now, so
        giving one setting never drops another. ``earlier`` is what signs the
        tool now: a ``CallSigner``, or the function inside the tool."""
        if isinstance(earlier, CallSigner):
            before = {**earlier.settings(""), "action": earlier.action}
        else:
            before = settings_of(earlier)
        if not before:
            return self
        now = with_earlier(self._given(), before)
        out = CallSigner(
            self.framework,
            on_refused=self.on_refused,
            **{name: now.get(name) for name in self._given() if name != "post_quantum"},
            post_quantum=bool(now.get("post_quantum")),
        )
        out._skip = tuple(now.get("skip_arguments") or ())
        out._default_target = now.get("default_target")
        out._default_resource = now.get("default_resource")
        return out

    def _target_by_default(self, arguments: Dict[str, Any]) -> str:
        if self._default_target is not None:
            return self._default_target(arguments)
        return f"{self.framework}:tool"

    def _resource_by_default(self, arguments: Dict[str, Any]) -> str:
        if self._default_resource is not None:
            return self._default_resource(arguments)
        from vouch.guard import call_resource

        return call_resource(arguments)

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

    def sign(
        self, tool_name: str, arguments: Any, defaults: Optional[Mapping[str, Any]] = None
    ) -> Dict[str, Any]:
        """Sign one call to ``tool_name`` with ``arguments`` (a mapping).
        ``defaults`` are what the tool uses for arguments the call leaves out.

        Returns the credential. The credential is also published as
        :func:`vouch.current_credential` for the tool body to read.

        Raises:
            SigningRefusedError: the call cannot be signed, so it must not run.
        """
        # Nothing signed yet for this call: no earlier credential may stand in for it.
        _current_credential.set(None)
        try:
            name = self.action_for(tool_name)
            parent, under, _ = signer_grant(self.signer, self.parent)
        except Exception as e:  # noqa: BLE001 - any failure refuses the call
            raise SigningRefusedError(f"{tool_name} was not run: {e}") from e
        signer = resolve_signer(self.signer)
        if signer is None:
            raise SigningRefusedError(
                f"{name} was not run: there is no identity to sign it{under} "
                f"({identity_problem() or NO_IDENTITY_PROBLEM})"
            )
        named: Dict[str, Any] = dict(arguments) if isinstance(arguments, Mapping) else {}
        for skipped in self._skip:
            named.pop(skipped, None)
        try:
            credential = self._sign(name, named, signer, {**(defaults or {}), **named}, parent)
        except Exception as e:  # noqa: BLE001 - any signing failure refuses the call
            hint = ""
            if parent is not None and self.resource is None:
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

    def _sign(
        self,
        name: str,
        named: Dict[str, Any],
        signer: Signer,
        filled: Dict[str, Any],
        parent: Optional[ParentCredential],
    ) -> Dict[str, Any]:
        target = (
            _intent_field(self.target, filled)
            or _parent_intent(parent).get("target")
            or self._target_by_default(named)
        )
        resource = _intent_field(self.resource, filled) or self._resource_by_default(named)
        extra: Dict[str, Any] = {}
        spend = call_amount(self.amount, filled, parent)
        if spend is not None:
            extra["amount"] = spend
        credential = sign_intent(
            name,
            target=target,
            resource=resource,
            signer=signer,
            parent=parent,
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

    A function that is signed already stays as it is when ``signing`` has no
    settings. When it does, they change the ones the function is signed with
    and the others stay, so its call is signed once.

    Raises:
        ValueError: there are settings, and the signed function is inside
            another decorator.
    """
    kept, fn = fn, to_wrap(fn, signing.has_options)
    if fn is None:
        return kept
    signing = signing.over(kept)

    def sign_call(args: tuple, kwargs: Dict[str, Any]) -> Optional[str]:
        if signed_outside(wrapper):  # by the tool made from this function
            return None
        arguments = call_arguments(fn, args, kwargs, skip=skip)
        if is_context is not None:
            arguments = {k: v for k, v in arguments.items() if not is_context(v)}
        try:
            signing.sign(tool_name, arguments, with_own_defaults(fn, {}, skip))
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

    mark_signed(wrapper, fn, gives_way=True, settings=signing.settings(tool_name))
    return wrapper
