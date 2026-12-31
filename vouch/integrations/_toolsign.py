"""
Signing one tool call, shared by the agent framework wrappers.

The Microsoft Agent Framework, Pydantic AI, Strands Agents, LlamaIndex and
Claude Agent SDK wrappers all do the same thing at the moment a tool is
about to run:

1. Sign the call as a Vouch Credential, with the agent's identity: the tool's
   name is the action, plus a target and the call's resource.
2. Under a grant (``parent_credential=``, or the file ``VOUCH_GRANT`` names), sign it as a link of that grant's chain, with
   the call's ``amount`` when the grant caps spend (``maxSpend``).
3. When the call cannot be signed (no identity, outside the grant, over the
   cap, an expired grant, a key that fails), the tool does not run. The model
   gets the refusal as the tool's answer, or the wrapper raises
   :class:`SigningRefusedError` when ``on_refused="raise"``.

A tool never runs unsigned on its own (only the computer's admin account can
let such calls run: see ``vouch unsigned``). This module keeps that logic in
one place, so every wrapper refuses the same calls with the same words.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple, Union

from vouch._help import help_for, is_table_text
from vouch._person import offer_identity_soon
from vouch._wrapped import post_quantum_setting, settings_of, signed_outside
from vouch.autosign import (
    AmountField,
    _post_quantum_of,
    IntentField,
    OnSigned,
    SigningRefusedError,
    _current_credential,
    _intent_field,
    _parent_intent,
    _resource_hint,
    by_keyword,
    call_amount,
    with_own_defaults,
    call_arguments,
    cannot_sign,
    check_fits,
    check_signable,
    check_layout,
    find_signer,
    from_arguments,
    intent_of,
    is_async_callable,
    has_options,
    mark_signed,
    plain_on_signed,
    refuse_call,
    sign_intent,
    signing_grant,
    tell_signed,
    through_args,
    to_wrap,
    with_earlier,
)
from vouch.signer import ParentCredential, Signer

__all__ = [
    "CallSigner",
    "SigningRefusedError",
    "refusal_help",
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


def refusal_help(error: BaseException) -> Optional[str]:
    """What to do next about a refused call, in one or two plain sentences,
    or None when the help table has nothing for it.

    It is the error's own ``help`` when that is one of the table's texts,
    else the help the table gives the error's text. Either way it is fixed
    text from the table, so it never repeats an argument, a key or a path.
    """
    found = getattr(error, "help", None)
    if is_table_text(found):
        return found
    return help_for(str(error))


def refusal_text(error: BaseException) -> str:
    """What a refused tool call answers the model: the tool did not run, and
    why, then what to do next, when the help table says."""
    said = f"Refused by Vouch Protocol, so the tool did not run: {error}"
    found = refusal_help(error)
    return said if found is None else f"{said} {found}"


class CallSigner:
    """The signing settings of one wrapper, and the code that signs a call.

    Args:
        framework: Short name of the framework, used in the default target
            (``"<framework>:tool"``).
        signer: Who signs. Without one, the identity ``vouch init`` saved (or
            the one ``VOUCH_KEY`` names) is used. With no identity at all,
            every call is refused.
        parent_credential: The grant, or grant chain (root first), every call is signed
            under. A call outside it is refused and does not run.
        action: The intent's action: a name, or a function of the tool's
            name. Default: the tool's name.
        target: A string, a template such as ``"calendar:{user}"`` filled
            from the call's arguments, or a function of the arguments.
            Default: the granted target under ``parent_credential``, else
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
            (Ed25519 and ML-DSA, plus SLH-DSA when the signer holds that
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
        parent_credential: Optional[ParentCredential] = None,
        action: Optional[ActionField] = None,
        target: Optional[IntentField] = None,
        resource: Optional[IntentField] = None,
        amount: Optional[AmountField] = None,
        valid_seconds: Optional[int] = None,
        on_signed: Optional[OnSigned] = None,
        on_refused: str = "answer",
        post_quantum: bool = True,
    ) -> None:
        if on_refused not in ON_REFUSED:
            raise ValueError("on_refused is 'answer' or 'raise'")
        if action is not None and not (isinstance(action, str) or callable(action)):
            raise ValueError("action is a name or a function of the tool's name")
        self.framework = framework
        self.signer = signer
        self.parent = parent_credential
        self.action = action
        self.target = target
        self.resource = resource
        self.amount = amount
        self.valid_seconds = valid_seconds
        self.post_quantum = bool(post_quantum)
        self.on_signed = plain_on_signed(on_signed)
        self.on_refused = on_refused
        # What a tool that was signed before brings along (see over()).
        self._skip: Tuple[str, ...] = ()
        self._default_target: Optional[Callable[[Dict[str, Any]], str]] = None
        self._default_resource: Optional[Callable[[Dict[str, Any]], str]] = None

    def _given(self) -> Dict[str, Any]:
        return {
            "signer": self.signer,
            "parent_credential": self.parent,
            "action": self.action,
            "target": self.target,
            "resource": self.resource,
            "amount": self.amount,
            "valid_seconds": self.valid_seconds,
            "on_signed": self.on_signed,
            # Given only when turned off: sign_intent's default is on.
            "post_quantum": post_quantum_setting(self.post_quantum, CallSigner.__init__),
        }

    @property
    def given_settings(self) -> Dict[str, Any]:
        """The settings given here, for :func:`vouch._wrapped.to_sign`: only
        those a signed function lacks count as new."""
        return self._given()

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
            **_post_quantum_of(now),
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

    async def asign(self, tool_name: str, arguments: Any) -> Optional[Dict[str, Any]]:
        """:meth:`sign` for an async call. With no identity saved at all, the
        person at the terminal is asked first, once, whether to make one now,
        while the event loop keeps running (see
        :func:`vouch._person.offer_identity_soon`).

        Raises:
            SigningRefusedError: as :meth:`sign`.
        """
        await offer_identity_soon(tool_name, self.signer, self.parent)
        return self.sign(tool_name, arguments)

    def sign(
        self,
        tool_name: str,
        arguments: Any,
        defaults: Optional[Mapping[str, Any]] = None,
        *,
        passed_through_args: Union[bool, str] = False,
    ) -> Optional[Dict[str, Any]]:
        """Sign one call to ``tool_name`` with ``arguments`` (a mapping).
        ``defaults`` are what the tool uses for arguments the call leaves out.
        ``passed_through_args``: the call passed them by position into a decorator's
        ``*args`` (what :func:`vouch.autosign.through_args` said), so it is
        refused when what is signed comes from them.

        Returns the credential. The credential is also published as
        :func:`vouch.current_credential` for the tool body to read. None when
        no identity can sign the call and a person let such calls run
        unsigned (see :func:`vouch.autosign.cannot_sign`). A call refused for
        its own arguments never runs.

        Raises:
            SigningRefusedError: the call cannot be signed, so it must not run.
        """
        # Nothing signed yet for this call: no earlier credential may stand in for it.
        _current_credential.set(None)
        try:
            name = self.action_for(tool_name)
        except Exception as e:  # noqa: BLE001 - an action function that fails refuses the call
            raise SigningRefusedError(f"{tool_name} was not run: it cannot be signed ({e})") from e
        given_under = signing_grant(name, self.signer, self.parent)
        parent_credential, under = given_under.parent, given_under.words
        # What the call is signed for comes from its own arguments first: a
        # call refused for them never runs, whatever the admin account set.
        if passed_through_args and from_arguments(self.target, self.resource, self.amount):
            moved = passed_through_args if isinstance(passed_through_args, str) else "arguments"
            refuse_call(name, f"it cannot be signed{under}: {by_keyword(tool_name, moved)}")
        named: Dict[str, Any] = dict(arguments) if isinstance(arguments, Mapping) else {}
        for skipped in self._skip:
            named.pop(skipped, None)
        try:
            fields = self._fields(named, {**(defaults or {}), **named}, parent_credential)
            target, resource, extra = fields
            # Whatever the signer would refuse in them refuses the call here.
            check_signable(intent_of(name, target, resource, extra=extra))
        except Exception as e:  # noqa: BLE001 - arguments that cannot be signed refuse the call
            hint = "" if self.resource is not None else _resource_hint(parent_credential, named)
            refuse_call(name, f"it cannot be signed{under} ({e}){hint}", e)
        signer, _ = find_signer(name, self.signer, under=given_under)
        if signer is None:  # a person let calls that cannot be signed run unsigned
            return None
        try:
            credential = self._sign(name, fields, signer, parent_credential)
        except Exception as e:  # noqa: BLE001 - any signing failure refuses the call
            hint = "" if self.resource is not None else _resource_hint(parent_credential, named)
            cannot_sign(name, f"it cannot be signed{under} ({e}){hint}", parent_credential, e)
            return None
        if self.on_signed is not None:
            try:
                tell_signed(self.on_signed, credential, name)
            except SigningRefusedError:
                raise
            except Exception as e:  # noqa: BLE001 - a failed callback refuses the call
                # on_signed is often the audit sink. A call whose record could
                # not be kept does not run, and its credential is not current.
                raise SigningRefusedError(
                    f"{name} was not run: on_signed failed after signing ({e})"
                ) from e
        return credential

    def _fields(
        self,
        named: Dict[str, Any],
        filled: Dict[str, Any],
        parent_credential: Optional[ParentCredential],
    ) -> Tuple[str, str, Dict[str, Any]]:
        """What one call is signed for, from its arguments: its target, its
        resource, and the other fields of its intent.

        Raises:
            Exception: the arguments do not give them (a template they do
                not fill, an amount that is no amount, or an error of your
                own function).
        """
        target = (
            _intent_field(self.target, filled)
            or _parent_intent(parent_credential).get("target")
            or self._target_by_default(named)
        )
        resource = _intent_field(self.resource, filled) or self._resource_by_default(named)
        extra: Dict[str, Any] = {}
        spend = call_amount(self.amount, filled, parent_credential)
        if spend is not None:
            extra["amount"] = spend
        return target, resource, extra

    def _sign(
        self,
        name: str,
        fields: Tuple[str, str, Dict[str, Any]],
        signer: Signer,
        parent_credential: Optional[ParentCredential],
    ) -> Dict[str, Any]:
        """The credential for one call, for ``fields`` (see :meth:`_fields`)."""
        target, resource, extra = fields
        return sign_intent(
            name,
            target=target,
            resource=resource,
            signer=signer,
            parent_credential=parent_credential,
            valid_seconds=self.valid_seconds,
            extra=extra or None,
            **({} if self.post_quantum is True else {"post_quantum": False}),
        )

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
            another decorator; or Python cannot read the arguments ``fn``
            takes, while what is signed comes from them (see
            :func:`vouch.autosign.check_layout`).
    """
    kept, fn = fn, to_wrap(fn, signing.given_settings)
    if fn is None:
        return kept
    signing = signing.over(kept)
    check_layout(
        fn,
        tool_name,
        target=signing.target,
        resource=signing.resource,
        amount=signing.amount,
        skip=skip,
    )

    def sign_call(args: tuple, kwargs: Dict[str, Any]) -> Optional[str]:
        handed = signed_outside(wrapper)
        if handed is not None:  # signed by the tool made from this function
            _current_credential.set(handed.credential)
            return None
        _current_credential.set(None)  # a call that does not fit leaves none current
        check_fits(fn, args, kwargs, False)
        arguments = call_arguments(fn, args, kwargs, skip=skip)
        if is_context is not None:
            arguments = {k: v for k, v in arguments.items() if not is_context(v)}
        try:
            signing.sign(
                tool_name,
                arguments,
                with_own_defaults(fn, {}, skip),
                passed_through_args=through_args(fn, args),
            )
        except SigningRefusedError as e:
            return signing.refused(e)
        return None

    if is_async_callable(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            await offer_identity_soon(tool_name, signing.signer, signing.parent, wrapper)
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
