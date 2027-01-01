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

import copy
import functools
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    Mapping,
    Optional,
    Tuple,
    Union,
)

from vouch._help import help_for, is_table_text
from vouch._person import offer_identity_soon
from vouch._wrapped import (
    SIGNED,
    Original,
    SignsItself,
    all_guards,
    find_inside,
    guards_in,
    post_quantum_setting,
    settings_of,
    Given,
    signed_outside,
)
from vouch.autosign import (
    AmountField,
    GuardCheck,
    IntentField,
    OnSigned,
    Ready,
    SigningRefusedError,
    _current_credential,
    _intent_field,
    _job_card_id,
    _parent_intent,
    _resource_hint,
    arun_signed,
    by_keyword,
    call_amount,
    with_own_defaults,
    call_arguments,
    cannot_sign,
    card_resource,
    check_fits,
    check_signable,
    check_layout,
    find_signer,
    from_arguments,
    guard_setting,
    intent_of,
    is_async_callable,
    has_options,
    mark_signed,
    plain_on_signed,
    proofs_for,
    refuse_call,
    run_signed,
    sign_intent,
    signing_grant,
    tell_signed,
    through_args,
    to_wrap,
    what_a_function_takes,
    with_earlier,
    without_skipped,
)
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.guard import Guard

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
            every call is refused. Pass a helper made with
            :meth:`vouch.AgentIdentity.helper` itself, and each call is signed
            under the job card it holds.
        parent_credential: The grant, or grant chain (root first), every call is signed
            under. A call outside it is refused and does not run. Default: the
            grant ``signer`` holds, else the one ``VOUCH_GRANT`` names.
        action: The intent's action: a name, or a function of the tool's
            name. Default: the tool's name.
        target: A string, a template such as ``"calendar:{user}"`` filled
            from the call's arguments, or a function of the arguments.
            Default: the granted target under ``parent_credential``, else
            ``"<framework>:tool"``.
        resource: Like ``target``. Default: the JCS form of the call's
            arguments, which a Vouch Protocol guard compares by default. Under
            a grant that narrows the resource, pass a template that names the
            arguments, for example ``"calendar:{user}/{day}"``. Not used under
            a job card, where a call signs the hash of its own arguments.
        amount: The argument that holds what the call spends, or a function
            of the arguments. Signed as ``intent.amount``. Required under a
            grant that caps spend (``maxSpend``).
        valid_seconds: How long each call's credential stays valid.
        post_quantum: True signs each call with the post-quantum proof set
            (Ed25519 and ML-DSA, plus SLH-DSA when the signer holds that
            key), for a verifier that pins the agent's post-quantum key or
            requires one. Needs a signer with its keys in this process. False
            signs with the Ed25519 key alone. Default: the proof set, except
            for a helper under its job card, whose calls carry the Ed25519
            proof alone as :meth:`vouch.AgentIdentity.sign_call` signs them.
        on_signed: Receives each credential (one argument).
        on_refused: ``"answer"`` (the default) or ``"raise"``.
        guard: A :class:`vouch.Guard` that checks each call under a job card
            here, after it is signed and before the tool runs, for tools that
            run in this process. A call it refuses is a refused call like any
            other. Leave it out when a server with its own guard checks the
            call: the call would be checked, and counted, twice.

    Raises:
        TypeError: ``guard`` is not a guard.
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
        post_quantum: Optional[bool] = None,
        guard: Optional[Guard] = None,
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
        self.post_quantum = post_quantum_setting(post_quantum)
        self.guard = guard_setting(guard)
        self.on_signed = plain_on_signed(on_signed)
        self.on_refused = on_refused
        # What a tool that was signed before brings along (see over()).
        self._skip: Tuple[str, ...] = ()
        self._default_target: Optional[Callable[[Dict[str, Any]], str]] = None
        self._default_resource: Optional[Callable[[Dict[str, Any]], str]] = None
        self._original: Optional[Original] = None  # see for_original()

    def for_original(self, original: Optional[Original]) -> "CallSigner":
        """These settings for the tool you gave ``sign_tools()`` itself, which
        ``original`` marks (None: for the copy that comes back)."""
        out = copy.copy(self)
        out._original = original
        return out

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
            "post_quantum": self.post_quantum,
            "guard": self.guard,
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
            "original": self._original,
        }

    def over(self, earlier: Any, around: bool = False) -> "CallSigner":
        """These settings for a tool that may be signed already: every
        setting that was not given is the one the tool is signed with now, so
        giving one setting never drops another. ``earlier`` is what signs the
        tool now: a ``CallSigner``, or the function inside the tool. What a
        guard given here and one on the tool come to, ``around`` it or not, is
        in :func:`vouch.autosign.with_earlier`."""
        if isinstance(earlier, CallSigner):
            before = {**earlier.settings(""), "action": earlier.action}
        else:
            before = settings_of(earlier)
        if not before:
            return self
        now = with_earlier(self._given(), before, around)
        out = CallSigner(
            self.framework,
            on_refused=self.on_refused,
            **{name: now.get(name) for name in self._given()},
        )
        out._skip = tuple(now.get("skip_arguments") or ())
        out._default_target = now.get("default_target")
        out._default_resource = now.get("default_resource")
        out._original = self._original
        return out

    def around(self, inside: Any) -> "CallSigner":
        """These settings for a middleware around a tool that may be signed
        already, by ``inside``: a function, or an object of ours that holds the
        tool. The middleware signs the call and hands it over, so what the tool
        was signed with, such as its own ``guard``, has to hold here."""
        if isinstance(inside, SignsItself):
            return self.over(inside._signing, around=True)
        own = settings_of(inside)
        if own:
            out = self.over(inside, around=True)
            # A tool signed for two agents, and nobody said here whose call it is.
            return out if self.signer is not None else out.for_original(own.get("original"))
        # A signed function inside another decorator cannot be handed the call.
        return self.beside(settings_of(find_inside(inside, (SIGNED,))).get("guard"))

    def beside(self, guard: Optional["Guard"]) -> "CallSigner":
        """These settings when something further in signs the call again, and
        has ``guard`` check it: a guard that is given here too counts the
        call there, and not twice."""
        further_in = guards_in(guard)
        mine = guards_in(self.guard)
        left = [one for one in mine if not any(one is other for other in further_in)]
        if len(left) == len(mine):
            return self
        out = copy.copy(self)
        out.guard = all_guards(*left)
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

    async def acheck(
        self, tool_name: str, read: Callable[[], Any], takes: Mapping[str, Any]
    ) -> GuardCheck:
        """:meth:`sign` for an async call, up to the tool: run it inside
        ``with check.counted():``. ``read`` gives the call's arguments as the
        tool would get them now: they are read again once the guard has
        answered, and a call whose arguments changed is refused. ``takes`` says
        which arguments the tool takes (``what_it_takes`` of its JSON Schema),
        for a framework that hands the tool whatever the model gave. With no
        identity saved at all, the person at the terminal is asked first,
        once, whether to make one now, while the event loop keeps running (see
        :func:`vouch._person.offer_identity_soon`).

        Raises:
            SigningRefusedError: as :meth:`sign`.
        """
        await offer_identity_soon(tool_name, self.signer, self.parent)
        check = self.signed(tool_name, read)._replace(takes=takes)
        await check.arun()
        return check

    def sign(
        self,
        tool_name: str,
        arguments: Any,
        defaults: Optional[Mapping[str, Any]] = None,
        *,
        passed_through_args: Union[bool, str] = False,
    ) -> Optional[Dict[str, Any]]:
        """Sign one call to ``tool_name`` with ``arguments`` (a mapping), and
        let the ``guard`` given check it.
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
            SigningRefusedError: the call cannot be signed, or the guard
                refuses it, so it must not run.
        """
        check = self.signed(tool_name, arguments, defaults, passed_through_args=passed_through_args)
        check.run()
        return check.credential

    def signed(
        self,
        tool_name: str,
        arguments: Any,
        defaults: Optional[Mapping[str, Any]] = None,
        *,
        passed_through_args: Union[bool, str] = False,
    ) -> GuardCheck:
        """:meth:`sign`, up to the guard: the signed call, which the caller
        must have checked (``run()``, or ``await arun()``) before the tool
        runs. ``arguments`` may be a function that gives them.

        Raises:
            SigningRefusedError: the call cannot be signed, so it must not run.
        """
        # Nothing signed yet for this call: no earlier credential may stand in for it.
        _current_credential.set(None)
        if self._original is not None:
            self._original.check(tool_name)
        try:
            name = self.action_for(tool_name)
        except Exception as e:  # noqa: BLE001 - an action function that fails refuses the call
            raise SigningRefusedError(f"{tool_name} was not run: it cannot be signed ({e})") from e
        given_under = signing_grant(name, self.signer, self.parent, target=self.target)
        parent_credential, under = given_under.parent, given_under.words
        # What the call is signed for comes from its own arguments first: a
        # call refused for them never runs, whatever the admin account set.
        if passed_through_args and from_arguments(self.target, self.resource, self.amount):
            moved = passed_through_args if isinstance(passed_through_args, str) else "arguments"
            refuse_call(name, f"it cannot be signed{under}: {by_keyword(tool_name, moved)}")
        read = arguments if callable(arguments) else lambda: arguments

        def now() -> Dict[str, Any]:
            given = read()
            if isinstance(given, Mapping):
                return without_skipped(given, self._skip, parent_credential)
            if given and _job_card_id(parent_credential) is not None:
                # A job card counts and limits a call by its arguments.
                raise ValueError("its arguments are not given by name")
            return {}

        named: Dict[str, Any] = {}
        try:
            named = now()
            fields = self._fields(name, named, {**(defaults or {}), **named}, parent_credential)
            target, resource, extra = fields
            # Whatever the signer would refuse in them refuses the call here.
            check_signable(intent_of(name, target, resource, extra=extra))
        except Exception as e:  # noqa: BLE001 - arguments that cannot be signed refuse the call
            hint = "" if self.resource is not None else _resource_hint(parent_credential, named)
            refuse_call(name, f"it cannot be signed{under} ({e}){hint}", e)
        signer, _ = find_signer(name, self.signer, under=given_under)
        credential = None  # a person may let calls that cannot be signed run unsigned
        try:
            if signer is not None:
                credential = self._sign(name, fields, signer, parent_credential)
        except Exception as e:  # noqa: BLE001 - any signing failure refuses the call
            hint = "" if self.resource is not None else _resource_hint(parent_credential, named)
            cannot_sign(name, f"it cannot be signed{under} ({e}){hint}", parent_credential, e)
        if credential is not None and self.on_signed is not None:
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
        return GuardCheck(self.guard, self.signer, parent_credential, name, name, now, credential)

    def _fields(
        self,
        name: str,
        named: Dict[str, Any],
        filled: Dict[str, Any],
        parent_credential: Optional[ParentCredential],
    ) -> Tuple[str, str, Dict[str, Any]]:
        """What one call of the action ``name`` is signed for, from its
        arguments: its target, its resource, and the other fields of its
        intent.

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
        resource = (
            card_resource(parent_credential, name, target, named)
            or _intent_field(self.resource, filled)
            or self._resource_by_default(named)
        )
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
            **proofs_for(self.post_quantum, parent_credential, self.signer),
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
    schema: Any = None,
) -> Callable[..., Any]:
    """Wrap a tool function so each call is signed before it runs.

    The call's arguments are named by parameter (``f("alice")`` and
    ``f(user="alice")`` sign alike). Arguments that are the framework's own
    run context (``is_context``) or named in ``skip`` are not signed. An
    ``async def`` stays async. A refused call returns the refusal text (or
    raises, under ``on_refused="raise"``) and the function does not run.
    ``schema`` is the JSON Schema of the tool made from ``fn`` (see
    :func:`vouch.autosign.what_a_function_takes`).

    A function that is signed already stays as it is when ``signing`` has no
    settings. When it does, they change the ones the function is signed with
    and the others stay, so its call is signed once.

    Raises:
        ValueError: there are settings, and the signed function is inside
            another decorator; or Python cannot read the arguments ``fn``
            takes, while what is signed comes from them (see
            :func:`vouch.autosign.check_layout`).
    """
    # The tool you passed, signed where it is: its copy is signed on its own.
    marked = settings_of(fn).get("original") is not None
    kept, fn = fn, to_wrap(fn, marked or signing.given_settings)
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

    def named(args: tuple, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        arguments = call_arguments(fn, args, kwargs, skip=skip)
        return {k: v for k, v in arguments.items() if is_context is None or not is_context(v)}

    def this_call(args: tuple, kwargs: Dict[str, Any]) -> Given:
        return Given(fn, named(args, kwargs), unguarded=not guards_in(signing.guard))

    def sign_call(args: tuple, kwargs: Dict[str, Any]) -> Ready:
        """The signed call the guard still has to check (None when the tool
        made from this function signed it), and what runs ``fn``.

        Raises:
            SigningRefusedError: it cannot be signed."""
        run = functools.partial(fn, *args, **kwargs)
        handed = signed_outside(wrapper, lambda: this_call(args, kwargs))
        if handed is not None:
            _current_credential.set(handed.credential)
            return None, run
        _current_credential.set(None)  # a call that does not fit leaves none current
        check_fits(fn, args, kwargs, False)
        arguments = named(args, kwargs)
        check = signing.signed(
            tool_name,
            arguments,
            with_own_defaults(fn, {}, skip),
            passed_through_args=through_args(fn, args),
        )._replace(takes=what_a_function_takes(fn, schema))
        return check, run

    if is_async_callable(fn):

        @functools.wraps(fn)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            await offer_identity_soon(tool_name, signing.signer, signing.parent, wrapper)
            return await arun_signed(
                lambda: sign_call(args, kwargs),
                signing.refused,
                wrapper,
                lambda: named(args, kwargs),
            )

        wrapper: Callable[..., Any] = async_wrapper
    else:

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            return run_signed(
                lambda: sign_call(args, kwargs),
                signing.refused,
                wrapper,
                lambda: named(args, kwargs),
            )

        wrapper = sync_wrapper

    mark_signed(wrapper, fn, gives_way=True, settings=signing.settings(tool_name))
    return wrapper
