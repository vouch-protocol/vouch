"""
Vouch Protocol OpenAI Integration.

Sign the tool (function) calls an OpenAI agent makes with Vouch Credentials, so
every action an OpenAI-driven agent takes carries a verifiable identity. This
works with the OpenAI Python SDK function calling (Chat Completions and the
Responses API) and with the OpenAI Agents SDK, because all of them dispatch to
Python tool callables and expose a tool call as a name plus JSON arguments.

Two entry points:

- :func:`sign_tool_call` signs the model's requested tool call (a name plus its
  JSON arguments) before you dispatch it, giving you a credential to attach to
  the result or to log.
- :func:`signed_tool` and :func:`sign_tools` wrap the Python tool callables you
  dispatch to, so each execution issues its own Vouch Credential. Sync and
  ``async def`` tools are both signed, and the credential binds the call's
  arguments by parameter name, however the SDK passes them.

With the OpenAI Agents SDK, sign the function before ``function_tool`` makes
a tool of it::

    from agents import function_tool

    @function_tool
    @signed_tool
    async def get_weather(city: str) -> str: ...

``sign_tools([...])`` also signs a ``FunctionTool`` that was already made: it
signs the model's JSON arguments before the SDK runs the tool. When a call
cannot be signed (no identity, a signer that fails, or a call outside the
grant), the tool does not run and the model gets the refusal as the tool's
answer. Given no settings of its own, a tool made from a function you signed
with ``@signed`` is left as it is: that function signs, or refuses, each call
itself, and the SDK reports its refusal the way it reports any tool error.

Neither imports the OpenAI SDK, so the core package carries no extra dependency;
``pip install vouch-protocol[openai]`` adds ``openai`` for you.
"""

from __future__ import annotations

import copy
import functools
import inspect
import json
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from vouch import Signer
from vouch._operator_grant import NoCredentialError, signer_grant
from vouch._person import offer_identity_soon
from vouch._template import TemplateError
from vouch._wrapped import (
    Given,
    Original,
    post_quantum_setting,
    function_is_signed,
    handed_over,
    guards_in,
    handing_over,
    is_signed,
    signed_copy,
    settings_of,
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
    _parent_intent,
    _resource_hint,
    arun_signed,
    call_amount,
    with_own_defaults,
    by_keyword,
    check_amount,
    call_arguments,
    cannot_sign,
    card_resource,
    check_fits,
    check_layout,
    check_signable,
    find_signer,
    for_card,
    guard_setting,
    intent_of,
    is_async_callable,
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
    settings_action,
    what_a_function_takes,
    with_earlier,
    without_skipped,
)
from vouch.guard._resource import what_it_takes
from vouch.guard._tool_calls import _extract, _json_safe, _parse_args  # noqa: F401
from vouch.signer import ParentCredential

if TYPE_CHECKING:
    from vouch.guard import Guard

__all__ = [
    "sign_tools",
    "signed_tool",
    "sign_tool_call",
    "SigningRefusedError",
    "refusal_text",
]

_TARGET = "openai:tool"


def signed_tool(
    fn: Optional[Callable[..., Any]] = None,
    *,
    signer: Optional[Signer] = None,
    action: Optional[str] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    on_signed: Optional[OnSigned] = None,
    parent_credential: Optional[ParentCredential] = None,
    amount: Optional[AmountField] = None,
    post_quantum: Optional[bool] = None,
    guard: Optional[Guard] = None,
) -> Callable[..., Any]:
    """Wrap an OpenAI tool (a Python callable) so each execution is signed.

    Use as a decorator on a function tool. The credential records the tool
    running, under the function name unless ``action`` is given, and binds the
    call arguments by parameter name (``get_weather("Paris")`` binds
    ``{"city": "Paris"}``). An Agents SDK context argument
    (``RunContextWrapper`` / ``ToolContext``) is not part of the arguments. An
    ``async def`` tool stays async. A call that cannot be signed is not run:
    ``SigningRefusedError`` is raised, for example "run `vouch init`" when no
    identity is saved. With ``parent_credential`` (a delegation grant), so is a call
    outside the grant.

    ``target`` and ``resource`` take a fixed string, a template such as
    ``"calendar:{user}/{day}"`` filled from the call's arguments, or a
    function of the arguments (a dict) that returns the string. Without them
    the target is the granted target under a grant (else ``openai:tool``) and
    the resource is ``openai:tool:<action>``. A grant that narrows the
    resource by argument needs a ``resource`` template that names those
    arguments.

    ``amount`` names the argument that holds what a call spends (or is a
    function of the arguments that returns it), signed as ``intent.amount``.
    Under a grant that caps spend (``maxSpend``) it is required, and a call
    over the cap is refused.

    Each call carries both proofs, Ed25519 and ML-DSA. ``post_quantum=False``
    signs with the Ed25519 key alone, for a verifier that takes it.

    Pass a helper made with :meth:`vouch.AgentIdentity.helper` itself as
    ``signer``, and each call is signed under the job card it holds: for the
    hash of its arguments (``resource`` is not used).
    ``guard`` checks each call under a job card right here, before the tool
    runs (see :func:`vouch.autosign.signed`). Leave it out when a server with
    its own guard checks the call.

    Example::

        from vouch.integrations.openai import signed_tool

        @signed_tool
        def get_weather(city: str) -> str: ...

        @signed_tool(action="charge_card")
        async def bill(amount: int) -> str: ...

        @signed_tool(target="calendar", resource="calendar:{user}/{day}", parent_credential=grant)
        def read_day(user: str, day: str) -> str: ...
    """

    given = _given(
        signer=signer,
        action=action,
        target=target,
        resource=resource,
        on_signed=on_signed,
        parent_credential=parent_credential,
        amount=amount,
        post_quantum=post_quantum,
        guard=guard,
    )

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        kept, func = func, to_wrap(func, given)
        if func is None:
            return kept  # signed already, and nothing new to sign it with
        settings = _settings(given, kept, getattr(func, "__name__", "tool"))
        check_layout(  # the arguments themselves are signed
            func,
            settings["action"],
            always=True,
            advice="give signed_tool a function whose arguments Python can read",
        )

        def this_call(args: tuple, kwargs: Dict[str, Any]) -> Given:
            arguments = call_arguments(func, args, kwargs)
            own = {k: v for k, v in arguments.items() if not _is_context(v)}
            return Given(func, own, unguarded=not guards_in(settings.get("guard")))

        def check_call(args: tuple, kwargs: Dict[str, Any]) -> None:
            """A call that does not fit fails here, before anyone is asked or
            anything is signed, and leaves no credential current."""
            if not handed_over(wrapper, lambda: this_call(args, kwargs)):
                _current_credential.set(None)
                check_fits(func, args, kwargs, False)

        def sign_call(args: tuple, kwargs: Dict[str, Any]) -> Ready:
            tool = functools.partial(func, *args, **kwargs)
            handed = signed_outside(wrapper, lambda: this_call(args, kwargs))
            if handed is not None:  # signed by the tool made from this function
                _current_credential.set(handed.credential)
                return None, tool
            arguments = this_call(args, kwargs).arguments
            defaults = with_own_defaults(func, {})
            check = _sign(settings, arguments, defaults, through_args(func, args))
            return check._replace(takes=what_a_function_takes(func)), tool

        if is_async_callable(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                check_call(args, kwargs)
                await _ask_first(settings, wrapper)
                return await arun_signed(
                    lambda: sign_call(args, kwargs),
                    None,
                    wrapper,
                    lambda: this_call(args, kwargs).arguments,
                )

            wrapper: Callable[..., Any] = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                check_call(args, kwargs)
                return run_signed(
                    lambda: sign_call(args, kwargs),
                    None,
                    wrapper,
                    lambda: this_call(args, kwargs).arguments,
                )

            wrapper = sync_wrapper

        mark_signed(wrapper, func, gives_way=True, settings=settings)
        return wrapper

    if fn is not None:
        return decorate(fn)
    return decorate


def _settings(given: Mapping[str, Any], signed_by: Any, name: str) -> Dict[str, Any]:
    """What to sign a tool called ``name`` with: the settings ``given`` now,
    and for the others what ``signed_by`` (a signing wrapper) signs with."""
    settings = with_earlier(given, settings_of(signed_by))
    plain_on_signed(settings.get("on_signed"))
    action = settings["action"] = settings_action(settings, name)
    settings.setdefault("default_target", lambda _: _TARGET)
    settings.setdefault("default_resource", lambda _: f"{_TARGET}:{action}")
    return settings


async def _ask_first(settings: Mapping[str, Any], wrapper: Any = None) -> None:
    """:func:`vouch._person.offer_identity_soon` for a call signed with ``settings``."""
    await offer_identity_soon(
        settings["action"], settings.get("signer"), settings.get("parent_credential"), wrapper
    )


def _sign(
    settings: Mapping[str, Any],
    arguments: Any,
    defaults: Optional[Mapping[str, Any]] = None,
    through: Union[bool, str] = False,
) -> GuardCheck:
    """Sign one tool call, or refuse it: a call that cannot be signed does not run.

    The target and the resource are filled from the call's arguments (a
    template or a function), else the granted target (else ``openai:tool``)
    and ``openai:tool:<action>``. Under a job card the resource is the card's.
    Returns the signed call, which the caller has checked by the ``guard``
    given before the tool runs; its credential is None when no identity can
    sign the call and a person let such calls run unsigned. A call refused
    for its own arguments never runs. ``through``: the call
    passed its arguments by position into a decorator's ``*args``, which is
    refused (what :func:`vouch.autosign.through_args` said)."""
    action = settings["action"]
    resource, on_signed = settings.get("resource"), settings.get("on_signed")
    # Nothing signed yet for this call: no earlier credential may stand in for it.
    _current_credential.set(None)
    given_under = signing_grant(
        action,
        settings.get("signer"),
        settings.get("parent_credential"),
        target=settings.get("target"),
    )
    parent_credential, under = given_under.parent, given_under.words
    # What the call is signed for comes from its own arguments first: a call
    # refused for them never runs, whatever the admin account set.
    if through:  # the arguments themselves are signed
        moved = through if isinstance(through, str) else "arguments"
        refuse_call(action, f"it cannot be signed{under}: {by_keyword(action, moved)}")
    if settings.get("original") is not None:
        settings["original"].check(action)
    if isinstance(arguments, dict):
        try:
            arguments = without_skipped(
                arguments, settings.get("skip_arguments") or (), parent_credential
            )
        except ValueError as e:
            refuse_call(action, f"it cannot be signed{under} ({e})", e)
    named = arguments if isinstance(arguments, dict) else {}
    filled = {**(defaults or {}), **named}
    amount_of, stated = settings.get("amount"), None
    try:
        eff_target = (
            _intent_field(settings.get("target"), filled)
            or _parent_intent(parent_credential).get("target")
            or settings["default_target"](named)
        )
        eff_resource = (
            card_resource(parent_credential, action, eff_target, arguments)
            or _intent_field(resource, filled)
            or settings["default_resource"](named)
        )
        extra: Dict[str, Any] = {"arguments": _json_safe(named) if named else arguments}
        if callable(amount_of):
            stated = amount_of(dict(filled))
    except Exception as e:
        # A template the call does not fill refuses the call, as with
        # @signed; under a grant, so does a call that does not fit it. Any
        # other error of your own target=, resource= or amount= comes out.
        if not (
            isinstance(e, TemplateError)
            or (parent_credential is not None and isinstance(e, ValueError))
        ):
            raise
        hint = "" if resource is not None else _resource_hint(parent_credential, named)
        refuse_call(action, f"it cannot be signed{under} ({e}){hint}", e)
    try:  # an amount that is missing, or is no amount, refuses the call
        spend = (
            check_amount(stated)
            if callable(amount_of)
            else call_amount(amount_of, filled, parent_credential)
        )
    except ValueError as e:
        refuse_call(action, f"it cannot be signed{under} ({e})", e)
    if spend is not None:
        extra["amount"] = spend
    try:  # whatever the signer would refuse in them refuses the call here
        check_signable(intent_of(action, eff_target, eff_resource, extra=extra))
    except ValueError as e:
        refuse_call(action, f"it cannot be signed{under} ({e})", e)
    found, _ = find_signer(action, settings.get("signer"), under=given_under)
    credential = None  # a person may let calls that cannot be signed run unsigned
    try:
        if found is not None:
            credential = sign_intent(
                action,
                target=eff_target,
                resource=eff_resource,
                signer=found,  # the one this call found: signing does not look again
                parent_credential=parent_credential,
                valid_seconds=settings.get("valid_seconds"),
                extra=extra,
                **proofs_for(settings.get("post_quantum")),
            )
    except Exception as e:  # noqa: BLE001 - a signer that fails refuses the call
        hint = "" if resource is not None else _resource_hint(parent_credential, named)
        cannot_sign(action, f"it cannot be signed{under} ({e}){hint}", parent_credential, e)
    if credential is not None and on_signed is not None:
        tell_signed(on_signed, credential, action)
    return GuardCheck(
        settings.get("guard"),
        settings.get("signer"),
        parent_credential,
        action,
        action,
        lambda: named,
        credential,
    )


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap a list of OpenAI tools.

    Each plain callable is wrapped with :func:`signed_tool`. An Agents SDK
    ``FunctionTool`` comes back as a signed copy: the model's JSON arguments are
    signed under the tool's name before the SDK runs it. A tool that is signed
    already keeps every setting you do not give here. Anything else raises
    ``TypeError``, so a tool is never passed through unsigned.

    Example::

        from vouch.integrations.openai import sign_tools

        tools = sign_tools([get_weather, send_email])
    """
    out: List[Any] = []
    for t in tools:
        if _is_function_tool(t):
            _runs(t)  # an invoker of a shape not known here is refused before anything is signed
            given = _given(signer=signer, **signed_kwargs)
            out.append(
                signed_copy(
                    t, _signed_by, given, functools.partial(_sign_function_tool, given=given)
                )
            )
        elif callable(t):
            out.append(signed_tool(t, signer=signer, **signed_kwargs))
        else:
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(t).__name__}: pass the tool's function, "
                "or a FunctionTool from the OpenAI Agents SDK"
            )
    return out


def _is_function_tool(obj: Any) -> bool:
    """An OpenAI Agents SDK ``FunctionTool``."""
    return (
        any(cls.__name__ == "FunctionTool" for cls in type(obj).__mro__)
        and callable(getattr(obj, "on_invoke_tool", None))
        and isinstance(getattr(obj, "name", None), str)
    )


def _given(
    *,
    signer: Optional[Signer] = None,
    action: Optional[str] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    on_signed: Optional[OnSigned] = None,
    parent_credential: Optional[ParentCredential] = None,
    amount: Optional[AmountField] = None,
    post_quantum: Optional[bool] = None,
    guard: Optional[Guard] = None,
) -> Dict[str, Any]:
    """The settings of :func:`signed_tool` by name, checked."""
    return {
        "signer": signer,
        "action": action,
        "target": target,
        "resource": resource,
        "on_signed": on_signed,
        "parent_credential": parent_credential,
        "amount": amount,
        "post_quantum": post_quantum_setting(post_quantum),
        "guard": guard_setting(guard),
    }


#: The SDK's own invoker (in openai-agents 0.14 to 0.30 at least): it holds the function
#: that runs a call, and keeps the failure handling and approval checks around it.
_SDK_INVOKER = ("_FailureHandlingFunctionToolInvoker", "_invoke_tool_impl")
#: The invoker an MCP tool gets: it holds the SDK's own invoker.
_MCP_INVOKER = ("_MCPPolicyInvoker", "_invoke")
#: What the SDK reads from the function inside its invoker, for example to
#: check a call's arguments before it asks for approval.
_SDK_MARKS = "__agents_"


def _held_by(invoker: Any, tool_name: str) -> Optional[str]:
    """Where ``invoker``, one of the SDK's own, holds what it runs, or None
    for a plain function."""
    if inspect.isroutine(invoker) or isinstance(invoker, functools.partial):
        return None
    name = type(invoker).__name__
    for kind, field in (_SDK_INVOKER, _MCP_INVOKER):
        if name == kind and callable(vars(invoker).get(field)):
            return field
    raise TypeError(
        f"vouch sign_tools() cannot sign the tool {tool_name}: "
        f"this version of the OpenAI Agents SDK runs it with a {name}, which Vouch Protocol "
        "does not know, and replacing it could drop the SDK's own checks. Sign the function "
        "before function_tool() makes the tool: function_tool(signed_tool(fn))"
    )


def _runs(tool: Any) -> Any:
    """What runs a call of ``tool`` in the end: the function inside the SDK's
    invokers, or ``on_invoke_tool`` itself when it is a plain function.

    Raises:
      TypeError: the SDK runs the tool with an invoker of a shape not known here.
    """
    found = tool.on_invoke_tool
    for _ in range(8):
        field = _held_by(found, tool.name)
        if field is None:
            return found
        found = vars(found)[field]
    raise TypeError(
        f"vouch sign_tools() cannot sign the tool {tool.name}: its invoker nests too deeply"
    )


def _run_with(tool: Any, invoker: Any, function: Any) -> Any:
    """``invoker`` with ``function`` in place of what it runs in the end. The
    SDK's invokers are copied, not replaced, so the SDK still knows them for
    its own and keeps its failure handling and approval checks."""
    field = _held_by(invoker, tool.name)
    if field is None:
        return function
    made = copy.copy(invoker)
    vars(made)[field] = _run_with(tool, vars(invoker)[field], function)
    if field == _SDK_INVOKER[1]:
        vars(made)["_function_tool"] = tool
    return made


def _made_from(tool: Any) -> Any:
    """The function ``function_tool()`` was given."""
    return settings_of(_runs(tool)).get("function") or getattr(tool, "__wrapped__", None)


def _signed_by(tool: Any) -> List[Any]:
    """What signs the calls of ``tool`` now, or would: the function it was
    made from when that is signed, else what the SDK calls."""
    runs = _runs(tool)
    function = _made_from(tool)
    signed_inside = is_signed(function) and not is_signed(runs)
    return [function if signed_inside else runs]


def _sign_function_tool(
    tool: Any, original: Optional[Original], options: bool, given: Mapping[str, Any]
) -> None:
    """Sign a ``FunctionTool`` where it is."""
    runs = _runs(tool)
    invoke = to_wrap(runs, options)
    if invoke is None:
        return
    function = _made_from(tool)
    if function_is_signed(function, options):
        return
    signed_by = runs if invoke is not runs else function
    settings = {
        **_settings(given, signed_by, tool.name),
        "function": function,
        "original": original,
    }

    def takes() -> Dict[str, Any]:
        schema = getattr(tool, "params_json_schema", None)
        # A function with **kwargs takes more than its tool's schema says.
        known = what_a_function_takes(function, schema) if callable(function) else {}
        return known or what_it_takes(schema)

    async def on_invoke_tool(ctx: Any, input_json: str) -> Any:
        await _ask_first(settings)

        def prepare() -> Ready:
            # Nothing signed yet for this call, also when its arguments refuse it.
            _current_credential.set(None)
            try:
                check = _sign(settings, _parse_args(input_json))._replace(takes=takes())
            except ValueError as e:
                raise SigningRefusedError(str(e)) from e
            return check, functools.partial(run, check)

        async def run(check: GuardCheck) -> Any:
            with handing_over(function, check.credential, check.now()):
                return await invoke(ctx, input_json)

        # The tool of a refused call does not run. The refusal goes back to the
        # model as the tool's answer, so the run carries on and the model can adjust.
        return await arun_signed(prepare, refusal_text)

    mark_signed(on_invoke_tool, invoke, settings=settings)
    for name, value in getattr(invoke, "__dict__", {}).items():
        if name.startswith(_SDK_MARKS):
            setattr(on_invoke_tool, name, value)
    tool.on_invoke_tool = _run_with(tool, tool.on_invoke_tool, on_invoke_tool)


def refusal_text(error: BaseException) -> str:
    """What a tool the Agents SDK runs answers the model when Vouch Protocol
    refused to sign the call: the tool did not run, and why, then what to do
    next, when the help table says."""
    from vouch.integrations._toolsign import refusal_help

    said = f"Refused by Vouch Protocol, so the tool did not run: {error}"
    found = refusal_help(error)
    return said if found is None else f"{said} {found}"


def sign_tool_call(
    tool_call: Any,
    *,
    signer: Optional[Signer] = None,
    resource: Optional[str] = None,
    target: Optional[str] = None,
    publish: bool = True,
    post_quantum: Optional[bool] = None,
) -> Optional[dict]:
    """Sign the model's requested tool call and return a Vouch Credential.

    Accepts the OpenAI SDK tool-call object (``tool_call.function.name`` and
    ``tool_call.function.arguments``) or the equivalent dict shape. The
    credential names the tool as its action and, as its resource, the JCS of
    the parsed arguments (:func:`vouch.guard.call_resource`), which is what
    ``vouch.guard.openai.check_tool_call`` compares on the receiving side.

    Args:
      signer: who signs. A helper made with
        :meth:`vouch.AgentIdentity.helper` signs under the job card it holds.
      target: the receiving service's target (its policy's ``target``);
        default the target of the grant ``signer`` holds, or the one
        ``VOUCH_GRANT`` names, else ``openai:tool``.
      resource: a resource string to sign instead of the arguments' JCS (the
        receiver must compute the same string). Not used under a job card,
        where a call is signed for the hash of its arguments.
      post_quantum: True signs with both proofs, Ed25519 and ML-DSA, False
        with the Ed25519 key alone. Default: both proofs.

    Returns None only when the call cannot be signed and the computer's
    admin account let such calls run unsigned (see ``vouch unsigned``); then
    run it unsigned.

    Raises:
      SigningRefusedError: there is no identity to sign the call, so do not
        run it. The message says what to do, for example run ``vouch init``.
      ValueError: the call reaches outside the grant ``VOUCH_GRANT`` names, or
        its arguments are not JSON, name one thing twice, or are nested too deeply.

    Example::

        for call in message.tool_calls:
            credential = sign_tool_call(call, target="billing-api")
            result = dispatch(call)
    """
    from vouch.guard import call_resource

    if publish:  # no earlier credential may stand in for this call's
        _current_credential.set(None)
    name, arguments = _extract(tool_call)
    post_quantum = post_quantum_setting(post_quantum)
    # A VOUCH_GRANT that names no usable grant raises its own ValueError here.
    grant = signer_grant(signer, for_grant=for_card(name, target))
    target = target or _parent_intent(grant.parent).get("target") or _TARGET
    resource = card_resource(grant.parent, name, target, arguments) or resource
    if resource is None:
        if not isinstance(arguments, dict):
            raise ValueError("the tool call's arguments are not a JSON object")
        resource = call_resource(arguments)
    found, (parent_credential, under, _) = find_signer(
        name, signer, not_run="must not run", under=grant
    )
    if found is None:  # the admin account let calls that cannot be signed run unsigned
        return None
    try:
        return sign_intent(
            name,
            target=target,
            resource=resource,
            signer=found,  # the one this call found: signing does not look again
            parent_credential=parent_credential,
            publish=publish,
            **proofs_for(post_quantum),
        )
    except ValueError as e:
        if not isinstance(e, NoCredentialError) and not isinstance(e.__cause__, NoCredentialError):
            raise  # outside the grant: its own ValueError, as before
        failed: Exception = e
    except Exception as e:  # noqa: BLE001 - a signer that fails refuses the call
        failed = e
    cannot_sign(
        name, f"it cannot be signed{under} ({failed})", parent_credential, failed, "must not run"
    )
    return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _is_context(value: Any) -> bool:
    """An OpenAI Agents SDK run context, which the SDK passes to a tool that
    asks for it; it is not one of the model's arguments."""
    return any(cls.__name__ in ("RunContextWrapper", "ToolContext") for cls in type(value).__mro__)
