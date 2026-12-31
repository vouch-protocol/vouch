"""Guard plain functions: ``@vouch.guard.require(guard)``.

::

    guard = vouch.guard.Guard(policy)

    @vouch.guard.require(guard)
    def transfer(amount: int, to: str, *, credential: str = ""): ...

    transfer(10, "bob", credential=signed_json)

The credential comes in the ``credential`` keyword (stripped before the body
runs), else from :data:`incoming_credential`, a context variable a transport
can set. The call binds to the function's name and the JCS of its bound
arguments (defaults included), unless ``action=`` or ``resource=`` say
otherwise (a credential for the arguments as they were passed, defaults left
out, counts too). A refusal raises :class:`vouch.exceptions.Refused`; its
``help`` says what the caller can do next, in one or two plain sentences (None
for a reason the help table does not know). While the body runs,
:func:`current_passport` returns the verified passport.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
import logging
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vouch import _wrapped
from vouch._template import (
    NAMES_NO_ARGUMENT,
    Resource,
    TemplateError,
    check_resource,
    fixed_resource_problem,
    names_no_argument,
)
from vouch.exceptions import Refused

from vouch.guard._engine import Call, Guard, short_resource
from vouch.guard._resource import (
    CREDENTIAL_ARG,
    Amount,
    args_digest,
    call_resource,
    call_spend,
    check_amount_setting,
    resource_problem,
)

__all__ = ["require", "require_all", "current_passport", "incoming_credential"]

logger = logging.getLogger("vouch.guard")

#: Why a function is not guarded a second time.
ALREADY_GUARDED = (
    "this function is guarded already, itself or inside another decorator; leave that guard "
    "out, because this one checks every call and a credential is good for one check"
)

#: A credential a transport hands to the guarded function it is about to call.
incoming_credential: "contextvars.ContextVar[Any]" = contextvars.ContextVar(
    "vouch_incoming_credential", default=None
)

_passport: "contextvars.ContextVar[Any]" = contextvars.ContextVar(
    "vouch_current_passport", default=None
)


def _absent(credential: Any) -> bool:
    return credential is None or (isinstance(credential, str) and credential == "")


def current_passport() -> Any:
    """The verified passport of the guarded call now running, or None."""
    return _passport.get()


class ArgumentGivenTwice(ValueError):
    """One name with two values in a call, by position and by keyword: the
    check could read one and the function the other."""


def _bound_arguments(
    func: Callable[..., Any], args: Sequence[Any], kwargs: Dict[str, Any]
) -> Tuple[Dict[str, Any], Dict[str, Any], Any]:
    """The call's arguments by name, with defaults and as they were passed,
    and the credential passed by position."""
    signature = inspect.signature(func)
    bound = signature.bind(*args, **kwargs)
    by_position = bound.arguments.get(CREDENTIAL_ARG)
    passed = _by_name(func, signature, bound)
    given = set(bound.arguments)
    bound.apply_defaults()
    own = _wrapped.own_defaults(func)
    for name in [n for n in bound.arguments if n not in given]:
        parameter = signature.parameters[name]
        if name in own:
            bound.arguments[name] = own[name]
        elif parameter.default is not inspect.Parameter.empty:
            del bound.arguments[name]  # the function runs with a value nobody can see
    return _by_name(func, signature, bound), passed, by_position


def _by_name(
    func: Callable[..., Any], signature: inspect.Signature, bound: inspect.BoundArguments
) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for name, value in bound.arguments.items():
        kind = signature.parameters[name].kind
        if kind is inspect.Parameter.VAR_KEYWORD:
            if any(k in out for k in value):
                raise ArgumentGivenTwice(func)
            out.update(value)
        elif kind is inspect.Parameter.VAR_POSITIONAL:
            out[name] = list(value)
        else:
            out[name] = value
    out.pop(CREDENTIAL_ARG, None)
    return out


def require(
    guard: Guard,
    *,
    action: Optional[str] = None,
    resource: Optional[Resource] = None,
    amount: Optional[Amount] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator: the call runs only when ``guard`` allows it.

    Args:
      guard: the :class:`Guard` that decides.
      action: the action the credential must name (default: the function's
        ``__name__``).
      resource: what the call acts on, as a template such as
        ``"accounts/{to}"`` or a function of the arguments. Leave it out and
        a credential is for exactly these arguments, as JSON. A template
        names at least one argument of a function that takes some: with one
        that names none, the log says so and every call is refused, because
        one credential would stand for calls with any arguments. A method's
        ``self`` or ``cls`` is not counted when it holds the object (or
        class) the method is called on; any other value there counts. A
        function's result names one
        thing, so a call whose resource holds ``*`` is refused.
      amount: the argument that holds what a call spends, such as
        ``"amount"``, or a function of the arguments. The credential must then
        state the same ``intent.amount``, so a spending cap (``maxSpend``) in
        the caller's grant holds for what the call really spends.

    Put other decorators on the function first. A function the same guard
    guards already is left as it is.

    Raises:
      ValueError: the function is guarded already, by another guard or with
        other settings, or by an MCP server's ``tool()``, or a guarded
        function is inside it. A second check would find the credential used.
        Or the ``resource`` template names something it does not take.
    """
    if not isinstance(guard, Guard):
        raise TypeError("require() takes a vouch.guard.Guard")
    guard._needs_target()

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        own = _wrapped.own_mark(func, _wrapped.REQUIRED)
        if own is not None and own.facts["guard"] is guard and not action:
            if resource is None and amount is None:
                return func
        if _wrapped.find_inside(func, (_wrapped.REQUIRED, _wrapped.REGISTERED), include_self=True):
            raise ValueError(ALREADY_GUARDED)
        name = action or getattr(func, "__name__", None) or type(func).__name__
        receiver: Optional[str] = None
        try:
            parameters = inspect.signature(func).parameters
            declares_credential = CREDENTIAL_ARG in parameters
            spread = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values())
            names = None if spread else [n for n in parameters if n != CREDENTIAL_ARG]
            receiver = _receiver(func, parameters)
            # The object a method is called on is not an argument from the caller.
            takes: Optional[List[str]] = [
                n
                for n, p in parameters.items()
                if p.kind is not inspect.Parameter.VAR_KEYWORD and n != receiver
            ]
        except (TypeError, ValueError):
            declares_credential, names, takes, spread = False, None, None, True
        check_resource(resource, names, name)
        check_amount_setting(amount, names, name)
        # A template that names none of the function's arguments: the program
        # still starts, the log says why, and every call is refused.
        fixed = fixed_resource_problem(resource, takes, name)
        if fixed:
            logger.warning("Vouch Protocol: %s. Every call to it is refused", fixed)

        def prepare(
            args: Tuple[Any, ...], kwargs: Dict[str, Any]
        ) -> Tuple[Any, Call, Dict[str, Any]]:
            kwargs = dict(kwargs)
            credential = kwargs.pop(CREDENTIAL_ARG, None)
            try:
                bound, passed, by_position = _bound_arguments(func, args, kwargs)
                if not _absent(by_position):
                    if not _absent(credential):
                        raise ArgumentGivenTwice(func)
                    credential = by_position
                # The receiver is left out only when it really is the object
                # (or class) the method is called on: a value passed in its
                # place by a caller counts as an argument.
                given = [
                    n
                    for n in bound
                    if not (n == receiver and _is_receiver(func, receiver, bound[n]))
                ]
                if fixed or names_no_argument(resource, given):
                    # One credential must not cover calls with any arguments.
                    raise TemplateError(NAMES_NO_ARGUMENT)
                value = call_resource(bound, resource)
                digest = args_digest(bound)
                call = Call(
                    name,
                    value,
                    transport="function",
                    log_resource=_log(resource, value),
                    log_args=digest,
                    resource_as_sent=call_resource(passed) if resource is None else None,
                    amount=call_spend(bound, amount),
                    arguments={k: v for k, v in bound.items() if k != CREDENTIAL_ARG},
                    arguments_as_sent={k: v for k, v in passed.items() if k != CREDENTIAL_ARG},
                    takes=[*(takes or ()), *filter(None, [receiver])] if spread else None,
                    takes_any=spread,
                )
            except Exception as exc:  # noqa: BLE001 - refused as not canonical
                call = Call(
                    name,
                    "",
                    transport="function",
                    log_args="args=-",
                    resource_error=resource_problem(exc),
                )
            if _absent(credential):
                credential = incoming_credential.get()
            return credential, call, kwargs

        def refused(decision: Any) -> Refused:
            error = Refused(decision, name)
            if not hasattr(Refused, "help"):  # unless Refused reads it itself
                # The message stays as it was; the help rides beside it.
                error.help = decision.help  # type: ignore[attr-defined]
            return error

        if _is_async(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                credential, call, kwargs = prepare(args, kwargs)
                decision = await guard.acheck(credential, call)
                if not decision.allowed:
                    raise refused(decision)
                token = _passport.set(decision.passport)
                try:
                    return await func(*args, **kwargs)
                finally:
                    _passport.reset(token)

            wrapper: Callable[..., Any] = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                credential, call, kwargs = prepare(args, kwargs)
                decision = guard.check(credential, call)
                if not decision.allowed:
                    raise refused(decision)
                token = _passport.set(decision.passport)
                try:
                    return func(*args, **kwargs)
                finally:
                    _passport.reset(token)

            wrapper = sync_wrapper

        if not declares_credential:
            _add_credential_parameter(wrapper, func)
        _wrapped.mark(wrapper, _wrapped.REQUIRED, func, guard=guard)
        return wrapper

    return decorate


def require_all(guard: Guard, functions: Sequence[Callable[..., Any]]) -> List[Callable[..., Any]]:
    """Guard every function in a list with the same guard (one replay store,
    so a credential is accepted once across all of them). A function this
    guard already guards is kept as it is."""
    decorator = require(guard)
    return [decorator(fn) for fn in functions]


def _receiver(func: Callable[..., Any], parameters: Any) -> Optional[str]:
    """The name of the parameter that holds the object a method is called on
    (``self`` or ``cls``), when ``func`` is written in a class body and its
    first parameter is that one. Else None."""
    qualname = getattr(func, "__qualname__", "") or ""
    owner = qualname.split(".")[-2] if "." in qualname else None
    if owner is None or owner == "<locals>":
        return None
    first = next(iter(parameters.values()), None)
    if first is None or first.name not in ("self", "cls"):
        return None
    positional = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    return first.name if first.kind in positional else None


def _is_receiver(func: Callable[..., Any], name: str, value: Any) -> bool:
    """True when ``value``, bound to the receiver parameter ``name``, is the
    object a method is called on: for ``self`` an instance of the class the
    method is written in (or of a subclass), for ``cls`` that class or a
    subclass. The class is found by its qualified name and module along the
    value's MRO. Anything else, such as a value a caller passes to a
    staticmethod whose first parameter is named ``self``, is not."""
    owner = (getattr(func, "__qualname__", "") or "").rpartition(".")[0]
    module = getattr(func, "__module__", None)
    if name == "cls":
        if not inspect.isclass(value):
            return False
        mro: Any = getattr(value, "__mro__", ())
    else:
        if inspect.isclass(value):
            return False
        mro = type(value).__mro__
    return any(
        getattr(klass, "__qualname__", None) == owner
        and getattr(klass, "__module__", None) == module
        for klass in mro
    )


def _log(resource_fn: Any, value: str) -> Optional[str]:
    """What the log shows the call acts on: the resource, when a resource
    function chose it and it is short plain text. The arguments' digest
    follows it on the line."""
    return short_resource(value) if resource_fn is not None else None


def _is_async(func: Any) -> bool:
    from vouch.autosign import is_async_callable

    return is_async_callable(func)


def _add_credential_parameter(wrapper: Callable[..., Any], func: Callable[..., Any]) -> None:
    """Show the optional ``credential`` keyword in the wrapper's signature."""
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return
    params = list(signature.parameters.values())
    extra = inspect.Parameter(CREDENTIAL_ARG, inspect.Parameter.KEYWORD_ONLY, default="")
    var_kw = [p for p in params if p.kind is inspect.Parameter.VAR_KEYWORD]
    rest = [p for p in params if p.kind is not inspect.Parameter.VAR_KEYWORD]
    try:
        wrapper.__signature__ = signature.replace(parameters=rest + [extra] + var_kw)  # type: ignore[attr-defined]
    except ValueError:  # pragma: no cover - an unusual signature: leave it
        pass
