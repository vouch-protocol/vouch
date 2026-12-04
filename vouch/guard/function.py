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
otherwise. A refusal raises :class:`vouch.exceptions.Refused`. While the body
runs, :func:`current_passport` returns the verified passport.
"""

from __future__ import annotations

import contextvars
import functools
import inspect
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from vouch.exceptions import Refused

from vouch.guard._engine import Call, Guard
from vouch.guard._resource import CREDENTIAL_ARG, args_digest, call_resource

__all__ = ["require", "require_all", "current_passport", "incoming_credential"]

#: A credential a transport hands to the guarded function it is about to call.
incoming_credential: "contextvars.ContextVar[Any]" = contextvars.ContextVar(
    "vouch_incoming_credential", default=None
)

_passport: "contextvars.ContextVar[Any]" = contextvars.ContextVar(
    "vouch_current_passport", default=None
)


def current_passport() -> Any:
    """The verified passport of the guarded call now running, or None."""
    return _passport.get()


def _bound_arguments(
    func: Callable[..., Any], args: Sequence[Any], kwargs: Dict[str, Any]
) -> Dict[str, Any]:
    signature = inspect.signature(func)
    bound = signature.bind(*args, **kwargs)
    bound.apply_defaults()
    out: Dict[str, Any] = {}
    for name, value in bound.arguments.items():
        kind = signature.parameters[name].kind
        if kind is inspect.Parameter.VAR_KEYWORD:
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
    resource: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator: the call runs only when ``guard`` allows it.

    Args:
      guard: the :class:`Guard` that decides.
      action: the action the credential must name (default: the function's
        ``__name__``).
      resource: maps the bound arguments to the resource string; by default
        their JCS.
    """
    if not isinstance(guard, Guard):
        raise TypeError("require() takes a vouch.guard.Guard")

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        name = action or getattr(func, "__name__", None) or type(func).__name__
        try:
            declares_credential = CREDENTIAL_ARG in inspect.signature(func).parameters
        except (TypeError, ValueError):
            declares_credential = False

        def prepare(
            args: Tuple[Any, ...], kwargs: Dict[str, Any]
        ) -> Tuple[Any, Call, Dict[str, Any]]:
            kwargs = dict(kwargs)
            credential = kwargs.pop(CREDENTIAL_ARG, None)
            if credential in (None, ""):
                credential = incoming_credential.get()
            try:
                bound = _bound_arguments(func, args, kwargs)
                value = call_resource(bound, resource)
                call = Call(
                    name, value, transport="function", log_resource=_log(bound, resource, value)
                )
            except Exception as exc:  # noqa: BLE001 - refused as not canonical
                call = Call(
                    name,
                    "",
                    transport="function",
                    log_resource="args=-",
                    resource_error=type(exc).__name__,
                )
            return credential, call, kwargs

        def refused(decision: Any) -> Refused:
            return Refused(decision, name)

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
        wrapper.__vouch_guard__ = guard  # type: ignore[attr-defined]
        wrapper.__vouch_original__ = func  # type: ignore[attr-defined]
        return wrapper

    return decorate


def require_all(guard: Guard, functions: Sequence[Callable[..., Any]]) -> List[Callable[..., Any]]:
    """Guard every function in a list with the same guard (one replay store,
    so a credential is accepted once across all of them). A function this
    guard already guards is kept as it is."""
    decorator = require(guard)
    return [
        fn if getattr(fn, "__vouch_guard__", None) is guard else decorator(fn) for fn in functions
    ]


def _log(bound: Dict[str, Any], resource_fn: Any, value: str) -> str:
    digest = args_digest(bound)
    if resource_fn is not None and len(value) <= 128 and value.isprintable():
        return f"{value} {digest}"
    return digest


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
