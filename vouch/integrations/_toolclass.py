"""Signing a class-based framework tool (LangChain and CrewAI ``BaseTool``).

The signed methods go on a subclass made for that one tool, and the tool
becomes an instance of it. A method on a class receives the object it is
called on, so a copy of the tool (``model_copy(update=...)``) runs with its
own fields, and signing a copy again leaves the first tool as it is.
"""

import inspect
from typing import Any, Callable, Dict, List, Optional, Tuple

from vouch.autosign import to_wrap

_BASE = "__vouch_signed_class_of__"


def unsigned_class(tool: Any) -> type:
    """The tool's class, without the subclass signing put on it."""
    cls = type(tool)
    return cls.__dict__.get(_BASE, cls)


def put_on_tool(tool: Any, methods: Dict[str, Callable[..., Any]]) -> None:
    """Give ``tool`` these methods, in place of any put on it before."""
    base = unsigned_class(tool)
    namespace = {
        "__module__": base.__module__,
        "__qualname__": base.__qualname__,
        "__doc__": base.__doc__,
    }
    namespace.update(methods)
    made = type(base)(base.__name__, (base,), namespace)
    setattr(made, _BASE, base)
    object.__setattr__(tool, "__class__", made)


def signed_functions(tool: Any, framework_base: type) -> List[Any]:
    """The functions a class-based framework tool runs: the ones it was made
    from (``func`` and ``coroutine``), else its own ``_run`` and ``_arun``."""
    made_from = [getattr(tool, name, None) for name in ("func", "coroutine")]
    if any(map(callable, made_from)):
        return [fn for fn in made_from if callable(fn)]
    cls = type(tool)
    return [
        vars(tool)[name] if name in vars(tool) else inspect.getattr_static(cls, name)
        for name in ("_run", "_arun")
        if name in vars(tool) or getattr(cls, name, None) is not getattr(framework_base, name, None)
    ]


def signed_methods(
    tool: Any,
    framework_base: type,
    wrap: Callable[[Callable[..., Any], Tuple[str, ...]], Callable[..., Any]],
    options: bool,
) -> Dict[str, Callable[..., Any]]:
    """The tool's own ``_run`` and ``_arun``, signed, for :func:`put_on_tool`;
    empty when they are signed already and there are no ``options``.

    A method the tool inherits from ``framework_base`` is left out: it runs
    the other one, which is then signed once. ``wrap(function, skip)`` makes
    the signing wrapper, in place of the one ``function`` may be; ``skip``
    names the parameters that are not arguments of the call.
    """
    cls = type(tool)
    out: Dict[str, Callable[..., Any]] = {}
    for name in ("_run", "_arun"):
        if getattr(cls, name, None) is getattr(framework_base, name, None):
            continue
        function: Optional[Any] = inspect.getattr_static(cls, name, None)
        if name in vars(tool) or not inspect.isfunction(function):
            # Put on this one object, or not a plain method: signed on the object.
            function = getattr(tool, name)
            if to_wrap(function, options) is not None:
                object.__setattr__(tool, name, wrap(function, ()))
            continue
        if to_wrap(function, options) is not None:
            first = next(iter(inspect.signature(function).parameters), "self")
            out[name] = wrap(function, (first,))
    return out
