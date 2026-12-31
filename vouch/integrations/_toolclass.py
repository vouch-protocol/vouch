"""Signing a class-based framework tool (LangChain and CrewAI ``BaseTool``).

A tool runs its own ``_run`` or ``_arun`` when its class has one, else the
function it was made from. Whichever it is gets signed. A signed method goes
on a subclass made for that one tool, and the tool becomes an instance of it.
A method on a class receives the object it is called on, so a copy of the tool
(``model_copy(update=...)``) runs with its own fields, and signing a copy
again leaves the first tool as it is.
"""

import inspect
from types import CodeType
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from vouch.autosign import to_wrap

_BASE = "__vouch_signed_class_of__"
_METHODS = ("_run", "_arun")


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


def args_of(tool: Any) -> Any:
    """The JSON Schema of the arguments the tool lists (``args_schema``), as
    far as their names go. None when it lists none."""
    schema = getattr(tool, "args_schema", None)
    if schema is None or isinstance(schema, Mapping):
        return schema
    fields = getattr(schema, "model_fields", None) or getattr(schema, "__fields__", None)
    return {"properties": dict.fromkeys(fields or ())}


def _set(tool: Any, name: str, value: Any) -> None:
    try:
        object.__setattr__(tool, name, value)  # pydantic models block plain setattr
    except Exception:  # noqa: BLE001 - an object that keeps its fields its own way
        setattr(tool, name, value)


def is_frameworks(tool: Any, name: str, package: str) -> bool:
    """Whether the method ``name`` of ``tool`` is the framework's own, and
    not one that a class of yours, or the object itself, puts in its place."""
    if name in getattr(tool, "__dict__", ()):
        return False
    found = inspect.getattr_static(unsigned_class(tool), name, None)
    module = getattr(found, "__module__", None) or ""
    return module == package or module.startswith(f"{package}.")


def check_reached(tool: Any, entries: Iterable[str], package: str, signed: Iterable[str]) -> None:
    """Refuse a tool whose calls signing would not reach: a class of yours
    replaces one of ``entries`` (what the framework calls to run a tool) with
    a method that goes on neither to the framework's own (``super``) nor to
    one of ``signed`` (what the wrapper signs).

    Raises:
      TypeError: it does, so the tool would run unsigned.
    """
    signed = tuple(signed)
    for name in entries:
        if not hasattr(tool, name) or is_frameworks(tool, name, package):
            continue
        method = inspect.unwrap(getattr(tool, name))
        if {"super", *signed}.isdisjoint(_names_in(getattr(method, "__code__", None))):
            raise TypeError(
                f"vouch sign_tools() cannot sign {getattr(tool, 'name', None) or 'this tool'}: "
                f"its class {unsigned_class(tool).__name__} has a {name}() of its own, which runs "
                f"the tool without {signed[0]}, so its calls would not be signed. Do the work in "
                f"{signed[0]} instead, or pass the function"
            )


def _names_in(code: Optional[CodeType]) -> Set[str]:
    if code is None:
        return set()
    out = set(code.co_names)
    for const in code.co_consts:
        if isinstance(const, CodeType):  # a function inside it
            out |= _names_in(const)
    return out


def _parts(tool: Any, framework_base: type, package: str) -> Tuple[List[str], List[str]]:
    """What a tool runs, by name: the functions it was made from (``func``
    and ``coroutine``) that the framework's own methods call, and the methods
    of its own class. A method inherited from ``framework_base`` is left out:
    it runs the other one, which is then signed once."""
    functions = [n for n in ("func", "coroutine") if callable(getattr(tool, n, None))]
    if functions:
        own = [n for n in _METHODS if not is_frameworks(tool, n, package) and hasattr(tool, n)]
        return ([] if own == list(_METHODS) else functions), own
    cls = type(tool)
    return [], [
        name
        for name in _METHODS
        if name in vars(tool) or getattr(cls, name, None) is not getattr(framework_base, name, None)
    ]


def signed_functions(tool: Any, framework_base: type, package: str) -> List[Any]:
    """The functions a class-based framework tool runs."""
    functions, methods = _parts(tool, framework_base, package)
    cls = type(tool)
    return [getattr(tool, name) for name in functions] + [
        vars(tool)[name] if name in vars(tool) else inspect.getattr_static(cls, name)
        for name in methods
    ]


def sign_parts(
    tool: Any,
    framework_base: type,
    package: str,
    wrap: Callable[..., Callable[..., Any]],
    options: bool,
) -> Tuple[bool, Dict[str, Callable[..., Any]]]:
    """Sign what the tool runs. Returns whether anything on the object itself
    was signed, and the signed methods for :func:`put_on_tool`. Both are empty
    when it is signed already and there are no ``options``.

    ``wrap(function, skip=(), inside=())`` makes the signing wrapper, in place
    of the one ``function`` may be; ``skip`` names the parameters that are not
    arguments of the call. ``inside`` are the signed functions and methods it
    may go on to: it hands them its credential, so one call is signed once.
    """
    functions, names = _parts(tool, framework_base, package)
    cls = type(tool)
    on_object, methods = False, {}
    inside: List[Any] = []
    for name in functions:
        function = getattr(tool, name)
        if to_wrap(function, options) is not None:
            _set(tool, name, wrap(function))
            on_object = True
        inside.append(getattr(tool, name))
    for name in names:
        function = inspect.getattr_static(cls, name, None)
        if name in vars(tool) or not inspect.isfunction(function):
            # Put on this one object, or not a plain method: signed on the object.
            function = getattr(tool, name)
            if to_wrap(function, options) is not None:
                _set(tool, name, wrap(function))
                on_object = True
            continue
        if to_wrap(function, options) is not None:
            first = next(iter(inspect.signature(function).parameters), "self")
            # The same list: _run may go on to _arun, which is signed after it.
            methods[name] = wrap(function, (first,), inside)
        inside.append(methods.get(name, function))
    return on_object, methods
