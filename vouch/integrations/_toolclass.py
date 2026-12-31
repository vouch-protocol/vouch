"""Signing a class-based framework tool (LangChain and CrewAI ``BaseTool``).

A tool runs its own ``_run`` or ``_arun`` when its class has one, else the
function it was made from. Whichever it is gets signed. A signed method goes
on a subclass made for that one tool, and the tool becomes an instance of it.
A method on a class receives the object it is called on, so a copy of the tool
(``model_copy(update=...)``) runs with its own fields, and signing a copy
again leaves the first tool as it is.
"""

import functools
import inspect
from typing import Any, Callable, Dict, Iterable, List, Mapping, Tuple

from vouch import _wrapped
from vouch._operator_grant import held_grant
from vouch.autosign import SigningRefusedError, _job_card_id, logger, to_wrap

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


#: What a tool may run, by name: signing puts its wrappers there.
_SIGNED_PARTS = ("_run", "_arun", "func", "coroutine", "_func")


def watch(tool: Any, entries: Iterable[str], package: str) -> Dict[str, Callable[..., Any]]:
    """Methods for :func:`put_on_tool` that watch a tool whose class has a way
    of its own to run it: one that replaces one of ``entries``, what the
    framework calls. Such a method usually goes on to the signed ``_run``. One
    that did the work itself is found out when it answers: no signed call was
    made. The log says so, and under a job card or a ``guard=`` the answer is
    held back. Empty for a tool that runs the framework's way."""
    names = [name for name in entries if hasattr(tool, name)]
    yours = [name for name in names if not is_frameworks(tool, name, package)]
    if not yours:
        return {}
    out = {}
    for name in names:
        on_object = getattr(tool, "__dict__", {}).get(name)
        if on_object is not None:  # put on this one object, so it is not given the tool
            method = getattr(on_object, "__vouch_unwatched__", on_object)
            # A copy of the tool has it too, and there it still runs the first one.
            of = getattr(method, "__self__", None)
            run = functools.partial(_without_tool, method)
            _set(
                tool,
                name,
                _watched(run, name, method, of if isinstance(of, unsigned_class(tool)) else tool),
            )
        else:
            method = getattr(unsigned_class(tool), name)
            out[name] = _watched(method, name, method) if name in yours else _noted(method)
    return out


def _without_tool(method: Callable[..., Any], _tool: Any, *args: Any, **kwargs: Any) -> Any:
    return method(*args, **kwargs)


def _noted(method: Callable[..., Any]) -> Callable[..., Any]:
    """The framework's own ``method``, which goes on to what is signed."""

    @functools.wraps(method)
    def noted(self: Any, *args: Any, **kwargs: Any) -> Any:
        _wrapped.note(self)
        return method(self, *args, **kwargs)

    @functools.wraps(method)
    async def anoted(self: Any, *args: Any, **kwargs: Any) -> Any:
        _wrapped.note(self)
        return await method(self, *args, **kwargs)

    return anoted if inspect.iscoroutinefunction(method) else noted


def _watched(
    run: Callable[..., Any], name: str, method: Callable[..., Any], tool: Any = None
) -> Callable[..., Any]:
    """``run`` (what ``method`` does, given the tool first), and a look at
    whether it came to a signed call. ``tool`` is the one it is put on, when it
    is not a method of a class."""

    async def afinish(self: Any, answer: Any, notes: List[Any], apart: int) -> Any:
        with _wrapped.watching(notes):
            result = await answer
        _check_signed(self, name, notes, apart)
        return result

    @functools.wraps(method)
    def watched(*args: Any, **kwargs: Any) -> Any:
        self, args = (args[0], args[1:]) if tool is None else (tool, args)
        if any(_wrapped.handed_over(own.wrapper()) for own in _signers_in(self)):
            return run(self, *args, **kwargs)  # signed already, by what is around the tool
        notes: List[Any] = []
        apart = _signed_apart(self)
        with _wrapped.watching(notes):
            result = run(self, *args, **kwargs)
        if inspect.isawaitable(result):
            return afinish(self, result, notes, apart)
        _check_signed(self, name, notes, apart)
        return result

    @functools.wraps(method)
    async def awatched(*args: Any, **kwargs: Any) -> Any:
        return await watched(*args, **kwargs)

    out = awatched if inspect.iscoroutinefunction(method) else watched
    out.__vouch_unwatched__ = method  # type: ignore[attr-defined]
    return out


def _signers_in(tool: Any) -> List[_wrapped.Mark]:
    """The marks of the signing wrappers in ``tool``."""
    marks = (
        _wrapped.own_mark(getattr(tool, name, None), _wrapped.SIGNED) for name in _SIGNED_PARTS
    )
    return [own for own in marks if own is not None]


def _signed_apart(tool: Any) -> int:
    """How many calls of ``tool`` were signed where no context told whose they
    are (see :func:`vouch._wrapped.note`)."""
    return sum(own.facts.get("apart", 0) for own in _signers_in(tool))


def _check_signed(tool: Any, name: str, notes: List[Any], apart: int) -> None:
    """Say so when a tool answered and came to none of what is signed in it.

    Raises:
      SigningRefusedError: it did, and its calls are counted on a job card or
        checked by a guard.
    """
    signing = _signers_in(tool)
    signers = [own.wrapper() for own in signing]
    if any(one is tool or any(one is wrapper for wrapper in signers) for one in notes):
        return
    if _signed_apart(tool) != apart:
        return
    said = (
        f"{getattr(tool, 'name', None) or 'a tool'}: the {name}() of its class "
        f"{unsigned_class(tool).__name__} answered, and no call was signed for it. To have every "
        "call signed, do the work in the function or the _run that sign_tools() signs"
    )
    settings = [own.facts.get("settings") or {} for own in signing]
    if any(
        given.get("guard") is not None
        or _job_card_id(given.get("parent_credential") or held_grant(given.get("signer")))
        for given in settings
    ):
        raise SigningRefusedError(f"{said}. The answer is held back")
    logger.warning("%s", said)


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
