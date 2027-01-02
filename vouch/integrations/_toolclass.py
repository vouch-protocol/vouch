"""Signing a class-based framework tool (LangChain and CrewAI ``BaseTool``).

A tool runs its own ``_run`` or ``_arun`` when its class has one, else the
function it was made from. Whichever it is gets signed. A signed method goes
on a subclass made for that one tool, and the tool becomes an instance of it.
A method on a class receives the object it is called on, so a copy of the tool
(``model_copy(update=...)``) runs with its own fields, and signing a copy
again leaves the first tool as it is.
"""

import collections
import contextvars
import functools
import inspect
from typing import Any, Callable, Dict, Iterable, List, Mapping, Sequence, Tuple

from vouch import _wrapped
from vouch.autosign import SigningRefusedError, logger, to_wrap

_BASE = "__vouch_signed_class_of__"
_METHODS = ("_run", "_arun")
#: What a framework, or your own code, runs such a tool with.
_ENTRIES = ("run", "arun", "invoke", "ainvoke")
#: The last part of the name of every signed class.
SIGNED_NAME = "vouch_signed"


def unsigned_class(tool: Any) -> type:
    """The tool's class, without the subclass signing put on it."""
    cls = type(tool)
    return cls.__dict__.get(_BASE, cls)


def put_on_tool(tool: Any, methods: Dict[str, Callable[..., Any]]) -> None:
    """Give ``tool`` these methods, in place of any put on it before."""
    base = unsigned_class(tool)
    namespace = {
        "__module__": base.__module__,
        # Not the name of the class it signs: a framework that keeps its tool
        # classes by name, as CrewAI does to restore a checkpoint, must never
        # find a signed class in place of that one.
        "__qualname__": f"{base.__qualname__}.{SIGNED_NAME}",
        "__doc__": base.__doc__,
    }
    namespace.update(methods)
    if any(name in methods for name in _METHODS):
        # A _run that runs the tool again this way makes a new call.
        for name in _ENTRIES:
            method = methods.get(name) or getattr(base, name, None)
            if inspect.isfunction(method):
                namespace[name] = _anew(method)
    made = type(base)(base.__name__, (base,), namespace)
    setattr(made, _BASE, base)
    object.__setattr__(tool, "__class__", made)


def _anew(method: Callable[..., Any]) -> Callable[..., Any]:
    """``method``, which runs the tool, as a call of its own."""

    @functools.wraps(method)
    def anew(*args: Any, **kwargs: Any) -> Any:
        with _wrapped.a_new_call():
            return method(*args, **kwargs)

    @functools.wraps(method)
    async def a_anew(*args: Any, **kwargs: Any) -> Any:
        with _wrapped.a_new_call():
            return await method(*args, **kwargs)

    return a_anew if inspect.iscoroutinefunction(method) else anew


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
_FUNCTIONS = ("func", "coroutine", "_func")
_SIGNED_PARTS = (*_METHODS, *_FUNCTIONS)


def watch(tool: Any, entries: Iterable[str], package: str) -> Dict[str, Callable[..., Any]]:
    """Methods for :func:`put_on_tool` that watch a tool whose class has a way
    of its own to run it: one that replaces one of ``entries``, what the
    framework calls. Such a method usually goes on to the signed ``_run``. One
    that did the work itself is found out when it answers: no signed call was
    made, or it was refused. The log says so, and with a ``guard=`` the answer
    is held back, unless another signed call of the same tool call was
    allowed. Empty for a tool that runs the framework's way."""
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


_NONE: Mapping[str, property] = {}


def watch_too(
    tool: Any, entries: Iterable[str], package: str, carry: Mapping[str, property] = _NONE
) -> Any:
    """``tool``, that ``sign_tools()`` leaves as it is because its function or
    its ``_run`` is signed already, watched as :func:`watch` says. ``carry``
    puts on it the :func:`carried` functions it keeps."""
    if _BASE not in type(tool).__dict__:
        methods = watch(tool, entries, package)
        if not methods and _signers_in(tool, _FUNCTIONS):
            # Another tool may be made from the same signed function: each says
            # which calls are its own.
            methods = {
                name: _noted(getattr(unsigned_class(tool), name))
                for name in entries
                if hasattr(unsigned_class(tool), name)
            }
        if methods:
            put_on_tool(tool, {**methods, **dict(carry)})
    return tool


def carried(name: str) -> property:
    """The plain function a tool keeps as ``name``. While the tool runs, it is
    given with the context of the one call it runs for. A framework may run it
    in a thread that gets no context of its own, as AutoGen does, and its call
    is still noted for that tool call alone."""

    def get(self: Any) -> Any:
        try:
            fn = vars(self)[name]
        except KeyError:
            raise AttributeError(name) from None
        if (
            _wrapped.running_now() is not self
            or not callable(fn)
            or inspect.iscoroutinefunction(fn)
        ):
            return fn
        return _wrapped.carrying(fn, contextvars.copy_context())

    def put(self: Any, value: Any) -> None:
        vars(self)[name] = value

    return property(get, put)


def _without_tool(method: Callable[..., Any], _tool: Any, *args: Any, **kwargs: Any) -> Any:
    return method(*args, **kwargs)


def _noted(method: Callable[..., Any]) -> Callable[..., Any]:
    """The framework's own ``method``, which goes on to what is signed."""

    @functools.wraps(method)
    def noted(self: Any, *args: Any, **kwargs: Any) -> Any:
        _wrapped.note(self)
        with _wrapped.running(self):
            return method(self, *args, **kwargs)

    @functools.wraps(method)
    async def anoted(self: Any, *args: Any, **kwargs: Any) -> Any:
        _wrapped.note(self)
        with _wrapped.running(self):
            return await method(self, *args, **kwargs)

    return anoted if inspect.iscoroutinefunction(method) else noted


def _watched(
    run: Callable[..., Any], name: str, method: Callable[..., Any], tool: Any = None
) -> Callable[..., Any]:
    """``run`` (what ``method`` does, given the tool first), and a look at
    whether it came to a signed call. ``tool`` is the one it is put on, when it
    is not a method of a class."""

    async def afinish(self: Any, answer: Any, notes: List[Any], since: int) -> Any:
        with _wrapped.a_new_call(), _wrapped.running(self), _wrapped.watching(notes):
            result = await answer
        _check_signed(self, name, notes, since, result)
        return result

    @functools.wraps(method)
    def watched(*args: Any, **kwargs: Any) -> Any:
        self, args = (args[0], args[1:]) if tool is None else (tool, args)
        with _wrapped.a_new_call():
            return look(self, args, kwargs)

    def look(self: Any, args: tuple, kwargs: Dict[str, Any]) -> Any:
        if any(_wrapped.handed_over(own.wrapper()) for own in _signers_in(self)):
            return run(self, *args, **kwargs)  # signed already, by what is around the tool
        notes: List[Any] = []
        for own in _signers_in(self):
            own.facts.setdefault("apart", collections.deque(maxlen=_wrapped.MOST_APART))
        since = _wrapped.now()
        with _wrapped.running(self), _wrapped.watching(notes):
            result = run(self, *args, **kwargs)
        if inspect.isawaitable(result):
            return afinish(self, result, notes, since)
        _check_signed(self, name, notes, since, result)
        return result

    @functools.wraps(method)
    async def awatched(*args: Any, **kwargs: Any) -> Any:
        return await watched(*args, **kwargs)

    out = awatched if inspect.iscoroutinefunction(method) else watched
    out.__vouch_unwatched__ = method  # type: ignore[attr-defined]
    return out


def _signers_in(tool: Any, parts: Iterable[str] = _SIGNED_PARTS) -> List[_wrapped.Mark]:
    """The marks of the signing wrappers in ``tool``."""
    marks = (_wrapped.own_mark(getattr(tool, name, None), _wrapped.SIGNED) for name in parts)
    return [own for own in marks if own is not None]


#: Fields that say what an answer is, beside what it says.
_LABELS = ("type", "role", "name", "id", "tool_call_id", "status")


def _tells(answer: Any, refusals: List[Exception], beside: bool, depth: int = 4) -> bool:
    """Whether ``answer`` gives one of the ``refusals`` as it is: the error or
    its text, in a message, a list or a dict as a framework passes them on.
    ``beside`` says whether other answers may stand next to it: only when a
    signed call was allowed, which they may come from."""
    from vouch.integrations._toolsign import refusal_text

    if isinstance(answer, SigningRefusedError):
        answer = str(answer)
    if isinstance(answer, str):
        return any(answer in (str(refusal), refusal_text(refusal)) for refusal in refusals)
    if answer is None or depth == 0:
        return False

    def tells(part: Any) -> bool:
        return _tells(part, refusals, beside, depth - 1)

    if isinstance(answer, (list, tuple)):
        told = [tells(part) for part in answer]
        return any(told) if beside else bool(told) and all(told)
    if isinstance(answer, dict):
        fields = answer
        found = any(tells(value) for value in answer.values())
    else:
        read = {name: _read(answer, name) for name in ("text", "content")}
        read = {name: value for name, value in read.items() if value and not callable(value)}
        fields = {**getattr(answer, "__dict__", {}), **read}
        found = any(tells(value) for value in read.values())
    if beside or not found:
        return found
    return all(
        _is_a_word(name) and (_is_no_answer(name, value) or tells(value))
        for name, value in fields.items()
    )


def _is_a_word(value: Any) -> bool:
    return isinstance(value, (str, int)) and len(str(value).split()) == 1


def _is_no_answer(name: Any, value: Any) -> bool:
    """Whether the field ``name`` is empty, or a label such as ``"type": "text"``."""
    if value is None or value is False:
        return True
    if isinstance(value, (str, list, tuple, dict)) and not value:
        return True
    return name in _LABELS and _is_a_word(value)


def _read(answer: Any, name: str) -> Any:
    """``answer.name``, or None: an object of yours may fail to give it."""
    try:
        return getattr(answer, name, None) or None
    except Exception:  # noqa: BLE001 - then the refusal is not in it
        return None


def _is_the_same(one: Any, tool: Any) -> bool:
    """Whether ``one`` is ``tool``, or a copy of it. Another tool may be made
    from the same signed function."""
    return one is tool or (type(one) is type(tool) and _BASE in type(tool).__dict__)


def _refused(notes: Sequence[_wrapped.Came]) -> List[Exception]:
    """The refusals that stand: a call that was tried again and then allowed
    is not refused."""
    out = []
    for at, one in enumerate(notes):
        later = [n for n in notes[at + 1 :] if one.call is not None and n.call == one.call]
        if one.refusal is not None and all(n.refusal is not None for n in later):
            out.append(one.refusal)
    return out


def _signer_of(mark: _wrapped.Mark) -> Any:
    return (mark.facts.get("settings") or {}).get("signer")


def _check_signed(
    tool: Any, name: str, notes: List[_wrapped.Came], since: int, answer: Any
) -> None:
    """Say so when a tool answered with no signed call behind the answer: it
    made none, or its call was refused and the tool kept that to itself. The
    refusal of another tool it tried is that tool's own.

    When a signed call of this same tool call was allowed beside the refused
    one, its work is done, and the answer may be all that says so. That answer
    goes out, and the log has the warning: an error in its place could have the
    work done twice.

    Raises:
      SigningRefusedError: no call was allowed, and a ``guard=`` was given to
        check the calls.
    """
    signing = _signers_in(tool)
    if not signing:
        return
    wrappers = [own.wrapper() for own in signing]
    # Only what this call itself came to: its context holds no other call.
    calls = [one for one in notes if any(one.to is wrapper for wrapper in wrappers)]
    refusals = _refused(
        [one for one in calls if one.whose is None or _is_the_same(one.whose, tool)]
    )
    # Work this call did with a signed call of the same agent, of another tool
    # too, is not to be done again.
    signers = [_signer_of(own) for own in signing]
    allowed = any(one.refusal is None for one in calls)
    done = allowed or any(
        one.refusal is None
        and (mark := _wrapped.own_mark(one.to, _wrapped.SIGNED)) is not None
        and any(_wrapped.same_agent(_signer_of(mark), signer) for signer in signers)
        for one in notes
    )
    if not calls:
        # This call's signed call ran with no context, so it was not seen here.
        # Such a call cannot be told apart from another one at the same time:
        # its refusal may be this call's, and holds the answer back, and its
        # allowed call may be another's, and never lets an answer out.
        apart = [
            one for own in signing for one in list(own.facts.get("apart", ())) if one.at > since
        ]
        refusals = _refused(sorted(apart, key=lambda one: one.at))
    if refusals:
        if _tells(answer, refusals, beside=done):
            return
        what = "a call of its own was refused, and the answer does not give that refusal as it is"
    else:
        # The framework itself may have answered: an input that does not fit.
        if allowed or any(one.to is tool for one in notes):
            return
        what, done = "no call was signed for it", False
    said = (
        f"{getattr(tool, 'name', None) or 'a tool'}: the {name}() of its class "
        f"{unsigned_class(tool).__name__} answered, and {what}. Do the work in the function or "
        "the _run that sign_tools() signs. To answer without it, raise an error, and let a "
        "refusal through as it is"
    )
    if not done and any(
        (own.facts.get("settings") or {}).get("guard") is not None for own in signing
    ):
        raise SigningRefusedError(f"{said}. The answer is held back") from (
            refusals[0] if refusals else None
        )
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
