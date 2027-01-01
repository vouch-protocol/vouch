"""Telling our own wrappers from everything that wraps them.

A wrapper we make (one that signs each call, or one that checks each call)
carries a mark: a weak reference to itself. ``functools.wraps``, ``wrapt`` and
tool copies carry attributes along, the mark included, so on anything but our
own wrapper the mark points at some other object. Compared by identity, that
tells the two apart: :func:`own_mark` finds a mark only on the wrapper we made,
and :func:`find_inside` finds one of our wrappers further in.

The rule built on it: never remove anything a developer put on. Only a wrapper
of our own is ever taken off, and only to put a new one of the same kind in
its place. One of ours with something around it is refused with ``ValueError``.
"""

import contextlib
import contextvars
import copy
import functools
import inspect
import itertools
import threading
import weakref
from contextvars import ContextVar
from typing import (
    Any,
    AsyncIterator,
    Callable,
    ContextManager,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Tuple,
    Union,
)

#: Signs each call before the tool runs.
SIGNED = "signed"
#: Checks each call: made by a guarded server's ``tool()`` or ``add_tool()``.
REGISTERED = "registered"
#: Checks each call: made by ``vouch.guard.require``.
REQUIRED = "required"

_KINDS = (SIGNED, REGISTERED, REQUIRED)
_MOST_LAYERS = 256


class Mark:
    """What we know about a wrapper we made."""

    __slots__ = ("_wrapper", "original", "facts")

    def __init__(self, wrapper: Any, original: Any, facts: Dict[str, Any]) -> None:
        self._wrapper = weakref.ref(wrapper)
        #: What it was put around; None when it must not be taken off.
        self.original = original
        self.facts = facts

    def wrapper(self) -> Any:
        """The wrapper, or None once it is gone."""
        return self._wrapper()


def _attribute(kind: str) -> str:
    return f"__vouch_{kind}_mark__"


def mark(wrapper: Any, kind: str, original: Any, **facts: Any) -> None:
    """Mark ``wrapper`` as ours. ``facts`` must not hold the wrapper itself,
    which would keep it alive for good."""
    setattr(wrapper, _attribute(kind), Mark(wrapper, original, facts))


def _read(obj: Any, name: str) -> Any:
    try:
        return getattr(obj, name, None)
    except Exception:  # noqa: BLE001 - a property that fails has nothing to say
        return None


def _mark_on(obj: Any, kind: str) -> Optional[Mark]:
    found = _read(obj, _attribute(kind))
    return found if isinstance(found, Mark) else None


def own_mark(obj: Any, kind: str) -> Optional[Mark]:
    """The mark of ``obj`` when ``obj`` itself is a wrapper of this kind (or a
    method that is one), else None."""
    found = _mark_on(obj, kind)
    if found is None:
        return None
    wrapper = found.wrapper()
    if wrapper is None:
        return None
    if wrapper is obj or (inspect.ismethod(obj) and wrapper is obj.__func__):
        return found
    if _read(obj, "__vouch_carried__") is wrapper:  # see carrying()
        return found
    return None


def settings_of(obj: Any) -> Dict[str, Any]:
    """What our signing wrapper ``obj`` signs with, by the names of
    ``signed``'s parameters; empty for anything else. ``default_target`` and
    ``default_resource`` are the functions of the call's arguments it uses
    when no target or resource was given."""
    found = own_mark(obj, SIGNED)
    return dict(found.facts.get("settings") or {}) if found is not None else {}


def original_of(obj: Any, found: Mark) -> Any:
    """What our wrapper ``obj`` was put around, bound as ``obj`` is."""
    if inspect.ismethod(obj) and inspect.isfunction(found.original):
        return found.original.__get__(obj.__self__)
    return found.original


def _inner(obj: Any) -> List[Any]:
    """Everything one step further in than ``obj``."""
    out: List[Any] = []
    if inspect.ismethod(obj):
        out.append(obj.__func__)
    elif isinstance(obj, (functools.partial, functools.partialmethod)):
        out.append(obj.func)
    elif callable(obj) and not inspect.isroutine(obj) and not inspect.isclass(obj):
        call = type(obj).__call__
        if inspect.isfunction(call):
            out.append(call)
    out.append(_read(obj, "__wrapped__"))
    for kind in _KINDS:
        found = _mark_on(obj, kind)
        if found is not None:
            wrapper = found.wrapper()
            out.append(found.original if wrapper is obj else wrapper)
    return [x for x in out if x is not None]


def find_inside(obj: Any, kinds: Iterable[str], include_self: bool = False) -> Any:
    """One of our wrappers of these kinds somewhere inside ``obj``, or None."""
    kinds = tuple(kinds)
    seen = {id(obj)}
    waiting = [obj]
    looked = 0
    while waiting and looked < _MOST_LAYERS:
        layer = waiting.pop()
        looked += 1
        if (include_self or layer is not obj) and any(own_mark(layer, k) for k in kinds):
            return layer
        for deeper in _inner(layer):
            if id(deeper) not in seen:
                seen.add(id(deeper))
                waiting.append(deeper)
    return None


def is_signed(obj: Any) -> bool:
    """True when a call of ``obj`` is signed already, by it or inside it."""
    return find_inside(obj, (SIGNED,), include_self=True) is not None


ALREADY_SIGNED_INSIDE = (
    "this function is signed already, inside another decorator; leave that signing decorator "
    "out, because this one signs every call"
)


def _given(value: Any) -> bool:
    return value not in (None, "", (), [])


def _same(before: Any, now: Any) -> bool:
    if before is now or (isinstance(before, Guards) and any(now is one for one in before)):
        return True
    try:
        return type(before) is type(now) and bool(before == now)
    except Exception:  # noqa: BLE001 - values that cannot be compared differ
        return False


def post_quantum_setting(value: Any) -> Optional[bool]:
    """``post_quantum`` as a setting of a signing wrapper: True, False, or
    None when nothing was chosen (see :func:`vouch.autosign.proofs_for`).

    Raises:
      ValueError: it is something else.
    """
    if value is not None and value is not True and value is not False:
        raise ValueError("post_quantum is True or False")
    return value


class Guards(Tuple[Any, ...]):
    """The guards of a tool that was given more than one, in the order they
    check a call: it runs only when each of them lets it through."""


def guards_in(setting: Any) -> Tuple[Any, ...]:
    """The guards of a ``guard`` setting: none, one, or several."""
    if setting is None:
        return ()
    return tuple(setting) if isinstance(setting, Guards) else (setting,)


def all_guards(*settings: Any) -> Any:
    """One ``guard`` setting with every guard of ``settings``, each once."""
    found: List[Any] = []
    for guard in (guard for setting in settings for guard in guards_in(setting)):
        if not any(guard is one for one in found):
            found.append(guard)
    return Guards(found) if len(found) > 1 else next(iter(found), None)


def new_options(fn: Any, given: Mapping[str, Any]) -> bool:
    """True when ``given`` (settings by the names of ``signed``'s parameters)
    sets something the signing wrapper in ``fn`` does not sign with already.
    A setting it already has, such as ``post_quantum=False`` on a function
    signed with ``post_quantum=False``, is nothing new."""
    inner = find_inside(fn, (SIGNED,), include_self=True)
    before = settings_of(inner) if inner is not None else {}
    return any(
        _given(value) and not (name in before and _same(before[name], value))
        for name, value in given.items()
    )


def to_sign(fn: Any, options: Union[bool, Mapping[str, Any]]) -> Optional[Callable[..., Any]]:
    """What to put a signing wrapper around for ``fn``, or None to keep ``fn``
    as it is.

    A function that is not signed yet is wrapped. One that is signed stays as
    it is when no ``options`` are given. With options (a grant, a signer, an
    intent field, a hook) our own signing wrapper is replaced, so each call is
    signed once and with them. The caller keeps every setting that was not
    given again (:func:`settings_of`). ``options`` may be the settings given,
    by name: then only those that differ from what ``fn`` signs with count
    (:func:`new_options`).

    Raises:
      ValueError: options are given, and the signing wrapper is inside
        something else. Signing outside it as well would sign twice, and the
        tool would see the inner credential, made without these options.
    """
    if isinstance(options, Mapping):
        options = new_options(fn, options)
    own = own_mark(fn, SIGNED)
    if own is None:
        if not is_signed(fn):
            return fn
        if not options:
            return None
        raise ValueError(ALREADY_SIGNED_INSIDE)
    if not options:
        return None
    if own.original is None:
        raise ValueError(ALREADY_SIGNED_INSIDE)
    original = original_of(fn, own)
    if is_signed(original):
        raise ValueError(ALREADY_SIGNED_INSIDE)
    return original


class Original:
    """The tool you gave ``sign_tools()``, when what comes back is a signed
    copy. Your own tool is signed too, for the first agent, so a program that
    goes on using it never runs it unsigned. Signed for a second agent, it
    could only sign as one of the two, so from then on it refuses to run."""

    __slots__ = ("two_agents",)

    def __init__(self) -> None:
        self.two_agents = False

    def check(self, name: str) -> None:
        """Say so, when the tool was signed for two agents.

        Raises:
          SigningRefusedError: it was, so the call ``name`` must not run.
        """
        if self.two_agents:
            from vouch.autosign import SigningRefusedError

            raise SigningRefusedError(
                f"{name} was not run: sign_tools() signed this tool for two agents, so it cannot "
                "tell whose call this is. Give each agent the tools sign_tools() returned for it"
            )


def other_agent(before: Mapping[str, Any], given: Mapping[str, Any]) -> bool:
    """Whether ``given`` signs as another agent than ``before``: one with
    another DID. The same agent, loaded again or under a new grant, is no
    other, and neither is the first one that can sign at all."""
    now, earlier = given.get("signer"), before.get("signer")
    if now is None or now is earlier:
        return False
    was = _did_of(earlier)
    return was is not None and was != _did_of(now)


def known_other_agent(before: Mapping[str, Any], given: Mapping[str, Any]) -> bool:
    """:func:`other_agent`, only when both DIDs are known. A signer that gives
    no DID may be the same agent, so a guard is never dropped for it."""
    return other_agent(before, given) and all(
        _did_of(settings.get("signer")) for settings in (before, given)
    )


def same_agent(one: Any, other: Any) -> bool:
    """Whether the signers ``one`` and ``other`` sign as the same agent."""
    if one is other:
        return True
    did = _did_of(one)
    return did is not None and did == _did_of(other)


def _did_of(signer: Any) -> Optional[str]:
    """The DID ``signer`` signs as (None: the process's own identity), or None
    when there is no such identity."""
    from vouch.autosign import resolve_signer

    found = resolve_signer(signer)
    return None if found is None else found.get_did()


def signed_copy(
    tool: Any,
    functions: Callable[[Any], Iterable[Any]],
    given: Mapping[str, Any],
    sign: Callable[[Any, Optional[Original], bool], None],
) -> Any:
    """A signed copy of a framework's tool object.

    The copy is its own tool: signing ``tool`` again for another agent never
    changes who signs the calls of a copy made before. ``tool`` itself is
    signed as well when it was not (see :class:`Original`). One that was
    signed already, by ``@signed`` or because ``sign_tools()`` returned it, is
    left as it is.

    ``functions(tool)`` are the functions the tool runs, ``given`` the
    settings given now, and ``sign(tool, original, again)`` signs a tool where
    it is; ``again`` says whether one that is signed gets a new signing wrapper.

    Raises:
      ValueError: the tool cannot be copied, and it is signed for another
        agent already.
    """
    found = list(functions(tool))
    marks = [settings_of(fn) for fn in found]
    original = next((m["original"] for m in marks if m.get("original") is not None), None)
    unsigned = not all(is_signed(fn) for fn in found)
    before = next((m for m in marks if m), {})
    other = other_agent(before, given)
    again = original is not None or any(map(_given, given.values()))
    if not unsigned and not again:
        return tool  # signed already, and nothing new to sign it with
    why: Optional[Exception] = None
    try:
        made = copy.copy(tool)
    except Exception as e:  # noqa: BLE001 - whatever its own copying raises
        made, why = tool, e
    if made is tool:  # it cannot be copied, or its copy is itself
        if not unsigned and other:
            name = getattr(tool, "name", None) or type(tool).__name__
            raise ValueError(
                f"{name} is signed for another agent already, and this tool cannot be copied: "
                "make one tool for each agent"
            ) from why
        sign(tool, original or Original(), again)
        return tool
    sign(made, None, again)
    if unsigned:
        sign(tool, original or Original(), again)
    elif original is not None and other:
        original.two_agents = True
    elif original is not None:
        sign(tool, original, again)
    return made


class SignsItself:
    """An object of ours that signs each call of the tool it holds, with the
    ``CallSigner`` in ``_signing``. Like a signing wrapper, it asks
    :func:`signed_outside` first, so what is around it can hand it a call."""

    _signing: Any


def _taking_over(fn: Any) -> List[Any]:
    """What in ``fn`` (one thing, or a list) takes a call that is handed over."""
    marks = [
        one if isinstance(one, SignsItself) else own_mark(one, SIGNED)
        for one in (fn if isinstance(fn, (list, tuple)) else (fn,))
    ]
    return [one.wrapper() if isinstance(one, Mark) else one for one in marks if one is not None]


class _HandOver:
    """One call whose credential is signed, on its way to the signing wrapper
    inside the tool, with that credential. Shared by every copy of the
    context, so it is good for one call and never outlives the one that made
    it. The wrapper takes the credential from here, never from whatever is
    current by then, so nothing signed in between (an ``on_signed`` that
    signs an audit note) can stand in for it.

    ``passed`` tells whether a wrapper about to run was given that very call
    (see :mod:`vouch._passed`). ``chain`` are the wrappers of one tool the
    call went through already: none of them gets it again. It is empty for a
    call that comes from what is around the tool."""

    __slots__ = ("wrappers", "waiting", "credential", "passed", "chain", "_lock")

    def __init__(
        self,
        wrappers: List[Any],
        credential: Optional[Dict[str, Any]],
        passed: Callable[["Given"], bool],
        chain: Tuple[Any, ...] = (),
    ) -> None:
        self.wrappers = wrappers
        self.waiting = True
        self.credential = credential
        self.passed = passed
        self.chain = chain
        self._lock = threading.Lock()

    def take(self) -> bool:
        """True for the one call that gets it."""
        with self._lock:
            taken, self.waiting = self.waiting, False
        return taken


class Envelope(NamedTuple):
    """What a framework gives a function in place of the arguments: its own
    ``request``, which holds them, and by name what it passes ``beside`` it."""

    request: Any
    beside: Mapping[str, Any]


class Given(NamedTuple):
    """One call of the signing wrapper of ``func``: its arguments by name
    (without the objects a framework passes) and the object a method is called
    on. ``raw`` are the arguments as they were passed, for a function that takes
    ``*args``, and ``named`` gives the names such ``args`` and ``kwargs`` have
    here. ``unguarded`` says that the wrapper has no guard: signing the call
    again would count nothing."""

    func: Any
    arguments: Mapping[str, Any]
    on: Any = None
    raw: Optional[Tuple[Sequence[Any], Dict[str, Any]]] = None
    named: Optional[Callable[[Sequence[Any], Dict[str, Any]], Mapping[str, Any]]] = None
    unguarded: bool = False


def _from_around(
    arguments: Mapping[str, Any], envelope: Optional[Envelope] = None
) -> Callable[[Given], bool]:
    from vouch._passed import from_around

    return from_around(arguments, envelope)


def _from_method(call: Given) -> Callable[[Given], bool]:
    from vouch._passed import from_method

    return from_method(call)


_hand_over: "ContextVar[Optional[_HandOver]]" = ContextVar("vouch_hand_over", default=None)


@contextlib.contextmanager
def _handing(handed: Optional[_HandOver]) -> Iterator[None]:
    token = _hand_over.set(handed)
    try:
        yield
    finally:
        if handed is not None:
            handed.waiting = False
        _hand_over.reset(token)


@contextlib.contextmanager
def handing_over(
    fn: Any, credential: Optional[Dict[str, Any]], arguments: Mapping[str, Any]
) -> Iterator[None]:
    """While a framework's tool runs: the call with ``arguments`` is signed
    already, with ``credential`` (None: it runs unsigned), so the signing
    wrapper ``fn`` the tool was made from passes that credential on in place
    of signing with its own settings. It does so for that call alone: one with
    other arguments is signed for itself. Does nothing for any other ``fn``.
    Never hold it across a ``yield``: see :func:`each_step_handed_over`."""
    wrappers = _taking_over(fn)
    if not wrappers:
        yield
        return
    with _handing(_HandOver(wrappers, credential, _from_around(arguments))):
        yield


def handing_down(
    inside: Any, credential: Optional[Dict[str, Any]], call: Given, chain: Tuple[Any, ...]
) -> ContextManager[None]:
    """While a method of a tool runs: ``call`` is signed already, so the other
    signed functions of that tool (``inside``) take it over when the method
    passes that very call on. None in ``chain`` does: a call that comes back
    to one of them is a new one."""
    wrappers = [w for w in _taking_over(inside) if not any(w is one for one in chain)]
    handed = _HandOver(wrappers, credential, _from_method(call), chain) if wrappers else None
    return _handing(handed)


def was_handed(credential: Any) -> bool:
    """Whether ``credential`` is the one the method now running was given."""
    handed = _hand_over.get()
    return handed is not None and credential is not None and handed.credential is credential


def nothing_handed() -> ContextManager[None]:
    """While a signed function runs: a call it makes is a new one."""
    return _handing(None)


@contextlib.contextmanager
def a_new_call() -> Iterator[None]:
    """While a tool is run the way its framework runs it (``invoke``, ``run``):
    when a method of the tool does so, that is a new call, and nothing the
    method was signed for is handed to it."""
    handed = _hand_over.get()
    if handed is None or not handed.chain:
        yield
        return
    with nothing_handed():
        yield


async def each_step_handed_over(
    fn: Any,
    steps: AsyncIterator[Any],
    credential: Optional[Dict[str, Any]],
    arguments: Mapping[str, Any],
    envelope: Optional[Envelope] = None,
) -> AsyncIterator[Any]:
    """What ``steps`` yields. The call is handed over to ``fn`` with
    ``credential`` (as with :func:`handing_over`) only while a step runs,
    never while one waits at a ``yield``, so code that runs then in the same
    task signs for itself. ``envelope`` is what the framework gives a function
    that takes no arguments of the model's."""
    wrappers = _taking_over(fn)
    handed = (
        _HandOver(wrappers, credential, _from_around(arguments, envelope)) if wrappers else None
    )
    try:
        while True:
            token = None if handed is None else _hand_over.set(handed)
            try:
                step = await steps.__anext__()
            except StopAsyncIteration:
                return
            finally:
                if token is not None:
                    _hand_over.reset(token)
            yield step
    finally:
        if handed is not None:
            handed.waiting = False


#: What each tool call that is being watched came to so far (see watching()).
_watching: "ContextVar[Tuple[List[Any], ...]]" = ContextVar("vouch_watching", default=())


@contextlib.contextmanager
def watching(notes: List[Any]) -> Iterator[None]:
    """While a tool call runs, ``notes`` gets everything :func:`note` is
    given in this context, or in a copy of it."""
    token = _watching.set((*_watching.get(), notes))
    try:
        yield
    finally:
        _watching.reset(token)


class Came(NamedTuple):
    """What a call came to: the tool or signing wrapper it reached (``to``),
    the ``refusal`` (None: let through), a text that is the same for the same
    ``call`` (None: nobody can say), the tool that was running (``whose``), and
    a number that grows (``at``)."""

    to: Any
    refusal: Optional[Exception]
    call: Optional[str]
    whose: Any
    at: int


#: How many calls made with no context a signing wrapper remembers.
MOST_APART = 256

_numbers = itertools.count()
#: The tool that is running, for the calls it makes.
_running: "ContextVar[Any]" = ContextVar("vouch_running", default=None)


def now() -> int:
    """A number between the calls noted before and those noted later."""
    return next(_numbers)


def running_now() -> Any:
    """The tool that is running, or None."""
    return _running.get()


def carrying(fn: Callable[..., Any], context: contextvars.Context) -> Callable[..., Any]:
    """``fn``, run in ``context`` wherever it is called: in a thread that a
    framework starts with no context of its own too. So the call it makes is
    still noted for the one tool call it belongs to."""

    @functools.wraps(fn)
    def carried(*args: Any, **kwargs: Any) -> Any:
        return context.run(fn, *args, **kwargs)

    carried.__vouch_carried__ = fn  # type: ignore[attr-defined]
    return carried


@contextlib.contextmanager
def running(tool: Any) -> Iterator[None]:
    """While ``tool`` runs, the calls that :func:`note` hears of are its own."""
    token = _running.set(tool)
    try:
        yield
    finally:
        _running.reset(token)


def note(
    came_to: Any,
    refusal: Optional[Exception] = None,
    named: Optional[Callable[[], Mapping[str, Any]]] = None,
) -> None:
    """Tell the calls this one is inside that they came to ``came_to``: a tool,
    or a signing wrapper, which let its call through or gave a ``refusal``.
    ``named`` gives the arguments of the call."""
    inside = _watching.get()
    own = own_mark(came_to, SIGNED)
    # In a thread that got no context, as AutoGen starts for a plain function,
    # nobody can say which call this is. A wrapper in a watched tool keeps it.
    apart = None if inside or own is None else own.facts.get("apart")
    if not inside and apart is None:
        return
    call = None
    if named is not None:
        from vouch._passed import text_of

        try:
            call = text_of(dict(named()))
        except Exception:  # noqa: BLE001 - a call that cannot be named is like no other
            call = None
    came = Came(came_to, refusal, call, _running.get(), now())
    for notes in inside:
        notes.append(came)
    if apart is not None:
        # A copy, which holds none of the frames the error came through.
        apart.append(came if refusal is None else came._replace(refusal=_without_frames(refusal)))


def _without_frames(refusal: Exception) -> Exception:
    try:
        return copy.copy(refusal)
    except Exception:  # noqa: BLE001 - an error of yours that cannot be copied
        return Exception(str(refusal))


def handed_over(wrapper: Any, given: Optional[Callable[[], Given]] = None) -> bool:
    """True when the tool around the signing wrapper ``wrapper`` signed the
    call now on its way to it. ``given`` reads that call: without it, this
    only says that such a call is on its way. Unlike :func:`signed_outside`,
    this leaves the hand-over for the wrapper to take."""
    handed = _hand_over.get()
    if handed is None or not handed.waiting or not any(w is wrapper for w in handed.wrappers):
        return False
    if given is None:
        return True
    try:
        return handed.passed(given())
    except Exception:  # noqa: BLE001 - a call that cannot be compared is signed for itself
        return False


def signed_outside(wrapper: Any, given: Callable[[], Given]) -> Optional[_HandOver]:
    """Called by a signing wrapper: the hand-over when the tool around it
    signed this very call (its ``credential`` is the one to use), else None."""
    handed = _hand_over.get()
    if handed is None or not handed_over(wrapper, given) or not handed.take():
        return None
    return handed


def function_is_signed(fn: Any, options: Union[bool, Mapping[str, Any]]) -> bool:
    """For an adapter that signs a framework's whole tool: True when the
    function ``fn`` inside the tool is signed already and there are no
    ``options``, so the tool stays as it is. With options the adapter signs
    the tool and runs it under :func:`handing_over`.

    Raises:
      ValueError: there are options, and ``fn`` is a signed function inside
        another decorator, or one whose signing does more than sign.
    """
    if not is_signed(fn):
        return False
    if isinstance(options, Mapping):
        options = new_options(fn, options)
    if not options:
        return True
    own = own_mark(fn, SIGNED)
    if own is None or not own.facts.get("gives_way") or is_signed(original_of(fn, own)):
        raise ValueError(ALREADY_SIGNED_INSIDE)
    return False


def own_defaults(func: Any) -> Dict[str, Any]:
    """The default of each argument ``func`` runs with. A decorator that shows
    the arguments of the function inside it (``functools.wraps``) may have
    defaults of its own, and those are the ones that count. One that takes
    neither an argument nor ``*args`` or ``**kwargs`` gives it a value of its
    own, which nobody can see, so such an argument has no default here."""
    layers = [func]
    while len(layers) < _MOST_LAYERS and _read(layers[-1], "__wrapped__") is not None:
        layers.append(_read(layers[-1], "__wrapped__"))
    found: Dict[str, Any] = {}
    for layer in reversed(layers):
        try:
            parameters = inspect.signature(layer, follow_wrapped=False).parameters
        except (TypeError, ValueError):
            continue
        if not any(p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in parameters.values()):
            found = {name: value for name, value in found.items() if name in parameters}
        for name, parameter in parameters.items():
            found.pop(name, None)
            if parameter.default is not inspect.Parameter.empty:
                found[name] = parameter.default
    return found
