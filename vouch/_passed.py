"""Whether a call that reaches a signed function is the one signed around it.

A tool is often signed in two places: what a framework runs, and the function
inside. One call is then signed and counted once, because the outer one hands
it to the inner one. That holds for the very same call only. A call with other
arguments is a new one, and so is any call that cannot be compared: it is
signed, checked and counted for itself. Counting a call twice is safe, and a
call that nobody counted is not.

The arguments are kept as they were when the call was signed, so changing a
list afterwards makes it another call. A value that the program fills in by
itself (a ``default_factory``, or a validator that makes a new one) was in no
arguments, so it may be another one, whoever changed it: reading the arguments
again cannot tell a clock or a counter from a value the program's own code set.
"""

import copy
import dataclasses
import datetime
import inspect
from decimal import Decimal
from typing import Any, Callable, Dict, Mapping, NamedTuple, Optional, get_type_hints
from uuid import UUID

from vouch._wrapped import Envelope, Given, own_defaults

#: The classes of the objects a framework itself may add to the arguments the
#: model gave, by module and name. A class of yours in a package of your own
#: named ``agents`` is none of them.
_ADDED = frozenset(
    {
        ("agent_framework._middleware", "FunctionInvocationContext"),
        ("agents.run_context", "RunContextWrapper"),
        ("pydantic_ai._run_context", "RunContext"),
        ("strands.agent.agent", "Agent"),
        ("strands.types.tools", "ToolContext"),
    }
)

_CONTAINERS = (list, tuple, dict, set, frozenset, bytearray)


class _Kept(NamedTuple):
    """One argument as it was: its JSON text (None: it has none), and its
    value, a copy of it when JSON may not show all of it."""

    text: Optional[str]
    value: Any
    plain: bool


def text_of(value: Any) -> Optional[str]:
    """The JSON text of ``value``, the same for equal values. None: it has none."""
    from vouch.guard._resource import args_text, json_ready

    try:
        return args_text(json_ready({"value": value}))
    except Exception:  # noqa: BLE001 - it has no JSON form
        return None


def _is_plain(value: Any) -> bool:
    """Whether JSON shows all of ``value``. It hides what a ``SecretStr``
    holds, and a field that a model leaves out."""
    if type(value) in (list, tuple):
        return all(map(_is_plain, value))
    if type(value) is dict:
        return all(type(key) is str and _is_plain(one) for key, one in value.items())
    return value is None or type(value) in (str, bool, int, float)


def _keep(value: Any) -> _Kept:
    text = text_of(value)
    if text is None or _is_plain(value):
        return _Kept(text, value, text is not None)
    try:
        return _Kept(text, copy.deepcopy(value), False)
    except Exception:  # noqa: BLE001 - what cannot be kept is like nothing else
        return _Kept(text, object(), False)


def _kept(values: Mapping[str, Any]) -> Dict[str, _Kept]:
    return {name: _keep(value) for name, value in values.items()}


def _same(one: _Kept, other: _Kept) -> bool:
    if one.text is None or other.text is None:
        # An object of the program's own, such as an open connection.
        return one.value is other.value and not isinstance(one.value, _CONTAINERS)
    if one.text != other.text:
        return False
    if one.plain and other.plain:
        return True
    try:
        return type(one.value) is type(other.value) and bool(one.value == other.value)
    except Exception:  # noqa: BLE001 - what cannot be compared is not the same
        return False


def _all_same(
    given: Mapping[str, _Kept],
    filled: Mapping[str, _Kept],
    inner: Mapping[str, Any],
    defaults: Mapping[str, Any],
) -> bool:
    """Whether the ``inner`` arguments are the ``given`` ones. ``filled`` has
    the outer defaults too, and ``defaults`` are the inner ones."""
    outer = {**_kept(defaults), **filled}
    runs_with = _kept({**defaults, **inner})
    names = {*given, *inner, *(name for name in filled if name in runs_with)}
    return all(
        name in outer and name in runs_with and _same(outer[name], runs_with[name])
        for name in names
    )


def from_method(call: Given) -> Callable[[Given], bool]:
    """For a method of a tool that was signed for ``call``: tells whether
    another signed function of the same tool is given that very call."""
    given = _kept(call.arguments)
    filled = {**_kept(own_defaults(call.func)), **given}
    try:
        by_position = copy.deepcopy(call.raw)
    except Exception:  # noqa: BLE001 - what cannot be kept as it is now cannot be compared
        by_position = None

    def passed(inner: Given) -> bool:
        if call.on is not None and inner.on is not None and call.on is not inner.on:
            return False  # another tool, such as a copy of this one
        defaults = own_defaults(inner.func)
        if _all_same(given, filled, inner.arguments, defaults):
            return True
        if by_position is None or inner.named is None:
            return False
        # The method takes *args, so only the function inside names them.
        named = _kept(inner.named(*by_position))
        return _all_same(named, named, inner.arguments, defaults)

    return passed


def from_around(
    arguments: Mapping[str, Any], envelope: Optional[Envelope] = None
) -> Callable[[Given], bool]:
    """For what is around a tool and signed a call with ``arguments``, as the
    model gave them: tells whether the signed function inside is given that
    very call. A framework may have read an argument as the type the function
    asks for (``"2"`` as ``2``), and may add objects of its own. Or it gives
    the function its own ``envelope``, which holds the arguments."""
    given = _kept(arguments)
    try:
        values = copy.deepcopy(dict(arguments))
    except Exception:  # noqa: BLE001 - then only equal arguments are the same
        values = {}
    request = None if envelope is None else _keep(envelope.request)
    beside = {} if envelope is None else dict(envelope.beside)

    def in_the_envelope(inner: Given) -> bool:
        """The request as it was, and nothing beside it but what came with it."""
        if request is None:
            return False
        others = {n: v for n, v in inner.arguments.items() if n in beside and v is beside[n]}
        left = [value for name, value in inner.arguments.items() if name not in others]
        return len(left) == 1 and _same(request, _keep(left[0]))

    def passed(inner: Given) -> bool:
        if in_the_envelope(inner):
            return True
        mine = {n: v for n, v in inner.arguments.items() if n in given or not _is_added(v)}
        left = given if not inner.unguarded else _without_dropped(given, mine, inner.func)
        # What pydantic reads from what the model gave is what it gave.
        read = {
            name
            for name in left
            if name in mine and name in values and _reads_as(inner.func, name, values[name], mine)
        }
        defaults = own_defaults(inner.func)
        for name, value in mine.items():
            if name not in left and _made_up(defaults, name, value):
                read.add(name)
        rest = [{n: v for n, v in of.items() if n not in read} for of in (left, mine, defaults)]
        if _all_same(rest[0], rest[0], rest[1], rest[2]):
            return True
        # A function with a model as its one argument: the framework lists its fields.
        if len(mine) != 1 or len(values) != len(given) or set(mine) & set(given):
            return False
        ((name, _),) = mine.items()
        return _reads_as(inner.func, name, values, mine)

    return passed


def _without_dropped(given: Dict[str, _Kept], mine: Mapping[str, Any], func: Any) -> Dict[str, Any]:
    """``given`` without the arguments a framework leaves out: those that only
    the ``**kwargs`` of ``func`` could take, when none of them arrived. No
    guard counts such a call here, so nothing is let through uncounted."""
    try:
        parameters = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return given
    if not any(p.kind is p.VAR_KEYWORD for p in parameters.values()):
        return given
    named = {n for n, p in parameters.items() if p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL)}
    if any(name not in named for name in mine):
        return given
    return {name: kept for name, kept in given.items() if name in named}


def _is_added(value: Any) -> bool:
    return any((cls.__module__, cls.__qualname__) in _ADDED for cls in type(value).__mro__)


def _reads_as(func: Any, name: str, given: Any, mine: Mapping[str, Any]) -> bool:
    """Whether the argument ``name`` of ``func`` is ``given``, as pydantic
    reads it. A value that a model fills in by itself, such as a new ID or
    the time, is nothing the caller gave, so it may be another one."""
    try:
        from pydantic import TypeAdapter

        asked = TypeAdapter(get_type_hints(func, include_extras=True)[name])
        one, again = (asked.validate_python(copy.deepcopy(given)) for _ in range(2))
        if _alike(one, again, mine[name], given):
            return True
        # Some frameworks hand over a model as a plain dictionary, with or
        # without what it filled in.
        return isinstance(mine[name], (dict, list, tuple)) and any(
            _alike(
                *(asked.dump_python(m, exclude_unset=unset) for m in (one, again)),
                mine[name],
                given,
            )
            for unset in (False, True)
        )
    except Exception:  # noqa: BLE001 - no pydantic, no annotation, or it does not fit
        return False


#: What cannot be changed in place, so a new one shows that somebody set it.
_SINGLE = (str, bytes, int, float, Decimal, UUID, datetime.date, datetime.time, datetime.timedelta)
_NOTHING = object()


def _parts(value: Any) -> Optional[Dict[Any, Any]]:
    """What ``value`` is made of, by name, or None when it is one piece."""
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, (list, tuple)):
        return dict(enumerate(value))
    if _is_model(value):
        more = value.__pydantic_extra__ or {}, value.__pydantic_private__ or {}
        return {**value.__dict__, **more[0], **more[1]}
    if dataclasses.is_dataclass(value):
        return {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    return None


def _is_model(value: Any) -> bool:
    return hasattr(type(value), "__pydantic_private__") and hasattr(value, "model_fields_set")


def _alike(one: Any, again: Any, other: Any, given: Any) -> bool:
    """Whether ``other`` is ``one``. ``one`` and ``again`` were read from the
    same ``given`` value, so where those two differ, the program made the
    value up."""
    if type(one) is not type(other):
        return False
    parts, others = _parts(one), _parts(other)
    if parts is None or others is None:
        made_up = given is _NOTHING and isinstance(one, _SINGLE) and type(again) is type(one)
        return bool(one == other) or (made_up and bool(one != again))
    if parts.keys() != others.keys():
        return False
    model = _is_model(one)
    twice = _parts(again) or {}
    for name, part in parts.items():
        said = given.get(name, _NOTHING) if isinstance(given, Mapping) else _NOTHING
        if isinstance(given, (list, tuple)) and isinstance(name, int) and name < len(given):
            said = given[name]
        if model and name in type(one).model_fields:
            field = type(one).model_fields[name]
            if name in other.model_fields_set and name not in one.model_fields_set:
                # Somebody set it: only the value it had anyway is the same.
                if not _alike(part, part, others[name], part):
                    return False
                continue
            if name not in other.model_fields_set and said is _NOTHING:
                if field.default_factory is not None and isinstance(part, _SINGLE):
                    if type(part) is type(others[name]):
                        continue
        if not _alike(part, twice.get(name, part), others[name], said):
            return False
    return True


def _made_up(defaults: Dict[str, Any], name: str, value: Any) -> bool:
    """Whether the framework filled in the argument ``name`` from a pydantic
    ``Field`` that is its default: a fixed value, or a new one each time."""
    field = defaults.get(name)
    if type(field).__name__ != "FieldInfo":
        return False
    try:
        one, again = (field.get_default(call_default_factory=True) for _ in range(2))
        return _alike(one, again, value, _NOTHING)
    except Exception:  # noqa: BLE001 - it has no default, or cannot be compared
        return False
