"""Whether a call that reaches a signed function is the one signed around it.

A tool is often signed in two places: what a framework runs, and the function
inside. One call is then signed and counted once, because the outer one hands
it to the inner one. That holds for the very same call only. A call with other
arguments is a new one, and so is any call that cannot be compared: it is
signed, checked and counted for itself. Counting a call twice is safe, and a
call that nobody counted is not.

The arguments are kept as they were when the call was signed, so changing a
list afterwards makes it another call.
"""

import copy
from typing import Any, Callable, Dict, Mapping, NamedTuple, Optional, get_type_hints

from vouch._wrapped import Given, own_defaults

#: Whose objects a framework may add to the arguments the model gave.
_FRAMEWORKS = (
    "agent_framework",
    "agents",
    "llama_index",
    "pydantic_ai",
    "strands",
    "workflows",
)

_CONTAINERS = (list, tuple, dict, set, frozenset, bytearray)


class _Kept(NamedTuple):
    """One argument as it was: its JSON text (None: it has none), and itself."""

    text: Optional[str]
    value: Any


def _text(value: Any) -> Optional[str]:
    from vouch.guard._resource import args_text, json_ready

    try:
        return args_text(json_ready({"value": value}))
    except Exception:  # noqa: BLE001 - it has no JSON form
        return None


def _kept(values: Mapping[str, Any]) -> Dict[str, _Kept]:
    return {name: _Kept(_text(value), value) for name, value in values.items()}


def _same(one: _Kept, other: _Kept) -> bool:
    if one.text is None or other.text is None:
        # An object of the program's own, such as an open connection.
        return one.value is other.value and not isinstance(one.value, _CONTAINERS)
    return one.text == other.text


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


def from_around(arguments: Mapping[str, Any]) -> Callable[[Given], bool]:
    """For what is around a tool and signed a call with ``arguments``, as the
    model gave them: tells whether the signed function inside is given that
    very call. A framework may have read an argument as the type the function
    asks for (``"2"`` as ``2``), and may add objects of its own."""
    given = _kept(arguments)
    try:
        values = copy.deepcopy(dict(arguments))
    except Exception:  # noqa: BLE001 - then only equal arguments are the same
        values = {}

    def passed(inner: Given) -> bool:
        mine = {
            name: value
            for name, value in inner.arguments.items()
            if name in given or not _of_a_framework(value)
        }
        defaults = own_defaults(inner.func)
        outer = {
            name: _Kept(_text(_as_asked(inner.func, name, values[name])), None)
            if name in mine and name in values and not _same(kept, _kept(mine)[name])
            else kept
            for name, kept in given.items()
        }
        if _all_same(outer, outer, mine, defaults):
            return True
        # A function with a model as its one argument: the framework lists its fields.
        if len(mine) != 1 or len(values) != len(given) or set(mine) & set(given):
            return False
        whole = _text(values)
        return whole is not None and whole == _text(next(iter(mine.values())))

    return passed


def _of_a_framework(value: Any) -> bool:
    return any((cls.__module__ or "").split(".")[0] in _FRAMEWORKS for cls in type(value).__mro__)


def _as_asked(func: Any, name: str, value: Any) -> Any:
    """``value`` as pydantic reads it for the parameter ``name`` of ``func``."""
    try:
        from pydantic import TypeAdapter

        return TypeAdapter(get_type_hints(func, include_extras=True)[name]).validate_python(value)
    except Exception:  # noqa: BLE001 - no pydantic, no annotation, or it does not fit
        return value
