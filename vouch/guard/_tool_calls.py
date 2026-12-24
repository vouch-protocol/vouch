"""
Reading an OpenAI tool call: its function name and its arguments, shared by
the signing side (:mod:`vouch.integrations.openai`) and the checking side
(:mod:`vouch.guard.openai`).
"""

from __future__ import annotations

import json
from typing import Any, Tuple


def _extract(tool_call: Any) -> Tuple[str, Any]:
    """Pull (name, arguments) from an OpenAI tool call object or dict.

    Raises:
      ValueError: there is no function, or it has no name.
      UnreadableArgumentsError: the arguments cannot be read one way.
    """
    name, raw_args = _parts(tool_call)
    return name, _parse_args(raw_args)


def _parts(tool_call: Any) -> Tuple[str, Any]:
    """The function's name, and its arguments as the model wrote them."""
    fn = getattr(tool_call, "function", None)
    if fn is None and isinstance(tool_call, dict):
        fn = tool_call.get("function", tool_call)
    if fn is None:
        raise ValueError("tool_call has no function payload")

    if isinstance(fn, dict):
        name = fn.get("name")
        raw_args = fn.get("arguments")
    else:
        name = getattr(fn, "name", None)
        raw_args = getattr(fn, "arguments", None)

    if not name:
        raise ValueError("tool_call is missing a function name")
    return name, raw_args


class UnreadableArgumentsError(ValueError):
    """A tool call's arguments cannot be read one way: they name one thing
    twice, they are text that is not JSON, or they nest too deeply. The
    message says which, and ``problem`` says it in a few fixed words."""

    def __init__(self, message: str, problem: str = "arguments cannot be read") -> None:
        super().__init__(message)
        self.problem = problem


#: How deeply a tool call's arguments may nest lists and objects: the limit of
#: every other JSON text the library reads.
MAX_ARGUMENT_NESTING = 64
_TOO_DEEP = f"the tool call's arguments are nested more than {MAX_ARGUMENT_NESTING} levels deep"


def _parse_args(raw: Any) -> Any:
    """OpenAI passes tool arguments as a JSON string; normalize to a value.

    Blank text, and a value that is neither text nor JSON, stays as it was
    written, under ``_raw``.

    Raises:
      UnreadableArgumentsError: the text names an argument, or a member
        inside one, twice, the arguments are nested too deeply, or the text
        is not JSON.
    """
    if raw is None:
        return {}
    if isinstance(raw, (dict, list)):
        if _nested_too_deep(raw, MAX_ARGUMENT_NESTING):
            raise _too_deep()
        return _json_safe(raw)
    if isinstance(raw, str):
        from vouch.keys import _json_too_deep, _RepeatedMember, _unique_members

        # Counted in the text, before it is parsed, so the answer does not
        # depend on how much room the reader has left.
        if _json_too_deep(raw, MAX_ARGUMENT_NESTING):
            raise _too_deep()
        try:
            return json.loads(raw, object_pairs_hook=_unique_members)
        except _RepeatedMember as exc:
            name = repr(exc.args[0])[:80]
            raise UnreadableArgumentsError(
                f"the tool call's arguments name {name} twice", "an argument is named twice"
            ) from None
        except (ValueError, TypeError):
            if raw.strip():
                raise UnreadableArgumentsError(
                    "the tool call's arguments are not JSON", "arguments are not JSON"
                ) from None
            return {"_raw": raw}
    return {"_raw": str(raw)}


def _too_deep() -> UnreadableArgumentsError:
    return UnreadableArgumentsError(_TOO_DEEP, "arguments are nested too deeply")


def _nested_too_deep(value: Any, limit: int) -> bool:
    """Whether a parsed value nests lists and objects more than ``limit``
    deep. It goes level by level, so it needs no room of its own, and it ends
    on a value that holds itself."""
    level = [value]
    for _ in range(limit + 1):
        held = {id(item): item for item in level if isinstance(item, (dict, list, tuple))}
        if not held:
            return False
        level = [
            inner
            for item in held.values()
            for inner in (item.values() if isinstance(item, dict) else item)
        ]
    return True


def _json_safe(value: Any) -> Any:
    """Return value unchanged if JSON-serializable, else a stringified form."""
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        if isinstance(value, dict):
            return {k: str(v) for k, v in value.items()}
        return str(value)
