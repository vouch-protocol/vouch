"""
Reading an OpenAI tool call: its function name and its arguments, shared by
the signing side (:mod:`vouch.integrations.openai`) and the checking side
(:mod:`vouch.guard.openai`).
"""

from __future__ import annotations

import json
from typing import Any, Tuple


def _extract(tool_call: Any) -> Tuple[str, Any]:
    """Pull (name, arguments) from an OpenAI tool call object or dict."""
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
    return name, _parse_args(raw_args)


def _parse_args(raw: Any) -> Any:
    """OpenAI passes tool arguments as a JSON string; normalize to a value."""
    if raw is None:
        return {}
    if isinstance(raw, (dict, list)):
        return _json_safe(raw)
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            return {"_raw": raw}
    return {"_raw": str(raw)}


def _json_safe(value: Any) -> Any:
    """Return value unchanged if JSON-serializable, else a stringified form."""
    try:
        json.dumps(value)
        return value
    except (TypeError, ValueError):
        if isinstance(value, dict):
            return {k: str(v) for k, v in value.items()}
        return str(value)
