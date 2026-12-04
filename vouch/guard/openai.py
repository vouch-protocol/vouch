"""OpenAI adapter: check the credential for one model-requested tool call.

::

    decision = check_tool_call(guard, tool_call, credential)
    if decision.allowed:
        result = dispatch(tool_call)

``tool_call`` is the OpenAI SDK's tool call object or the equivalent dict.
The call binds to the function name and the JCS of the parsed arguments
(``resource=`` maps them to another string), with the policy's target. The
sending side signs the same way: ``vouch.integrations.openai.sign_tool_call``.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from vouch.guard._engine import Call, Decision, Guard
from vouch.guard._resource import args_digest, call_resource

__all__ = ["check_tool_call"]


def check_tool_call(
    guard: Guard,
    tool_call: Any,
    credential: Any,
    *,
    resource: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Decision:
    """Decide whether ``credential`` authorises ``tool_call``."""
    from vouch.guard._tool_calls import _extract

    if not isinstance(guard, Guard):
        raise TypeError("check_tool_call takes a vouch.guard.Guard")
    try:
        name, arguments = _extract(tool_call)
    except ValueError:
        name, arguments = "", None
    if not isinstance(arguments, dict):
        call = Call(
            name or "-", "", transport="openai", resource_error="arguments are not an object"
        )
        return guard.check(credential, call)
    try:
        value, error = call_resource(arguments, resource), None
    except Exception as exc:  # noqa: BLE001 - refused as not canonical
        value, error = "", type(exc).__name__
    call = Call(
        name, value, transport="openai", log_resource=args_digest(arguments), resource_error=error
    )
    return guard.check(credential, call)
