"""OpenAI adapter: check the credential for one model-requested tool call.

::

    decision = check_tool_call(guard, tool_call, credential)
    if decision.allowed:
        result = dispatch(tool_call)

``tool_call`` is the OpenAI SDK's tool call object or the equivalent dict.
The call binds to the function name and the JCS of the parsed arguments
(``resource=`` maps them to another string), with the policy's target. The
sending side signs the same way: ``vouch.integrations.openai.sign_tool_call``.
A call whose arguments name one thing twice is refused, because two readers may
take different values from it. So is one whose arguments nest lists and objects
more than 64 levels deep.
"""

from __future__ import annotations

from typing import Any, Optional

from vouch._template import NAMES_NO_ARGUMENT, Resource, check_resource, names_no_argument
from vouch.guard._engine import Call, Decision, Guard
from vouch.guard._resource import (
    Amount,
    args_digest,
    call_resource,
    call_spend,
    check_amount_setting,
    resource_problem,
)

__all__ = ["check_tool_call"]


def check_tool_call(
    guard: Guard,
    tool_call: Any,
    credential: Any,
    *,
    resource: Optional[Resource] = None,
    amount: Optional[Amount] = None,
) -> Decision:
    """Decide whether ``credential`` authorises ``tool_call``.

    ``resource`` (a template such as ``"reports/{path}"``, or a function of the
    arguments) says what the call acts on, so that a grant for ``reports``
    covers it. ``amount`` names the argument that holds what the call spends,
    so that a spending cap (``maxSpend``) in the grant holds for it. The model
    may leave an argument out: one that either of them names and the call does
    not pass refuses the call. A template names at least one argument: a call
    with arguments is refused under a template that names none, because one
    credential would stand for calls with any arguments.
    """
    from vouch.guard._tool_calls import UnreadableArgumentsError, _parse_args, _parts

    if not isinstance(guard, Guard):
        raise TypeError("check_tool_call takes a vouch.guard.Guard")
    problem = "arguments are not an object"
    try:
        name, raw = _parts(tool_call)
    except ValueError:
        name, raw = "", []
    try:
        arguments = _parse_args(raw)
    except UnreadableArgumentsError as exc:
        arguments, problem = None, exc.problem
    check_resource(resource, None, name)
    check_amount_setting(amount, None, name)
    if not isinstance(arguments, dict):
        call = Call(name or "-", "", transport="openai", resource_error=problem)
        return guard.check(credential, call)
    try:
        value, error = call_resource(arguments, resource), None
    except Exception as exc:  # noqa: BLE001 - refused as not canonical
        value, error = "", resource_problem(exc)
    if names_no_argument(resource, arguments):
        # One credential must not cover calls with any arguments.
        value, error = "", f"TemplateError: {NAMES_NO_ARGUMENT}"
    digest = args_digest(arguments)
    call = Call(
        name,
        value,
        transport="openai",
        log_args=digest,
        resource_error=error,
        arguments=arguments,
        amount=call_spend(arguments, amount),
    )
    return guard.check(credential, call)
