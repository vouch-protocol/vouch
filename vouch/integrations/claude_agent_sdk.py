"""
Vouch Protocol for the Claude Agent SDK (``claude-agent-sdk``).

Every tool call a Claude Agent SDK agent makes can be signed as a Vouch
Credential, with the agent's identity, before the tool runs. Two ways in:

- :func:`sign_tools` signs your own tools: the ``SdkMcpTool`` objects the
  SDK's ``@tool`` decorator makes, before you hand them to
  ``create_sdk_mcp_server``. Each call to the in-process MCP server is signed
  under the tool's name with the arguments Claude sent.
- :func:`signing_hook` is a ``PreToolUse`` hook callback. Put it in
  ``ClaudeAgentOptions(hooks={"PreToolUse": [HookMatcher(hooks=[...])]})`` and
  every tool call is signed before it runs: the built-in tools (``Bash``,
  ``Edit``, ...), external MCP servers' tools, and your own. Claude Code names
  an MCP tool ``mcp__<server>__<tool>``, and that is the signed action unless
  you pass ``action=``.

Use one or the other for a tool, so each call is signed once.

Under a grant (``parent_credential=``) every call is signed as a link of the grant's
chain. A call outside the grant, over its ``maxSpend``, under an expired
grant, with no identity to sign it, or whose ``on_signed`` callback fails
does not run: a signed tool answers Claude with the refusal as an error
result, and the hook denies the call with the refusal as its reason. Claude
sees why either way and the run goes on. Pass ``on_refused="raise"`` to make
a signed tool raise :class:`SigningRefusedError` instead.

The hook never raises. The SDK treats a hook that fails as one that made no
decision, and the tool would then run, so every failure inside the hook is a
deny. Register it with ``HookMatcher(hooks=[...], on_failure="block")`` too,
so a hook that cannot run at all (a timeout, a crash) also stops the tool.

Example::

    from claude_agent_sdk import ClaudeAgentOptions, create_sdk_mcp_server, tool
    from vouch.integrations.claude_agent_sdk import sign_tools

    @tool("read_day", "Read one day of a calendar", {"user": str, "day": str})
    async def read_day(args):
        return {"content": [{"type": "text", "text": "free"}]}

    calendar = create_sdk_mcp_server("calendar", tools=sign_tools([read_day], target="calendar"))
    options = ClaudeAgentOptions(mcp_servers={"calendar": calendar})

This module imports ``claude_agent_sdk`` only to check a tool's type, so the
core package carries no extra dependency; install
``vouch-protocol[claude-agent-sdk]``.
"""

from __future__ import annotations

import dataclasses
import functools
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence

from vouch._wrapped import Original, settings_of, signed_copy
from vouch.autosign import AmountField, IntentField, OnSigned, mark_signed, to_wrap
from vouch.guard._resource import what_it_takes
from vouch.integrations._toolsign import (
    ActionField,
    CallSigner,
    SigningRefusedError,
    refusal_text,
)
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.guard import Guard

__all__ = [
    "sign_tools",
    "signing_hook",
    "mcp_server_action",
    "SigningRefusedError",
    "refusal_text",
]

_FRAMEWORK = "claude-agent-sdk"


def _signing(**options: Any) -> CallSigner:
    return CallSigner(_FRAMEWORK, **options)


def _is_sdk_tool(obj: Any) -> bool:
    return (
        dataclasses.is_dataclass(obj)
        and type(obj).__name__ == "SdkMcpTool"
        and callable(getattr(obj, "handler", None))
        and isinstance(getattr(obj, "name", None), str)
    )


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    action: Optional[ActionField] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    amount: Optional[AmountField] = None,
    valid_seconds: Optional[int] = None,
    on_signed: Optional[OnSigned] = None,
    on_refused: str = "answer",
    post_quantum: Optional[bool] = None,
    guard: Optional[Guard] = None,
) -> List[Any]:
    """Sign the tools you pass to ``create_sdk_mcp_server``.

    Each ``SdkMcpTool`` (made with ``@tool``) is copied with a handler that
    signs the call before the tool's own handler runs. The tool you passed is
    signed too, for the first agent; signed for a second agent, it refuses to
    run. A refused call answers Claude with
    ``{"content": [{"type": "text", "text": <refusal>}], "is_error": True}``.
    Anything else raises ``TypeError``, so a tool is never passed through
    unsigned.

    The options are those of :class:`vouch.integrations._toolsign.CallSigner`:
    each call carries both proofs, Ed25519 and ML-DSA (a helper's calls under
    its job card, the Ed25519 proof alone), and ``post_quantum=False`` signs with the Ed25519 key
    alone.

    Raises:
        TypeError: an entry is not an ``SdkMcpTool``.
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
    signing = _signing(
        signer=signer,
        parent_credential=parent_credential,
        action=action,
        target=target,
        resource=resource,
        amount=amount,
        valid_seconds=valid_seconds,
        on_signed=on_signed,
        on_refused=on_refused,
        post_quantum=post_quantum,
        guard=guard,
    )
    out: List[Any] = []
    for t in tools:
        if not _is_sdk_tool(t):
            raise TypeError(
                f"vouch sign_tools() cannot sign a {type(t).__name__}: pass the tools made "
                "with claude_agent_sdk.tool, and sign other tools with signing_hook"
            )
        sign = functools.partial(_sign_tool, signing=signing)
        out.append(signed_copy(t, lambda tool: [tool.handler], signing.given_settings, sign))
    return out


def _sign_tool(tool: Any, original: Optional[Original], options: bool, signing: CallSigner) -> None:
    """Sign an ``SdkMcpTool`` where it is."""
    marked = settings_of(tool.handler).get("original") is not None
    handler = to_wrap(tool.handler, marked or signing.given_settings)
    if handler is not None:
        signing = signing.for_original(original).over(tool.handler)
        takes = what_it_takes(_json_schema(tool.input_schema))
        tool.handler = _signed_handler(tool.name, handler, signing, takes)


def _json_schema(given: Any) -> Any:
    """What ``@tool`` was given as the tool's arguments, as a JSON Schema: it
    takes one, a dict of names and types, or a ``TypedDict``."""
    if hasattr(given, "__total__"):
        given = given.__annotations__
    if not isinstance(given, dict) or (
        isinstance(given.get("type"), str) and "properties" in given
    ):
        return given
    return {"properties": given}


def _signed_handler(
    name: str, handler: Callable[[Any], Any], signing: CallSigner, takes: Dict[str, Any]
) -> Callable[[Any], Any]:
    async def signed_handler(args: Any) -> Dict[str, Any]:
        try:
            check = await signing.acheck(name, lambda: args, takes)
        except SigningRefusedError as e:
            # The tool does not run: Claude gets the refusal as an error result.
            text = signing.refused(e)
            return {"content": [{"type": "text", "text": text}], "is_error": True}
        with check.counted():
            return await handler(args)

    mark_signed(signed_handler, handler, settings=signing.settings(name))
    return signed_handler


def signing_hook(
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    action: Optional[ActionField] = None,
    target: Optional[IntentField] = None,
    resource: Optional[IntentField] = None,
    amount: Optional[AmountField] = None,
    valid_seconds: Optional[int] = None,
    on_signed: Optional[OnSigned] = None,
    on_refused: str = "answer",
    post_quantum: Optional[bool] = None,
    guard: Optional[Guard] = None,
) -> Callable[..., Any]:
    """A ``PreToolUse`` hook callback that signs every tool call.

    Example::

        from claude_agent_sdk import ClaudeAgentOptions, HookMatcher
        from vouch.integrations.claude_agent_sdk import signing_hook

        options = ClaudeAgentOptions(
            hooks={
                "PreToolUse": [
                    HookMatcher(hooks=[signing_hook(parent_credential=grant)], on_failure="block")
                ]
            },
        )

    It takes the options of :func:`sign_tools`. A signed call gets no
    decision from the hook, so your other hooks and permission settings
    still decide whether it runs. A call that cannot be signed is denied:
    the hook returns ``permissionDecision: "deny"`` with the refusal as the
    reason, which Claude sees.

    The hook never raises, whatever ``on_refused`` says: anything that goes
    wrong while signing (a refusal, a failing ``on_signed``, a hook input with
    no tool name or an input that is not an object) is a deny. A hook that raised would count as no decision, and the
    tool would run unsigned. ``on_failure="block"`` on the ``HookMatcher``
    covers a hook that cannot run at all.

    The hook signs the input as Claude sent it. Another ``PreToolUse`` hook
    that returns ``updatedInput`` would change what runs after it was signed,
    so put this hook last, and use :func:`sign_tools` for tools whose input
    another hook may rewrite: a signed tool signs what it actually receives.

    With a grant, map tool names to actions with :func:`mcp_server_action`
    rather than by cutting the server off the name: ``read_day`` on a server
    you did not mean must not pass as the ``read_day`` the grant allows.

    Raises:
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
    signing = _signing(
        signer=signer,
        parent_credential=parent_credential,
        action=action,
        target=target,
        resource=resource,
        amount=amount,
        valid_seconds=valid_seconds,
        on_signed=on_signed,
        on_refused=on_refused,
        post_quantum=post_quantum,
        guard=guard,
    )

    async def vouch_signing(input_data: Any, tool_use_id: Any, context: Any) -> Dict[str, Any]:
        if isinstance(input_data, dict) and input_data.get("hook_event_name") not in (
            None,
            "PreToolUse",
        ):
            return {}
        try:
            if not isinstance(input_data, dict):
                raise SigningRefusedError("the tool was not run: the hook input is not an object")
            tool_name = input_data.get("tool_name")
            if not isinstance(tool_name, str) or not tool_name:
                raise SigningRefusedError("the tool was not run: the hook input names no tool")
            tool_input = input_data.get("tool_input", {})
            if not isinstance(tool_input, dict):
                raise SigningRefusedError(
                    f"{tool_name} was not run: its input is not an object, so it cannot be signed"
                )
            # Claude Code holds a call of its own tools to their arguments. What
            # another server's tool takes is not known here.
            theirs = what_it_takes(None) if tool_name.startswith("mcp__") else {}
            await signing.acheck(tool_name, lambda: tool_input, theirs)
        except Exception as e:  # noqa: BLE001 - a hook that raises lets the tool run
            refusal = (
                e
                if isinstance(e, SigningRefusedError)
                else SigningRefusedError(f"the tool was not run: signing failed ({e})")
            )
            return _deny(refusal_text(refusal))
        return {}

    return vouch_signing


def mcp_server_action(*servers: str) -> Callable[[str], str]:
    """An ``action=`` function for :func:`signing_hook` that names a tool on
    one of ``servers`` by its own name.

    Claude Code names an MCP tool ``mcp__<server>__<tool>``. A tool on a named
    server is signed as ``<tool>``; any other tool, on any other server or
    built in, is signed under its full name. So a grant for ``read_day``
    covers ``mcp__calendar__read_day`` with ``mcp_server_action("calendar")``,
    and never ``mcp__other__read_day``.

    Raises:
        ValueError: no server is named, or a name is empty or holds ``__``.
    """
    if not servers:
        raise ValueError("mcp_server_action needs at least one server name")
    for server in servers:
        if not isinstance(server, str) or not server or "__" in server:
            raise ValueError(f"mcp_server_action: {server!r} is not an MCP server name")
    prefixes = tuple(f"mcp__{server}__" for server in servers)

    def action(tool_name: str) -> str:
        for prefix in prefixes:
            if tool_name.startswith(prefix) and len(tool_name) > len(prefix):
                return tool_name[len(prefix) :]
        return tool_name

    return action


def _deny(reason: str) -> Dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
