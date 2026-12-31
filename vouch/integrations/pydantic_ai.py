"""
Vouch Protocol for Pydantic AI (``pydantic-ai``).

Pydantic AI runs every tool through a toolset. This module wraps a toolset so
each tool call is signed as a Vouch Credential, with the agent's identity,
before the tool runs:

- :func:`sign_tools` takes your tool functions (or ``Tool`` objects) and
  returns a signed toolset for ``Agent(toolsets=[...])``.
- :func:`sign_toolset` wraps any toolset you already have: a
  ``FunctionToolset``, or an MCP server (``MCPServerStdio``,
  ``MCPServerStreamableHTTP``), so the calls the agent makes to an MCP
  server's tools are signed too.

Under a grant (``parent_credential=``) every call is signed as a link of the grant's
chain. A call outside the grant, over its ``maxSpend``, under an expired
grant, or with no identity to sign it does not run: the model gets the
refusal as the tool's answer and the run goes on. Pass
``on_refused="raise"`` to raise :class:`SigningRefusedError` instead.

A function you signed yourself with ``@signed``, passed with no settings of
its own, is left as it is: it signs, or refuses, each call itself, and its
refusal stops the run with :class:`SigningRefusedError`.

Example::

    from pydantic_ai import Agent
    from vouch.integrations.pydantic_ai import sign_tools

    def read_day(user: str, day: str) -> str:
        '''Read one day of a calendar.'''
        ...

    agent = Agent("openai:gpt-5", toolsets=[sign_tools([read_day], target="calendar")])

Tools registered with ``@agent.tool`` go to the agent's own toolset, which
this module does not wrap: pass them through :func:`sign_tools` instead.

Install with ``pip install "vouch-protocol[pydantic-ai]"``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Dict, Optional, Sequence

from pydantic_ai.toolsets import AbstractToolset, FunctionToolset, WrapperToolset

from vouch._wrapped import function_is_signed, handing_over
from vouch.autosign import AmountField, IntentField, OnSigned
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

__all__ = ["sign_tools", "sign_toolset", "VouchToolset", "SigningRefusedError", "refusal_text"]

_FRAMEWORK = "pydantic-ai"


@dataclass
class VouchToolset(WrapperToolset[Any]):
    """A toolset whose every call is signed before the wrapped toolset runs it.

    Make one with :func:`sign_toolset` or :func:`sign_tools`.
    """

    signing: CallSigner

    async def call_tool(self, name: str, tool_args: dict, ctx: Any, tool: Any) -> Any:
        function = _function_of(tool)
        try:
            try:
                signed_already = function_is_signed(function, self.signing.given_settings)
            except ValueError as e:  # a signed function added to the toolset later
                raise SigningRefusedError(f"{name} was not run: {e}") from e
            check = None
            if not signed_already:
                inside = _signed_inside(self.wrapped, tool)
                signing = self.signing.over(function, around=True).beside(
                    inside and inside.signing.guard
                )
                check = await signing.acheck(name, lambda: tool_args, _takes(tool))
        except SigningRefusedError as e:
            # The tool does not run. The refusal is the tool's answer, so the
            # model sees why and the run goes on.
            return self.signing.refused(e)
        if check is None:
            return await self.wrapped.call_tool(name, tool_args, ctx, tool)
        with check.counted(), handing_over(function, check.credential, check.now()):
            return await self.wrapped.call_tool(name, tool_args, ctx, tool)


def _function_of(tool: Any) -> Any:
    """The function a toolset's tool runs, or None when it is not made from
    one (or this Pydantic AI release keeps it elsewhere)."""
    tool = getattr(tool, "source_tool", tool)  # a combined toolset's tool
    return getattr(getattr(getattr(tool, "call_func", None), "__self__", None), "function", None)


def _signed_inside(toolset: Any, tool: Any) -> Optional[VouchToolset]:
    """The signed toolset inside ``toolset`` that ``tool`` comes from, if any."""
    while toolset is not None and not isinstance(toolset, VouchToolset):
        source = getattr(tool, "source_toolset", None)  # a combined toolset's tool
        if source is not None and not hasattr(toolset, "wrapped"):
            toolset, tool = source, getattr(tool, "source_tool", None)
        else:
            toolset = getattr(toolset, "wrapped", None)
    return toolset


def _takes(tool: Any) -> Dict[str, Any]:
    """What a toolset's tool takes, from the JSON Schema the model is shown."""
    takes = what_it_takes(getattr(tool.tool_def, "parameters_json_schema", None))
    made_from = getattr(getattr(tool, "source_tool", tool), "call_func", None)
    whole = getattr(getattr(made_from, "__self__", None), "single_arg_name", None)
    # A function with one model as its argument: the schema is that model's.
    return takes if whole is None else {**takes, "takes": [*takes["takes"], whole]}


def sign_toolset(
    toolset: AbstractToolset[Any],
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
) -> VouchToolset:
    """Wrap a toolset so each call to one of its tools is signed first.

    Each call is signed under the tool's name with the arguments Pydantic AI
    validated. The options are those of
    :class:`vouch.integrations._toolsign.CallSigner`: ``target`` and
    ``resource`` take a string, a ``{name}`` template or a function of the
    arguments; ``amount`` names the argument that holds what a call spends.

    Raises:
        TypeError: ``toolset`` is not a Pydantic AI toolset.
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
    if not isinstance(toolset, AbstractToolset):
        raise TypeError(
            f"vouch sign_toolset() takes a Pydantic AI toolset, not a {type(toolset).__name__}: "
            "use sign_tools() for a list of functions"
        )
    signing = CallSigner(
        _FRAMEWORK,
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
    if isinstance(toolset, VouchToolset):  # signed already: each call is signed once
        if not signing.has_options:
            return toolset
        signing, toolset = signing.over(toolset.signing), toolset.wrapped
    held = getattr(toolset, "tools", None)
    for tool in held.values() if isinstance(held, dict) else ():
        function_is_signed(getattr(tool, "function", None), signing.given_settings)
    return VouchToolset(wrapped=toolset, signing=signing)


def sign_tools(tools: Sequence[Any], **options: Any) -> VouchToolset:
    """Sign a list of tool functions (or ``Tool`` objects).

    Returns one toolset for ``Agent(toolsets=[...])``, holding the tools in a
    ``FunctionToolset``. Takes the options of :func:`sign_toolset`.

    Example::

        agent = Agent(model, toolsets=[sign_tools([read_day], parent_credential=grant,
                                                  resource="calendar:{user}/{day}")])
    """
    return sign_toolset(FunctionToolset(list(tools)), **options)
