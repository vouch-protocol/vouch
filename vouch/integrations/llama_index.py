"""
Vouch Protocol for LlamaIndex agents and tools (``llama-index-core``).

:func:`sign_tools` signs the tools you hand to a LlamaIndex agent
(``FunctionAgent``, ``ReActAgent``, ``AgentWorkflow``): every tool call is
signed as a Vouch Credential, with the agent's identity, before the tool
runs. It takes ``FunctionTool`` objects, any other LlamaIndex tool (a
``QueryEngineTool``, the tools ``McpToolSpec`` loads from an MCP server), or
plain functions.

Under a grant (``parent_credential=``) every call is signed as a link of the grant's
chain. A call outside the grant, over its ``maxSpend``, under an expired
grant, or with no identity to sign it does not run: the model gets the
refusal as the tool's output and the run goes on. Pass
``on_refused="raise"`` to raise :class:`SigningRefusedError` instead.

A function you signed yourself with ``@signed``, passed with no settings of
its own, is left as it is: it signs, or refuses, each call itself, and the
agent gives the model its refusal as an error result.

Example::

    from llama_index.core.agent.workflow import FunctionAgent
    from vouch.integrations.llama_index import sign_tools

    def read_day(user: str, day: str) -> str:
        '''Read one day of a calendar.'''
        ...

    agent = FunctionAgent(tools=sign_tools([read_day], target="calendar"), llm=llm)

Install with ``pip install "vouch-protocol[llama-index]"``.
"""

from __future__ import annotations

import functools
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence

from llama_index.core.tools import FunctionTool, ToolOutput
from llama_index.core.tools.function_tool import async_to_sync, sync_to_async
from llama_index.core.tools.types import AsyncBaseTool, BaseTool, ToolMetadata

from vouch._wrapped import Original, is_signed, signed_copy
from vouch.autosign import AmountField, IntentField, OnSigned, Ready, run_signed, to_wrap
from vouch.guard._resource import what_it_takes
from vouch.integrations._toolclass import is_frameworks
from vouch.integrations._toolsign import (
    ActionField,
    CallSigner,
    SigningRefusedError,
    refusal_text,
    wrap_callable,
)
from vouch.signer import ParentCredential, Signer

if TYPE_CHECKING:
    from vouch.guard import Guard

__all__ = ["sign_tools", "SignedTool", "SigningRefusedError", "refusal_text"]

_FRAMEWORK = "llama-index"


def _is_context(value: Any) -> bool:
    """A workflow ``Context``, which LlamaIndex passes to a tool that asks for
    it; it is not one of the model's arguments."""
    return any(
        cls.__name__ == "Context"
        and (cls.__module__ or "").startswith(("llama_index", "workflows"))
        for cls in type(value).__mro__
    )


class SignedTool(AsyncBaseTool):
    """A LlamaIndex tool whose every call is signed before the tool it holds
    runs. :func:`sign_tools` makes one for a tool that is not a
    ``FunctionTool``; the metadata is the held tool's."""

    def __init__(self, tool: BaseTool, signing: CallSigner) -> None:
        self._tool = tool
        self._signing = signing

    @property
    def metadata(self) -> ToolMetadata:
        return self._tool.metadata

    def _arguments(self, args: tuple, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        arguments = {k: v for k, v in kwargs.items() if not _is_context(v)}
        if args:
            arguments["input"] = args[0] if len(args) == 1 else list(args)
        return arguments

    def _takes(self, args: tuple) -> Dict[str, Any]:
        takes = what_it_takes(self.metadata.get_parameters_dict())
        return {**takes, "takes": [*takes["takes"], "input"]} if args else takes

    def _refused(
        self, error: SigningRefusedError, args: tuple, kwargs: Dict[str, Any]
    ) -> ToolOutput:
        text = self._signing.refused(error)
        return ToolOutput(
            tool_name=self.metadata.get_name(),
            content=text,
            raw_input={"args": args, "kwargs": kwargs},
            raw_output=text,
            is_error=True,
        )

    def call(self, *args: Any, **kwargs: Any) -> ToolOutput:
        def prepare() -> Ready:
            check = self._signing.signed(
                self.metadata.get_name(), lambda: self._arguments(args, kwargs)
            )
            check = check._replace(takes=self._takes(args))
            return check, functools.partial(self._tool, *args, **kwargs)

        return run_signed(prepare, lambda e: self._refused(e, args, kwargs))

    async def acall(self, *args: Any, **kwargs: Any) -> ToolOutput:
        try:
            check = await self._signing.acheck(
                self.metadata.get_name(),
                lambda: self._arguments(args, kwargs),
                self._takes(args),
            )
        except SigningRefusedError as e:
            return self._refused(e, args, kwargs)
        tool = self._tool
        with check.counted():
            if isinstance(tool, AsyncBaseTool):
                return await tool.acall(*args, **kwargs)
            return tool(*args, **kwargs)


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
) -> List[BaseTool]:
    """Sign every tool in a list for a LlamaIndex agent.

    A ``FunctionTool`` is copied and its functions (sync and async) are
    signed. The tool you passed is signed too, for the first agent; signed for
    a second agent, it refuses to run. A plain function is made a
    ``FunctionTool`` first. Any other LlamaIndex tool is held by a
    :class:`SignedTool`, and the one you passed still runs unsigned: hand the
    agent only the list that comes back. Each call is signed under the tool's
    name with the arguments the agent passes it. Anything else raises
    ``TypeError``, so a tool is never passed through unsigned.

    The options are those of :class:`vouch.integrations._toolsign.CallSigner`.

    Raises:
        TypeError: an entry is not a tool or a function.
        ValueError: ``on_refused`` is not ``"answer"`` or ``"raise"``.
    """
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
    out: List[BaseTool] = []
    options = signing.has_options
    for t in tools:
        if isinstance(t, SignedTool):
            out.append(SignedTool(t._tool, signing.over(t._signing)) if options else t)
            continue
        if not isinstance(t, BaseTool):
            if callable(t) and not isinstance(t, type):
                t = FunctionTool.from_defaults(fn=t)
            else:
                raise TypeError(
                    f"vouch sign_tools() cannot sign a {type(t).__name__}: pass a LlamaIndex "
                    "tool or a function"
                )
        runs = ("__call__", "call", "acall")
        if isinstance(t, FunctionTool) and all(
            is_frameworks(t, name, "llama_index.core.tools") for name in runs
        ):
            sign = functools.partial(_sign_function_tool, signing=signing)
            out.append(signed_copy(t, _functions, signing.given_settings, sign))
        else:  # it runs in a way of its own, so the whole call is signed
            out.append(SignedTool(t, signing))
    return out


def _functions(tool: FunctionTool) -> List[Any]:
    """The functions of the tool you wrote. LlamaIndex makes the missing one
    of the two from the other, which hides a signed function in it."""
    if _made_by(sync_to_async, tool._async_fn):
        return [tool._fn]
    if _made_by(async_to_sync, tool._fn):
        return [tool._async_fn]
    return [tool._fn, tool._async_fn]


def _sign_function_tool(
    tool: FunctionTool, original: Optional[Original], options: bool, signing: CallSigner
) -> None:
    """Sign a ``FunctionTool`` where it is."""
    signing = signing.for_original(original)
    sync, asynchronous = tool._fn, tool._async_fn
    # Made again from the unsigned function, the other one is signed once too.
    if _made_by(sync_to_async, asynchronous) and is_signed(sync):
        unsigned = to_wrap(sync, signing.given_settings)
        if unsigned is None:
            return
        signing = signing.over(sync)
        sync, asynchronous = unsigned, sync_to_async(unsigned)
    elif _made_by(async_to_sync, sync) and is_signed(asynchronous):
        unsigned = to_wrap(asynchronous, signing.given_settings)
        if unsigned is None:
            return
        signing = signing.over(asynchronous)
        sync, asynchronous = async_to_sync(unsigned), unsigned
    name = tool.metadata.get_name()
    takes = {"is_context": _is_context, "schema": tool.metadata.get_parameters_dict()}
    # The function the tool was made from, which CodeActAgent calls itself.
    real = getattr(tool, "_real_fn", None)
    was_sync, was_async = real is tool._fn, real is tool._async_fn
    tool._fn = wrap_callable(sync, name, signing, **takes)
    tool._async_fn = wrap_callable(asynchronous, name, signing, **takes)
    if real is not None and (was_sync or was_async):
        tool._real_fn = tool._fn if was_sync else tool._async_fn


def _made_by(maker: Callable[[Any], Any], fn: Any) -> bool:
    """True when ``fn`` is what LlamaIndex's ``maker`` returns."""
    return getattr(fn, "__code__", None) is maker(_made_by).__code__
