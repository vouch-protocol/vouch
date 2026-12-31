"""
Vouch Protocol LangGraph Integration.

LangGraph builds agent workflows as graphs. The tool calls inside a graph run
through the same LangChain tool objects, so tool-level signing is shared with
the LangChain integration: wrap the tools you hand to a ToolNode or to
``langchain.agents.create_agent`` and every tool call is signed before it runs,
sync and async alike. MCP tools loaded with langchain-mcp-adapters send their
credential in the MCP request's ``_meta`` (see :class:`SignEachCall`).

On top of that, :func:`sign_node` wraps a graph node (a ``state -> state``
callable, sync or ``async def``) so each node step issues its own Vouch
Credential, giving a signed trail across the whole graph rather than only at
the leaf tools.

LangGraph runs tools and nodes in contexts of its own, so
:func:`vouch.current_credential` read after the graph step does not see the
credential. Pass ``on_signed=`` to receive each one. (A protected tool called
directly with ``tool.invoke(...)`` does publish its credential there.)

A call that cannot be signed (no identity, or a call outside the grant
passed as ``parent_credential=``) does not run: it raises :class:`SigningRefusedError`,
importable from here.
"""

from __future__ import annotations

import functools
from typing import Any, Callable, Dict, List, Optional, Sequence

from vouch import Signer
from vouch._person import offer_identity_soon
from vouch._operator_grant import NO_GRANT
from vouch.autosign import (
    OnSigned,
    SigningRefusedError,
    _sign_under,
    cannot_sign,
    find_signer,
    is_async_callable,
    mark_signed,
    plain_on_signed,
    tell_signed,
)
from vouch.integrations.langchain import SignEachCall
from vouch.integrations.langchain import sign_tools as _protect_tools
from vouch.signer import ParentCredential

__all__ = ["sign_tools", "sign_node", "SignEachCall", "SigningRefusedError"]


def sign_tools(
    tools: Sequence[Any],
    *,
    signer: Optional[Signer] = None,
    parent_credential: Optional[ParentCredential] = None,
    **signed_kwargs: Any,
) -> List[Any]:
    """Sign-wrap the tools handed to a ToolNode or ``create_agent``.

    LangGraph tools are LangChain tools (or plain callables), so this delegates
    to the LangChain integration. Every tool call is signed before it runs,
    under the tool's name. Takes ``parent_credential``, ``target``, ``resource``,
    ``on_signed`` and ``valid_seconds`` like :func:`vouch.autosign.signed`.

    Example::

        from langchain.agents import create_agent
        from vouch.integrations.langgraph import sign_tools

        agent = create_agent(model, tools=sign_tools([search, send_email]))
    """
    return _protect_tools(
        tools, signer=signer, parent_credential=parent_credential, **signed_kwargs
    )


def sign_node(
    fn: Optional[Callable[..., Any]] = None,
    *,
    signer: Optional[Signer] = None,
    action: Optional[str] = None,
    on_signed: Optional[OnSigned] = None,
) -> Callable[..., Any]:
    """Wrap a LangGraph node so each execution issues a Vouch Credential.

    Use as a decorator on a node callable (``state -> state``). An ``async
    def`` node stays async. The credential records the node running, under the
    node's function name unless ``action`` is given, and is passed to
    ``on_signed`` when given. A step that cannot be signed (no identity, or
    a signer that fails) does not run: ``SigningRefusedError`` is raised.

    Example::

        @sign_node
        def plan(state): ...

        @sign_node(action="charge_card")
        async def bill(state): ...
    """

    plain_on_signed(on_signed)

    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        node_action = action or getattr(func, "__name__", "node")

        def sign(by: Optional[Signer]) -> Optional[Dict[str, Any]]:
            return _sign_under(
                NO_GRANT,  # a record that the node ran, which no grant is about
                node_action,
                target="langgraph:node",
                resource="langgraph:node",
                signer=by,
            )

        def sign_step() -> None:
            found, _ = find_signer(node_action, signer, under=NO_GRANT)
            if found is None:  # a person let calls that cannot be signed run unsigned
                return
            try:
                credential = sign(found)
            except Exception as e:  # noqa: BLE001 - a signer that fails refuses the step
                cannot_sign(node_action, f"it cannot be signed ({e})", None, e)
                return
            if credential is not None and on_signed is not None:
                tell_signed(on_signed, credential, node_action)

        if is_async_callable(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                await offer_identity_soon(node_action, signer, None)
                sign_step()
                return await func(*args, **kwargs)

            wrapper: Callable[..., Any] = async_wrapper
        else:

            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                sign_step()
                return func(*args, **kwargs)

            wrapper = sync_wrapper

        settings = {
            "action": node_action,
            "signer": signer,
            "on_signed": on_signed,
            "default_target": lambda _: "langgraph:node",
            "default_resource": lambda _: "langgraph:node",
        }
        mark_signed(wrapper, func, settings=settings)
        return wrapper

    if fn is not None:
        return decorate(fn)
    return decorate
