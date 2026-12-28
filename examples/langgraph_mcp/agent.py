"""The LangGraph agent: a model node and a tool node, the usual loop.

Nothing in the graph knows about Vouch Protocol. The signing happens where
the tools are loaded (see ``load_signed_tools``), so any LangGraph agent that
uses MCP tools can add it the same way.
"""

from __future__ import annotations

from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, SystemMessage
from langchain_mcp_adapters.tools import load_mcp_tools
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition
from mcp import ClientSession

from agent_signing import SignEachCall
from vouch import Signer

INSTRUCTIONS = (
    "You are a calendar AI assistant. Use the calendar tools to answer. "
    "If a tool call is refused, say so plainly, with the reason it gave."
)


async def load_signed_tools(
    session: ClientSession, signer: Signer, grant: Dict[str, Any]
) -> Tuple[List[Any], SignEachCall]:
    """Load the server's tools so that every call is signed under ``grant``."""
    signing = SignEachCall(session, signer=signer, grant=grant)
    tools = await load_mcp_tools(session, tool_interceptors=[signing])
    return tools, signing


def build_agent(model: Any, tools: Sequence[Any]) -> Any:
    """A model node and a tool node, looping until the model stops calling tools."""
    bound = model.bind_tools(tools)

    async def call_model(state: MessagesState) -> Dict[str, Any]:
        reply = await bound.ainvoke([SystemMessage(INSTRUCTIONS), *state["messages"]])
        return {"messages": [reply]}

    graph = StateGraph(MessagesState)
    graph.add_node("model", call_model)
    graph.add_node("tools", ToolNode(tools))
    graph.add_edge(START, "model")
    graph.add_conditional_edges("model", tools_condition)
    graph.add_edge("tools", "model")
    return graph.compile()


class ScriptedModel(GenericFakeChatModel):
    """A stand-in for a real model: it replies with a fixed list of messages,
    so the demo runs with no API key and does the same thing every time."""

    def bind_tools(self, tools: Any, **kwargs: Any) -> "ScriptedModel":
        return self


def _calls(name: str, call_id: str, **args: str) -> AIMessage:
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": call_id}])


def scripted_replies() -> Iterator[AIMessage]:
    """What the stand-in model says, turn by turn, across both questions."""
    return iter(
        [
            # First question: read the work calendar, add a lunch, read personal.
            _calls("read_events", "call_1", calendar="work"),
            _calls("add_event", "call_2", calendar="work", title="Team lunch Thu 12:30"),
            _calls("read_events", "call_3", calendar="personal"),
            AIMessage(
                content=(
                    "Here is your work calendar. I could not add the team lunch or read "
                    "your personal calendar: the calendar server refused both, because "
                    "my grant covers reading the work calendar only."
                )
            ),
            # Second question, after the company revoked the grant.
            _calls("read_events", "call_5", calendar="work"),
            AIMessage(
                content=(
                    "The calendar server refused: my grant has been revoked, so I can no "
                    "longer read your work calendar."
                )
            ),
        ]
    )


def make_model(spec: Optional[str]) -> Any:
    """The scripted stand-in when ``spec`` is None, else a real chat model.

    ``spec`` is ``provider:model``, for example ``openai:gpt-4o-mini`` or
    ``anthropic:<model name>``. The provider's package and API key are needed:
    ``pip install langchain-openai`` with OPENAI_API_KEY set, or
    ``pip install langchain-anthropic`` with ANTHROPIC_API_KEY set.
    """
    if spec is None:
        return ScriptedModel(messages=scripted_replies())
    provider, _, name = spec.partition(":")
    if not name:
        raise SystemExit("--model takes provider:model, for example openai:gpt-4o-mini")
    try:
        from langchain.chat_models import init_chat_model  # type: ignore[import-not-found]
    except ImportError:
        pass
    else:
        return init_chat_model(spec)
    if provider == "openai":
        package, attr = "langchain_openai", "ChatOpenAI"
    elif provider == "anthropic":
        package, attr = "langchain_anthropic", "ChatAnthropic"
    else:
        raise SystemExit(f"unknown provider {provider!r}: use openai or anthropic")
    try:
        module = __import__(package)
    except ImportError:
        raise SystemExit(f"--model {spec} needs: pip install {package.replace('_', '-')}")
    return getattr(module, attr)(model=name)
