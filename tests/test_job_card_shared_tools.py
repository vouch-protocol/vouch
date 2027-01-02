"""One tool object, several agents, and arguments that are not what they seem.

A team often hands the same tool to its lead and to each helper. Each agent
then signs its own calls, under its own grant, whoever was signed first. The
arguments a call signs are the ones the tool runs with: every one of them, and
as they are when the tool starts.
"""

import asyncio
import copy
import functools
import json
import threading
import time
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, NamedTuple, Optional

import pytest

import vouch
from test_job_card_wrappers import (  # noqa: F401
    TARGET,
    Job,
    _own_home,
    _suites,
    _tool,
    _used,
)
from vouch import AgentIdentity, Guard, delegate, sign_intent
from vouch._operator_grant import held_grant
from vouch._wrapped import Original, guards_in
from vouch.autosign import SigningRefusedError, _current_credential, with_earlier
from vouch.delegation.replica import issue_replica_identity
from vouch.guard import Decision
from vouch.integrations._toolsign import CallSigner, wrap_callable
from vouch.policy import Rules
from vouch.guard._engine import _same_store
from vouch.job import MemoryJobStore
from vouch.replay import MemoryReplayStore, RedisReplayStore

pytestmark = pytest.mark.post_quantum_default


@pytest.fixture()
def job() -> Job:
    return Job()


@pytest.fixture(autouse=True)
def _no_credential_left_by_another_test():
    _current_credential.set(None)


class Kind(NamedTuple):
    """One framework's tool object: how to make one that runs a function,
    sign it, and run it."""

    make: Callable[[Callable[..., Any]], Any]
    sign: Callable[..., List[Any]]
    run: Callable[[Any, Dict[str, Any]], Any]


def _plain() -> Kind:
    return Kind(lambda fn: fn, vouch.sign_tools, lambda tool, args: tool(**args))


def _langchain() -> Kind:
    tools = pytest.importorskip("langchain_core.tools")
    from vouch.integrations.langchain import sign_tools

    return Kind(tools.tool, sign_tools, lambda tool, args: tool.invoke(args))


def _class_tool(base: Any, fn: Callable[..., Any]) -> Any:
    class Send(base):  # type: ignore[misc]
        name: str = "send_email"
        description: str = "Send one email."

        def _run(self, to: str) -> str:
            return fn(to)

    return Send()


def _langchain_class() -> Kind:
    tools = pytest.importorskip("langchain_core.tools")
    return _langchain()._replace(make=lambda fn: _class_tool(tools.BaseTool, fn))


def _autogen() -> Kind:
    core = pytest.importorskip("autogen_core")
    tools = pytest.importorskip("autogen_core.tools")
    from vouch.integrations.autogen import sign_tools

    return Kind(
        lambda fn: tools.FunctionTool(fn, description="A tool."),
        sign_tools,
        lambda tool, args: asyncio.run(tool.run_json(args, core.CancellationToken())),
    )


def _crewai_shape() -> Kind:
    from vouch.integrations.crewai import sign_tools

    return Kind(
        lambda fn: SimpleNamespace(name=fn.__name__, func=fn),
        sign_tools,
        lambda tool, args: tool.func(**args),
    )


def _crewai_class() -> Kind:
    tools = pytest.importorskip("crewai.tools")
    from vouch.integrations.crewai import sign_tools

    return Kind(
        lambda fn: _class_tool(tools.BaseTool, fn),
        sign_tools,
        lambda tool, args: tool.run(**args),
    )


def _openai() -> Kind:
    agents = pytest.importorskip("agents")
    context = pytest.importorskip("agents.tool_context")
    from vouch.integrations.openai import sign_tools

    def run(tool: Any, args: Dict[str, Any]) -> Any:
        text = json.dumps(args)
        ctx = context.ToolContext(
            context=None, tool_name=tool.name, tool_call_id="1", tool_arguments=text
        )
        return asyncio.run(tool.on_invoke_tool(ctx, text))

    return Kind(agents.function_tool, sign_tools, run)


def _openai_shape() -> Kind:
    """The shape of the Agents SDK's tool, for a machine without the SDK."""
    from vouch.integrations.openai import sign_tools

    class FunctionTool:
        def __init__(self, fn: Callable[..., Any]) -> None:
            self.name = fn.__name__

            async def invoke(ctx: Any, text: str) -> Any:
                return fn(**json.loads(text))

            self.on_invoke_tool = invoke

    return Kind(
        FunctionTool,
        sign_tools,
        lambda tool, args: asyncio.run(tool.on_invoke_tool(None, json.dumps(args))),
    )


def _strands() -> Kind:
    strands = pytest.importorskip("strands")
    from vouch.integrations.strands import sign_tools

    def run(tool: Any, args: Dict[str, Any]) -> Any:
        asked = {"name": "send_email", "toolUseId": "c1", "input": args}

        async def steps() -> Any:
            return [event async for event in tool.stream(asked, {})]

        return asyncio.run(steps())

    return Kind(strands.tool, sign_tools, run)


def _llama_index() -> Kind:
    tools = pytest.importorskip("llama_index.core.tools")
    from vouch.integrations.llama_index import sign_tools

    return Kind(
        lambda fn: tools.FunctionTool.from_defaults(fn=fn),
        sign_tools,
        lambda tool, args: tool.call(**args),
    )


def _agent_framework() -> Kind:
    framework = pytest.importorskip("agent_framework")
    from vouch.integrations.agent_framework import sign_tools

    return Kind(
        framework.tool, sign_tools, lambda tool, args: asyncio.run(tool.invoke(arguments=args))
    )


def _claude() -> Kind:
    sdk = pytest.importorskip("claude_agent_sdk")
    from vouch.integrations.claude_agent_sdk import sign_tools

    def make(fn: Callable[..., Any]) -> Any:
        async def body(given: Dict[str, Any]) -> Dict[str, Any]:
            return {"content": [{"type": "text", "text": fn(**given)}]}

        return sdk.tool(fn.__name__, "A tool.", {"to": str})(body)

    return Kind(make, sign_tools, lambda tool, args: asyncio.run(tool.handler(args)))


KINDS: Dict[str, Callable[[], Kind]] = {
    "function": _plain,
    "langchain": _langchain,
    "langchain class": _langchain_class,
    "autogen": _autogen,
    "crewai shape": _crewai_shape,
    "crewai class": _crewai_class,
    "openai agents": _openai,
    "openai shape": _openai_shape,
    "strands": _strands,
    "llama index": _llama_index,
    "agent framework": _agent_framework,
    "claude agent sdk": _claude,
}
#: Where the tool you passed is signed too, so a program can ignore the list
#: that came back.
SIGNED_IN_PLACE = [
    "langchain",
    "langchain class",
    "autogen",
    "crewai shape",
    "crewai class",
    "openai agents",
    "openai shape",
    "strands",
    "llama index",
    "agent framework",
    "claude agent sdk",
]


@pytest.fixture(params=list(KINDS), ids=lambda name: name.replace(" ", "-"))
def kind(request) -> Kind:
    return KINDS[request.param]()


@pytest.fixture(params=SIGNED_IN_PLACE, ids=lambda name: name.replace(" ", "-"))
def in_place(request) -> Kind:
    return KINDS[request.param]()


def _send_email(seen: List[Any]) -> Callable[..., str]:
    return _tool("send_email", seen)


def _said(kind: Kind, tool: Any, args: Optional[Dict[str, Any]] = None) -> str:
    """What a run answers, or the error it raises."""
    try:
        answer = kind.run(tool, args or {"to": "asha@acme.com"})
        parts = answer if isinstance(answer, list) else [answer]
        return " ".join(str(getattr(part, "text", part)) for part in parts)
    except Exception as e:  # noqa: BLE001 - a framework may put its own error around ours
        return str(e)


# --- a tool signed with a guard keeps it, whatever is around it ----------------


def _strands_middleware(kind: Kind, tools: List[Any], **options: Any) -> List[Any]:
    """Each tool as an agent with ``signing_middleware(**options)`` runs it."""
    from vouch.integrations.strands import signing_middleware

    around = signing_middleware(**options)

    def held(tool: Any) -> Any:
        async def stream(tool_use: Any, state: Any) -> Any:
            context = SimpleNamespace(tool=tool, tool_use=tool_use)
            async for event in around(context, lambda c: c.tool.stream(c.tool_use, state)):
                yield event

        return SimpleNamespace(stream=stream)

    return [held(tool) for tool in tools]


def _agent_framework_middleware(kind: Kind, tools: List[Any], **options: Any) -> List[Any]:
    from vouch.integrations.agent_framework import signing_middleware

    around = signing_middleware(**options)

    def held(tool: Any) -> Any:
        async def invoke(arguments: Any) -> Any:
            context = SimpleNamespace(function=tool, arguments=arguments, result=None)

            async def call_next() -> None:
                context.result = await tool.invoke(arguments=arguments)

            await around(context, call_next)
            return context.result

        return SimpleNamespace(invoke=invoke)

    return [held(tool) for tool in tools]


MIDDLEWARE = {"strands": _strands_middleware, "agent framework": _agent_framework_middleware}


def _own_decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def around(*args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)

    return around


#: How a tool comes to be signed with a guard, before something goes around it.
GUARDED = {
    "by its wrapper": lambda kind, fn, **on: kind.sign([kind.make(fn)], **on)[0],
    "as a function": lambda kind, fn, **on: kind.make(vouch.signed(**on)(fn)),
    "inside a decorator": lambda kind, fn, **on: kind.make(_own_decorator(vouch.signed(**on)(fn))),
}


#: Tools whose own code calls the function.
CALLS_IT_ITSELF = ("langchain class", "crewai class", "openai shape", "claude agent sdk")


def _counted_once(kind: Kind, tool: Any, ran: List[Any]) -> None:
    """The card allows one email. Not counted, it runs three times. Counted
    twice, it never runs."""
    said = [_said(kind, tool) for _ in range(3)]
    assert len(ran) == 1, said


@pytest.mark.parametrize("before", list(GUARDED))
@pytest.mark.parametrize("given", ["nothing", "a signer", "the guard too"])
def test_a_tool_signed_with_a_guard_and_signed_again_is_counted_once(
    job, kind, before, given, request
):
    name = request.node.callspec.params["kind"]
    ran: List[Any] = []
    tool = GUARDED[before](kind, _send_email(ran), signer=job.first, guard=job.guard)
    options = {
        "nothing": {},
        "a signer": {"signer": job.first},
        "the guard too": {"signer": job.first, "guard": job.guard},
    }[given]
    if name in CALLS_IT_ITSELF and before != "by its wrapper":
        # Nothing shows the signed function in such a tool, so each signs. A
        # guard given to both checks the call twice, and refuses the second.
        (tool,) = kind.sign([tool], **(options or {"signer": AgentIdentity(persist=False)}))
        if given == "the guard too":
            assert "limit reached" in _said(kind, tool) and ran == []
        else:
            _counted_once(kind, tool, ran)
        return
    try:
        (tool,) = kind.sign([tool], **options)
    except ValueError as e:  # refused when it is handed over
        assert before == "inside a decorator" and "signed already" in str(e)
        return
    _counted_once(kind, tool, ran)


@pytest.mark.parametrize("before", list(GUARDED))
@pytest.mark.parametrize("given", ["nothing", "a signer", "another agent", "the guard too"])
@pytest.mark.parametrize("name", list(MIDDLEWARE), ids=lambda name: name.replace(" ", "-"))
def test_a_tool_signed_with_a_guard_is_counted_once_in_a_middleware(job, name, before, given):
    kind = KINDS[name]()
    ran: List[Any] = []
    tool = GUARDED[before](kind, _send_email(ran), signer=job.first, guard=job.guard)
    options = {
        "nothing": {},
        "a signer": {"signer": job.first},
        "another agent": {"signer": job.second},
        "the guard too": {"signer": job.first, "guard": job.guard},
    }[given]
    if given == "nothing" and before == "inside a decorator":
        options = {"signer": AgentIdentity(persist=False)}  # it signs one more call of its own
    (tool,) = MIDDLEWARE[name](kind, [tool], **options)
    _counted_once(kind, tool, ran)


def _strict_guard(job: Job) -> Guard:
    """A guard of the same card whose own policy allows no email."""
    rules = Rules(target=TARGET, roots=[job.owner.did]).trust_key(job.owner)
    return Guard(rules.allow("look_up", resource="job:*/*"), job_store=job.store, audit=False)


def _around(job: Job, kind: Kind, how: str, tool: Any, guard: Guard) -> Any:
    """``tool`` inside something that has ``guard``."""
    options = {"signer": job.first, "guard": guard}
    if how == "signed again":
        return kind.sign([tool], **options)[0]
    return MIDDLEWARE[how](kind, [tool], **options)[0]


AROUND = [*((name, "signed again") for name in KINDS), *((name, name) for name in MIDDLEWARE)]
around_each_kind = pytest.mark.parametrize(
    "name, how", AROUND, ids=lambda value: value.replace(" ", "-")
)


def _emails_counted(job: Job) -> int:
    return sum(line["n"] for line in job.store.read()["lines"])


@around_each_kind
def test_two_guards_on_one_tool_both_check_a_call_that_counts_once(job, name, how):
    kind = KINDS[name]()
    ran: List[Any] = []
    inner = GUARDED["by its wrapper"](kind, _send_email(ran), signer=job.first, guard=job.guard)
    seen: List[Any] = []
    second = job.new_guard()
    asked = second.check_call
    second.check_call = lambda *a, **k: seen.append(1) or asked(*a, **k)  # type: ignore[method-assign]
    tool = _around(job, kind, how, inner, second)
    kind.run(tool, {"to": "asha@acme.com"})
    assert len(ran) == len(seen) == 1 and _emails_counted(job) == 1
    assert "limit reached" in _said(kind, tool) and len(ran) == 1


@around_each_kind
@pytest.mark.parametrize("strict", ["the tool's", "the outer"])
def test_either_guard_of_a_tool_can_refuse(job, name, how, strict):
    kind = KINDS[name]()
    ran: List[Any] = []
    own, outer = _strict_guard(job), job.guard
    if strict == "the outer":
        own, outer = outer, own
    tool = kind.sign([kind.make(_send_email(ran))], signer=job.first, guard=own)[0]
    said = _said(kind, _around(job, kind, how, tool, outer))
    assert "was not run: the guard refused it" in said and ran == []
    # The tool's own guard is asked first. What it let through is counted.
    assert ("so the call still counts" in said) is (strict == "the outer")
    assert _emails_counted(job) == (1 if strict == "the outer" else 0)


@pytest.mark.parametrize("name", list(MIDDLEWARE), ids=lambda name: name.replace(" ", "-"))
def test_the_guard_of_the_tool_you_passed_checks_in_a_middleware_too(job, name):
    kind = KINDS[name]()
    ran: List[Any] = []
    tool = kind.make(_send_email(ran))
    kind.sign([tool], signer=job.first, guard=_strict_guard(job))
    assert "the guard refused it" in _said(kind, _around(job, kind, name, tool, job.guard))
    assert ran == [] and _emails_counted(job) == 0


def test_two_guards_with_one_replay_store_each_know_a_credential_that_was_used(job):
    """Only the second guard of one call lets a used credential pass."""
    ran: List[Any] = []
    seen: List[Any] = []
    on = {"signer": job.first, "on_signed": seen.append}
    fn = vouch.signed(guard=job.guard, **on)(_send_email(ran))
    second = job.new_guard()
    vouch.signed(guard=second)(fn)(to="asha@acme.com")
    request = {"action": "send_email", "arguments": {"to": "asha@acme.com"}, "credential": seen[0]}
    for guard in (job.guard, second):
        assert not guard.check_call(request).allowed
    own_replay = Guard(second.policy, job_store=job.store, replay_store=MemoryReplayStore())
    assert own_replay.check_call(request).code == "job_already_used"
    assert len(ran) == 1


def test_two_guards_with_replay_stores_of_their_own_count_one_call(job):
    ran: List[Any] = []
    second = Guard(job.guard.policy, job_store=job.store, replay_store=MemoryReplayStore())
    fn = vouch.signed(signer=job.first, guard=job.guard)(_send_email(ran))
    vouch.signed(guard=second)(fn)(to="asha@acme.com")
    assert len(ran) == 1 and _emails_counted(job) == 1


@pytest.mark.parametrize("own_replay", [False, True])
def test_two_counters_with_one_store_id_each_count_the_call(job, own_replay):
    ran: List[Any] = []
    other = MemoryJobStore(store_id=job.store.store_id)
    replay = MemoryReplayStore() if own_replay else None
    second = Guard(job.guard.policy, job_store=other, replay_store=replay)
    fn = vouch.signed(signer=job.first, guard=job.guard)(_send_email(ran))
    vouch.signed(guard=second)(fn)(to="asha@acme.com")
    assert len(ran) == 1 and [line["n"] for line in other.read()["lines"]] == [1]
    assert _emails_counted(job) == 1
    alone = vouch.signed(signer=job.first, guard=second)(_send_email(ran))
    with pytest.raises(SigningRefusedError, match="limit reached"):
        alone(to="asha@acme.com")


def test_a_credential_that_on_signed_spent_at_the_second_guard_does_not_run(job):
    """That guard has a counter and a replay store of its own, so the first
    guard cannot know."""
    ran: List[Any] = []
    second = Guard(
        job.guard.policy,
        job_store=MemoryJobStore(store_id=job.store.store_id),
        replay_store=MemoryReplayStore(),
    )

    def spend(credential: Any) -> None:
        arguments = {"to": "asha@acme.com"}
        request = {"action": "send_email", "arguments": arguments, "credential": credential}
        assert second.check_call(request).allowed

    fn = vouch.signed(signer=job.first, guard=job.guard, on_signed=spend)(_send_email(ran))
    with pytest.raises(SigningRefusedError, match="already used.*still counts"):
        vouch.signed(guard=second)(fn)(to="asha@acme.com")
    assert ran == []


def test_guards_that_name_the_same_redis_share_a_replay_store():
    def store(prefix: str = "vouch:", **place: Any) -> RedisReplayStore:
        pool = SimpleNamespace(connection_kwargs=place)
        return RedisReplayStore(SimpleNamespace(connection_pool=pool), key_prefix=prefix)

    here = {"host": "redis", "port": 6379, "db": 0}
    assert _same_store(store(**here), store(**here))
    assert not _same_store(store(**here), store(**{**here, "db": 1}))
    assert not _same_store(store(**here), store("other:", **here))
    assert not _same_store(store(), store())
    assert not _same_store(MemoryReplayStore(), MemoryReplayStore())


@pytest.mark.parametrize("again", ["the same agent", "the agent loaded again", "no signer"])
@pytest.mark.parametrize("first", ["strict", "loose"])
def test_your_own_tool_signed_again_for_the_same_agent_keeps_its_guard(job, in_place, first, again):
    ran: List[Any] = []
    guards = {"strict": _strict_guard(job), "loose": job.guard}
    tool = in_place.make(_send_email(ran))
    in_place.sign([tool], signer=job.first, guard=guards.pop(first))
    signer = {"no signer": None, "the same agent": job.first}.get(again, copy.copy(job.first))
    options = {} if signer is None else {"signer": signer}
    (made,) = in_place.sign([tool], guard=guards.popitem()[1], **options)
    for one in (made, tool):
        assert "the guard refused it" in _said(in_place, one) and ran == []


@pytest.mark.parametrize("did", [None, ""])
@pytest.mark.parametrize("nameless", ["first", "second"])
def test_a_signer_that_gives_no_did_never_drops_a_guard(job, in_place, did, nameless):
    class Nameless:
        """A signer of your own that signs as the helper, and gives no DID."""

        def __getattr__(self, name: str) -> Any:
            return getattr(job.first.signer, name)

        def get_did(self) -> Any:
            return did

    signers = {"first": job.first, "second": job.first, nameless: Nameless()}
    ran: List[Any] = []
    tool = in_place.make(_send_email(ran))
    in_place.sign([tool], signer=signers["first"], guard=_strict_guard(job))
    (made,) = in_place.sign(
        [tool], signer=signers["second"], parent_credential=held_grant(job.first), guard=job.guard
    )
    said = _said(in_place, made)
    assert "the guard refused it" in said and "still counts" not in said  # the first one
    assert "was not run" in _said(in_place, tool) and ran == []


def test_only_two_known_dids_are_two_agents(job):
    class Gives:
        def __init__(self, did: Any) -> None:
            self.get_did = lambda: did
            self.sign = lambda **_: None

    strict, loose = _strict_guard(job), job.guard
    for was, now, kept in (
        ("did:a", "did:b", [loose]),
        ("did:a", "did:a", [strict, loose]),
        *((was, now, [strict, loose]) for was, now in (("did:a", None), ("did:a", ""))),
        *((was, now, [strict, loose]) for was, now in ((None, "did:b"), ("", "did:b"))),
        *((was, now, [strict, loose]) for was, now in ((None, None), ("", None), (None, ""))),
    ):
        earlier = {"signer": Gives(was), "guard": strict, "original": Original()}
        found = with_earlier({"signer": Gives(now), "guard": loose}, earlier)["guard"]
        assert list(guards_in(found)) == kept, (was, now)


def test_a_tool_of_your_own_signed_for_each_agent_has_that_agents_guard_alone(job, kind):
    """Each agent may work for another owner, whose card only its guard knows."""
    other = Job()
    ran: List[Any] = []
    tool = kind.make(_send_email(ran))
    kind.sign([tool], signer=job.first, guard=job.guard)
    (second,) = kind.sign([tool], signer=other.first, guard=other.guard)
    kind.run(second, {"to": "asha@acme.com"})
    assert len(ran) == 1 and _emails_counted(other) == 1 and _emails_counted(job) == 0


@pytest.mark.parametrize("strict", ["the toolset's", "the outer", "neither"])
def test_both_guards_of_nested_toolsets_check(job, strict):
    pytest.importorskip("pydantic_ai")
    toolsets = pytest.importorskip("pydantic_ai.toolsets")
    from vouch.integrations.pydantic_ai import VouchToolset, sign_toolset

    own = _strict_guard(job) if strict == "the toolset's" else job.guard
    outer = _strict_guard(job) if strict == "the outer" else job.new_guard()
    for direct in (True, False):  # by sign_toolset, or put together by hand
        ran: List[Any] = []
        inner = sign_toolset(
            toolsets.FunctionToolset([_send_email(ran)]), signer=job.first, guard=own
        )
        if direct:
            both = sign_toolset(inner, signer=job.first, guard=outer)
            said = _ask_pydantic(both, {"to": "asha@acme.com"})
            if strict == "neither":
                assert len(ran) == 1 and _emails_counted(job) == 1
            else:
                assert "the guard refused it" in said and ran == []
        elif strict != "neither":
            by_hand = VouchToolset(
                wrapped=inner, signing=CallSigner("pydantic-ai", signer=job.first, guard=outer)
            )
            assert "the guard refused it" in _ask_pydantic(by_hand, {"to": "asha@acme.com"})
            assert ran == []


def _ask_pydantic(toolset: Any, arguments: Dict[str, Any]) -> str:
    """What an agent's model is told about one ``send_email`` call."""
    ai = pytest.importorskip("pydantic_ai")
    models = pytest.importorskip("pydantic_ai.models.function")
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart

    def model(messages: Any, info: Any) -> Any:
        last = messages[-1].parts[-1]
        if last.part_kind == "user-prompt":
            return ModelResponse(parts=[ToolCallPart("send_email", arguments)])
        return ModelResponse(parts=[TextPart(str(last.content))])

    agent = ai.Agent(models.FunctionModel(model), toolsets=[toolset])
    return str(asyncio.run(agent.run("go")).output)


@pytest.mark.parametrize("name", list(MIDDLEWARE), ids=lambda name: name.replace(" ", "-"))
def test_a_tool_signed_for_two_agents_is_refused_in_a_middleware_too(job, name):
    kind = KINDS[name]()
    seen: List[Any] = []
    tool = kind.make(_send_email(seen))
    kind.sign([tool], signer=job.first)
    kind.sign([tool], signer=job.second)
    (nobody,) = MIDDLEWARE[name](kind, [tool])
    assert "signed this tool for two agents" in _said(kind, nobody) and seen == []
    (named,) = MIDDLEWARE[name](kind, [tool], signer=job.second)
    kind.run(named, {"to": "asha@acme.com"})
    assert [c["issuer"] for c in seen] == [job.second.did]


@pytest.mark.parametrize("given", ["nothing", "the guard too"])
@pytest.mark.parametrize("layers", ["none", "prefixed", "combined"])
@pytest.mark.parametrize("before", ["a function", "a toolset"])
def test_a_tool_signed_with_a_guard_is_counted_once_in_a_signed_toolset(job, before, layers, given):
    ai = pytest.importorskip("pydantic_ai")
    models = pytest.importorskip("pydantic_ai.models.function")
    toolsets = pytest.importorskip("pydantic_ai.toolsets")
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart

    from vouch.integrations.pydantic_ai import sign_toolset

    ran: List[Any] = []
    on = {"signer": job.first, "guard": job.guard}
    body = _send_email(ran)
    if before == "a function":
        inner = toolsets.FunctionToolset([vouch.signed(**on)(body)])
    else:
        inner = sign_toolset(toolsets.FunctionToolset([body]), **on)
    if layers == "prefixed":
        inner = inner.prefixed("mail")
    elif layers == "combined":
        inner = toolsets.CombinedToolset([inner])
    # Around a prefix, a call has another name, so it is signed as an ordinary one.
    signer = AgentIdentity(persist=False) if layers == "prefixed" else job.first
    outer = (
        {"signer": signer, "guard": job.guard} if given == "the guard too" else {"signer": signer}
    )
    if layers == "prefixed" and (given == "the guard too" or before == "a function"):
        pytest.skip("the card does not know the prefixed name")
    outer = sign_toolset(inner, **outer)
    name = "mail_send_email" if layers == "prefixed" else "send_email"

    def model(messages: Any, info: Any) -> Any:
        last = messages[-1].parts[-1]
        if last.part_kind == "user-prompt":
            return ModelResponse(parts=[ToolCallPart(name, {"to": "asha@acme.com"})])
        return ModelResponse(parts=[TextPart(str(last.content))])

    agent = ai.Agent(models.FunctionModel(model), toolsets=[outer])
    for _ in range(3):
        try:
            asyncio.run(agent.run("go"))
        except SigningRefusedError:  # the function's own refusal
            assert before == "a function"
    assert len(ran) == 1


# --- one tool, two agents ------------------------------------------------------


def test_each_agent_signs_its_own_calls_with_a_shared_tool(job, kind):
    seen: List[Any] = []
    shared = kind.make(_send_email(seen))
    (first,) = kind.sign([shared], signer=job.first)
    (second,) = kind.sign([shared], signer=job.second)
    for tool in (first, second, first):
        kind.run(tool, {"to": "asha@acme.com"})
    assert [c["issuer"] for c in seen] == [job.first.did, job.second.did, job.first.did]


def test_a_narrow_helper_never_gets_the_wider_grant_of_another(job, kind):
    ran: List[Any] = []
    narrow = job.lead.helper(actions=["look_up"])
    shared = kind.make(_send_email(ran))
    (tool,) = kind.sign([shared], signer=narrow, guard=job.guard)
    kind.sign([shared], signer=job.second, guard=job.guard)
    assert "was not run" in _said(kind, tool)
    assert ran == []


def test_a_signed_tool_signed_again_for_another_agent_stays_as_it_is(job, kind):
    seen: List[Any] = []
    (first,) = kind.sign([kind.make(_send_email(seen))], signer=job.first)
    (second,) = kind.sign([first], signer=job.second)
    kind.run(first, {"to": "asha@acme.com"})
    kind.run(second, {"to": "asha@acme.com"})
    assert [c["issuer"] for c in seen] == [job.first.did, job.second.did]


def test_code_that_ignores_the_returned_list_still_signs(job, in_place):
    seen: List[Any] = []
    tool = in_place.make(_send_email(seen))
    in_place.sign([tool], signer=job.first)
    in_place.run(tool, {"to": "asha@acme.com"})
    assert [c["issuer"] for c in seen] == [job.first.did]
    # One more setting for the same agent goes on it too.
    told: List[Any] = []
    in_place.sign([tool], signer=job.first, on_signed=told.append)
    in_place.run(tool, {"to": "asha@acme.com"})
    assert [c["id"] for c in told] == [seen[1]["id"]] and seen[1]["issuer"] == job.first.did


def test_your_own_tool_says_so_when_it_was_signed_for_two_agents(job, in_place):
    seen: List[Any] = []
    tool = in_place.make(_send_email(seen))
    in_place.sign([tool], signer=job.first)
    (second,) = in_place.sign([tool], signer=job.second)
    assert "signed this tool for two agents" in _said(in_place, tool)
    assert seen == []
    in_place.run(second, {"to": "asha@acme.com"})
    assert [c["issuer"] for c in seen] == [job.second.did]


def test_a_second_call_with_no_settings_gives_a_copy_of_its_own(job, in_place):
    seen: List[Any] = []
    tool = in_place.make(_send_email(seen))
    in_place.sign([tool], signer=job.first)
    (again,) = in_place.sign([tool])
    in_place.sign([tool], signer=job.second)
    in_place.run(again, {"to": "asha@acme.com"})
    assert [c["issuer"] for c in seen] == [job.first.did]


def test_the_same_agent_loaded_again_is_no_second_agent(in_place):
    """All of these worked on 5.0.0: only another DID is another agent."""
    owner, saved = AgentIdentity(persist=False), AgentIdentity(persist=False, allow_key_export=True)
    again = AgentIdentity.load(saved.private_key_jwk, saved.did)
    again.add_post_quantum_key()
    assert again is not saved and again.did == saved.did

    def grant() -> Any:
        return delegate(
            action="send_email", target="mail", resource="mail", to=saved.did, signer=owner
        )

    on = {"resource": "mail/{to}"}
    for first, second in (
        ({"signer": saved}, {"signer": again}),
        ({"signer": saved}, {"signer": saved.signer}),
        (
            {"signer": saved, "parent_credential": grant(), **on},
            {"signer": again, "parent_credential": grant(), **on},
        ),
        ({"signer": saved, "parent_credential": grant(), **on}, {"parent_credential": grant()}),
    ):
        seen: List[Any] = []
        tool = in_place.make(_send_email(seen))
        in_place.sign([tool], **first)
        in_place.sign([tool], **second)
        in_place.run(tool, {"to": "asha"})
        assert [c["issuer"] for c in seen] == [saved.did]
        # A new grant takes the place of the old one.
        links = seen[0]["credentialSubject"].get("delegationChain") or [{}]
        given = second.get("parent_credential")
        assert links[-1].get("parentCredential") == given


def test_signer_after_the_default_is_the_same_agent(in_place, monkeypatch):
    me, other = AgentIdentity(persist=False), AgentIdentity(persist=False)
    for own, refused in ((None, False), (me.signer, False), (other.signer, True)):
        # No identity saved at first, this agent's own, or somebody else's.
        found = {"it": own}
        monkeypatch.setattr("vouch.autosign._answer", lambda: (found["it"], None))  # noqa: B023
        seen: List[Any] = []
        tool = in_place.make(_send_email(seen))
        in_place.sign([tool])
        in_place.sign([tool], signer=me)
        said = _said(in_place, tool)
        assert ("for two agents" in said) is refused
        assert [c["issuer"] for c in seen] == ([] if refused else [me.did])


@pytest.mark.parametrize("copies", ["raises", "gives itself"])
def test_a_tool_that_cannot_be_copied_takes_one_agent(job, copies):
    from vouch.integrations.crewai import sign_tools

    class OneOfAKind:
        name = "send_email"

        def __init__(self, fn: Callable[..., Any]) -> None:
            self.func = fn

        def __copy__(self) -> Any:
            if copies == "raises":
                raise TypeError("cannot copy a live connection")
            return self

    seen: List[Any] = []
    tool = OneOfAKind(_send_email(seen))
    (signed,) = sign_tools([tool], signer=job.first)
    # The same agent may set one more thing; another agent may not have it.
    told: List[Any] = []
    assert sign_tools([tool], signer=job.first.signer, on_signed=told.append)[0] is tool
    sign_tools([tool], signer=job.first)
    with pytest.raises(ValueError, match="cannot be copied: make one tool for each agent"):
        sign_tools([tool], signer=job.second)
    signed.func(to="asha@acme.com")
    assert [c["issuer"] for c in seen] == [job.first.did] and len(told) == 1


def test_an_mcp_tool_is_signed_for_each_agent(job):
    pytest.importorskip("langchain_mcp_adapters")
    from langchain_mcp_adapters.tools import convert_mcp_tool_to_langchain_tool
    from mcp.types import CallToolResult, TextContent, Tool

    from vouch._mcp_sign import CREDENTIAL_META_KEY
    from vouch.integrations.langchain import sign_tools

    sent: List[Any] = []

    class Session:
        async def call_tool(self, name: str, arguments: Any, **options: Any) -> Any:
            sent.append((options.get("meta") or {})[CREDENTIAL_META_KEY]["issuer"])
            return CallToolResult(content=[TextContent(type="text", text="ok")], isError=False)

    schema = {"type": "object", "properties": {"to": {"type": "string"}}}
    listed = Tool(name="send_email", description="Send.", inputSchema=schema)
    shared = convert_mcp_tool_to_langchain_tool(Session(), listed)
    (first,) = sign_tools([shared], signer=job.first)
    (second,) = sign_tools([shared], signer=job.second)
    for tool in (first, second, first):
        asyncio.run(tool.ainvoke({"to": "asha@acme.com"}))
    assert sent == [job.first.did, job.second.did, job.first.did]
    with pytest.raises(SigningRefusedError, match="for two agents"):
        asyncio.run(shared.ainvoke({"to": "asha@acme.com"}))


# --- every argument the tool gets is signed ------------------------------------


@pytest.mark.parametrize("name", ["runtime", "callbacks", "run_manager", "config"])
def test_a_langchain_tools_own_argument_is_signed_whatever_its_name(job, name):
    tools = pytest.importorskip("langchain_core.tools")
    from vouch.integrations.langchain import sign_tools

    ran: List[Any] = []
    space: Dict[str, Any] = {"ran": ran}
    exec(  # the argument's name is what is tested
        f"def look_up(customer: str, {name}: str = 'safe') -> str:\n"
        f"    'Look one customer up.'\n    ran.append({name})\n    return 'ok'",
        space,
    )
    creds: List[Any] = []
    look_up = tools.StructuredTool.from_function(space["look_up"])
    (tool,) = sign_tools([look_up], signer=job.first, on_signed=creds.append)
    tool.func(customer="C1", **{name: "other"})
    assert ran == ["other"]
    check = {"action": "look_up", "credential": creds[0]}
    hidden = job.guard.check_call({**check, "arguments": {"customer": "C1"}})
    assert hidden.reason == "credential does not match request"
    assert job.guard.check_call({**check, "arguments": {"customer": "C1", name: "other"}}).allowed


def test_the_owner_says_yes_to_every_argument(job):
    tools = pytest.importorskip("langchain_core.tools")
    from vouch.integrations.langchain import sign_tools
    from vouch.job import approve_request

    ran: List[Any] = []

    @tools.tool
    def deploy(env: str, runtime: str = "stable") -> str:
        """Deploy."""
        ran.append((env, runtime))
        return "ok"

    (tool,) = sign_tools([deploy], signer=job.lead, guard=job.guard)
    with pytest.raises(SigningRefusedError, match="needs the owner's approval"):
        tool.invoke({"env": "staging", "runtime": "stable"})
    (request,) = job.store.read()["requests"]
    approve_request(job.owner, job.store, request["n"], job.card)
    with pytest.raises(SigningRefusedError, match="needs the owner's approval"):
        tool.invoke({"env": "staging", "runtime": "other"})
    assert ran == []
    tool.invoke({"env": "staging", "runtime": "stable"})
    assert ran == [("staging", "stable")]


def test_what_langchain_really_passes_is_left_out(job):
    tools = pytest.importorskip("langchain_core.tools")
    from langchain_core.callbacks import CallbackManagerForToolRun
    from langchain_core.runnables import RunnableConfig

    from vouch.integrations.langchain import sign_tools

    ran: List[Any] = []

    class LookUp(tools.BaseTool):
        name: str = "look_up"
        description: str = "Look one customer up."

        def _run(
            self,
            customer: str,
            config: RunnableConfig,
            run_manager: Optional[CallbackManagerForToolRun] = None,
        ) -> str:
            ran.append((customer, config["tags"], type(run_manager).__name__))
            return "ok"

    @tools.tool
    def look_up(customer: str, config: RunnableConfig, callbacks: Any = None) -> str:
        """Look one customer up."""
        ran.append((customer, config["tags"], type(callbacks).__name__))
        return "ok"

    for made in (LookUp(), look_up):
        (tool,) = sign_tools([made], signer=job.first, guard=job.guard)
        tool.invoke({"customer": "C1"}, {"tags": ["t"]})
    assert ran == [
        ("C1", ["t"], "CallbackManagerForToolRun"),
        ("C1", ["t"], "CallbackManager"),
    ]


def test_langgraphs_runtime_is_left_out(job):
    tools = pytest.importorskip("langchain_core.tools")
    node = pytest.importorskip("langgraph.prebuilt.tool_node")
    if not hasattr(node, "ToolRuntime"):
        pytest.skip("this LangGraph has no ToolRuntime")
    from langchain_core.messages import AIMessage
    from langgraph.graph import END, START, MessagesState, StateGraph

    from vouch.integrations.langgraph import sign_tools

    ran: List[Any] = []

    def look_up(customer: str, runtime: node.ToolRuntime) -> str:
        """Look one customer up."""
        ran.append((customer, type(runtime).__name__))
        return "ok"

    (tool,) = sign_tools([tools.tool(look_up)], signer=job.first, guard=job.guard)
    graph = StateGraph(MessagesState)
    graph.add_node("tools", node.ToolNode([tool]))
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    call = {"name": "look_up", "args": {"customer": "C1"}, "id": "1"}
    graph.compile().invoke({"messages": [AIMessage("", tool_calls=[call])]})
    assert ran == [("C1", "ToolRuntime")]


def test_autogens_token_is_left_out_and_nothing_else(job):
    core = pytest.importorskip("autogen_core")
    tools = pytest.importorskip("autogen_core.tools")
    from vouch.integrations.autogen import sign_tools

    ran: List[Any] = []

    def look_up(customer: str, cancellation_token: core.CancellationToken) -> str:
        ran.append(type(cancellation_token).__name__)
        return "ok"

    (tool,) = sign_tools(
        [tools.FunctionTool(look_up, description="Look up.")], signer=job.first, guard=job.guard
    )
    asyncio.run(tool.run_json({"customer": "C1"}, core.CancellationToken()))
    assert ran == ["CancellationToken"]
    with pytest.raises(SigningRefusedError):  # the name alone is not enough
        tool._func(customer="C1", cancellation_token=object())


class Session:
    """An object a program passes to its own tools: no JSON form."""


@pytest.mark.parametrize("note", ["other", None, 7, ["a"], {"a": 1}, float("nan"), b"raw"])
def test_plain_data_cannot_be_left_out_under_a_card(job, note):
    ran: List[Any] = []

    def look_up(customer: str, note: Any = "x") -> None:
        ran.append(note)

    for who, options in ((job.first, {}), (job.lead, {"parent_credential": job.card})):
        (tool,) = vouch.sign_tools([look_up], signer=who, skip_arguments=["note"], **options)
        with pytest.raises(SigningRefusedError, match="take it out of skip_arguments"):
            tool("C1", note=note)
        again = wrap_callable(tool, "look_up", CallSigner("t", on_refused="raise", valid_seconds=9))
        with pytest.raises(SigningRefusedError, match="take it out of skip_arguments"):
            again("C1", note=note)
    assert ran == []


def test_an_object_can_be_left_out_and_so_can_anything_without_a_card(job):
    ran: List[Any] = []

    def look_up(customer: str, session: Any = None) -> None:
        ran.append(type(session).__name__)

    options = {"skip_arguments": ["session"]}
    (tool,) = vouch.sign_tools([look_up], signer=job.first, guard=job.guard, **options)
    tool("C1", session=Session())
    tool("C1")
    (tool,) = vouch.sign_tools([look_up], signer=AgentIdentity(persist=False), **options)
    tool("C1", session="text")
    assert ran == ["Session", "NoneType", "str"]


def test_a_method_can_be_signed_under_a_card(job):
    ran: List[Any] = []

    class Crm:
        @vouch.signed(signer=job.first, guard=job.guard, skip_arguments=["self"])
        def look_up(self, customer: str) -> None:
            ran.append(customer)

    Crm().look_up("C1")
    with pytest.raises(SigningRefusedError):
        Crm.look_up("not the object", "C1")
    assert ran == ["C1"]


# --- the arguments are the signed ones when the tool starts --------------------


def _slow_guard(monkeypatch: pytest.MonkeyPatch, seconds: float = 0.1) -> threading.Event:
    """The guard answers, and the answer takes a moment to come back."""
    asked = threading.Event()
    whole = Guard.check_call

    def slow(self: Guard, request: Any, **passes: Any) -> Any:
        decision = whole(self, request, **passes)
        asked.set()
        time.sleep(seconds)
        return decision

    monkeypatch.setattr(Guard, "check_call", slow)
    return asked


async def _change_meanwhile(call: Any, asked: threading.Event, change: Callable[[], None]) -> Any:
    task = asyncio.ensure_future(call)
    while not asked.is_set():
        await asyncio.sleep(0.005)
    change()
    return await task


@pytest.mark.parametrize("wrapper", ["sign_tools", "wrap_callable", "openai", "adk", "claude"])
def test_arguments_changed_while_the_guard_checks_do_not_run(job, monkeypatch, wrapper):
    ran: List[Any] = []

    async def look_up(customer: Any) -> str:
        ran.append(list(customer))
        return "ok"

    given = {"signer": job.first, "guard": job.guard}
    customer = ["C1"]
    call: Callable[[], Any]
    if wrapper == "sign_tools":
        call = lambda: vouch.sign_tools([look_up], **given)[0](customer)  # noqa: E731
    elif wrapper == "wrap_callable":
        signing = CallSigner("t", on_refused="raise", **given)
        call = lambda: wrap_callable(look_up, "look_up", signing)(customer)  # noqa: E731
    elif wrapper == "openai":
        from vouch.integrations.openai import signed_tool

        call = lambda: signed_tool(look_up, **given)(customer)  # noqa: E731
    elif wrapper == "adk":
        from vouch.integrations.adk import VouchIntegrator

        call = lambda: VouchIntegrator(**given).sign_tools([look_up])[0](customer)  # noqa: E731
    else:
        sdk = pytest.importorskip("claude_agent_sdk")
        from vouch.integrations.claude_agent_sdk import sign_tools

        async def body(args: Dict[str, Any]) -> str:
            return await look_up(args["customer"])

        made = sdk.tool("look_up", "A tool.", {"customer": list})(body)
        (tool,) = sign_tools([made], on_refused="raise", **given)
        args = {"customer": customer}
        call = lambda: tool.handler(args)  # noqa: E731
    asked = _slow_guard(monkeypatch)
    with pytest.raises(SigningRefusedError, match="its arguments changed after"):
        asyncio.run(_change_meanwhile(call(), asked, lambda: customer.__setitem__(0, "C2")))
    assert ran == [] and vouch.current_credential() is None


def test_a_name_added_while_the_guard_checks_does_not_run(job, monkeypatch):
    """The Claude Agent SDK, Pydantic AI and Strands hand the tool one dict."""
    sdk = pytest.importorskip("claude_agent_sdk")
    from vouch.integrations.claude_agent_sdk import sign_tools

    ran: List[Any] = []

    async def body(args: Dict[str, Any]) -> Dict[str, Any]:
        ran.append(dict(args))
        return {"content": []}

    made = sdk.tool("look_up", "A tool.", {"customer": str})(body)
    (tool,) = sign_tools([made], on_refused="raise", signer=job.first, guard=job.guard)
    args = {"customer": "C1"}
    asked = _slow_guard(monkeypatch)
    with pytest.raises(SigningRefusedError, match="its arguments changed after"):
        asyncio.run(
            _change_meanwhile(tool.handler(args), asked, lambda: args.update(customer="C2"))
        )
    assert ran == []


def test_arguments_changed_by_on_signed_do_not_run(job):
    ran: List[Any] = []
    customer = ["C1"]
    (tool,) = vouch.sign_tools(
        [ran.append],
        signer=job.first,
        action="look_up",
        on_signed=lambda credential: customer.__setitem__(0, "C2"),
    )
    with pytest.raises(SigningRefusedError):
        tool(customer)
    assert ran == []


# --- the guard's answer --------------------------------------------------------


@pytest.mark.parametrize("answer", [None, True, "yes", 1, {"allowed": True}])
def test_an_answer_that_is_no_decision_refuses_the_call(job, monkeypatch, answer):
    ran: List[Any] = []
    (tool,) = vouch.sign_tools([_tool("look_up", ran)], signer=job.first, guard=job.guard)
    monkeypatch.setattr(Guard, "check_call", lambda self, request, **passes: answer)
    with pytest.raises(
        SigningRefusedError, match="look_up was not run: the guard gave no decision"
    ):
        tool("C1")
    assert ran == [] and vouch.current_credential() is None


def test_only_a_plain_true_lets_a_call_run(job, monkeypatch):
    ran: List[Any] = []
    (tool,) = vouch.sign_tools([_tool("look_up", ran)], signer=job.first, guard=job.guard)
    odd = Decision(allowed="no", reason="odd")  # type: ignore[arg-type]
    monkeypatch.setattr(Guard, "check_call", lambda self, request, **passes: odd)
    with pytest.raises(SigningRefusedError):
        tool("C1")
    assert ran == []


def test_a_cancelled_check_leaves_no_credential_current(job, monkeypatch):
    ran: List[Any] = []

    async def look_up(customer: str) -> None:
        ran.append(customer)

    (tool,) = vouch.sign_tools([look_up], signer=job.first, guard=job.guard)
    asked = _slow_guard(monkeypatch)
    left: List[Any] = []

    async def cancelled() -> None:
        try:
            await tool("C1")
        except asyncio.CancelledError:
            left.append(vouch.current_credential())
            raise

    async def main() -> None:
        task = asyncio.ensure_future(cancelled())
        while not asked.is_set():
            await asyncio.sleep(0.005)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert left == [None] and ran == []


def test_a_counted_call_that_fails_says_that_it_still_counts(job, caplog):
    def look_up(customer: str) -> None:
        raise ConnectionError("the database is down")

    async def alook_up(customer: str) -> None:
        look_up(customer)

    given = {"signer": job.first, "action": "look_up"}
    said = "look_up was let through under its job card before it failed, so the call still counts."
    for fn, run in (
        (look_up, lambda tool: tool("C1")),
        (alook_up, lambda tool: asyncio.run(tool("C1"))),
    ):
        (tool,) = vouch.sign_tools([fn], guard=job.guard, **given)
        caplog.clear()
        with pytest.raises(ConnectionError) as failed:
            run(tool)
        assert str(failed.value) == "the database is down"
        assert said in caplog.text
        if hasattr(failed.value, "add_note"):  # Python 3.11 and later
            assert failed.value.__notes__ == [said]
    assert _used(job, "look_up") == 2
    # No guard here counted this one, so nothing is said about it.
    (tool,) = vouch.sign_tools([look_up], **given)
    with pytest.raises(ConnectionError) as failed:
        tool("C1")
    assert not getattr(failed.value, "__notes__", None)


# --- a lead that keeps its card, and a helper that is made with one ------------


def _plain_call(credential: Any) -> bool:
    return "delegationChain" not in credential["credentialSubject"]


def test_making_a_helper_changes_none_of_the_leads_other_calls(job):
    """All of these worked on 5.0.0, with a lead that had made a helper."""
    other = AgentIdentity(persist=False)
    note = sign_intent("note", target="log", resource="day/1", signer=job.lead)
    same_action = sign_intent("look_up", target="shop", resource="cust/1", signer=job.lead)
    grant = delegate(
        action="read", target="reports", resource="reports", to=other.did, signer=job.lead
    )
    seen: List[Any] = []
    tool_of = {"signer": job.lead, "on_signed": seen.append}
    vouch.sign_tools([lambda customer: None], action="write_note", **tool_of)[0]("C1")
    vouch.sign_tools([_tool("look_up", [])], target="shop", **tool_of)[0]("C1")
    CallSigner("t", signer=job.lead, on_signed=seen.append).sign("write_note", {"text": "x"})
    assert isinstance(grant, dict)
    for made in (note, same_action, grant, *seen):
        assert made["issuer"] == job.lead.did and _plain_call(made)
        assert _suites(made) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def test_the_lead_signs_under_its_card_what_the_card_is_for(job):
    seen: List[Any] = []
    vouch.sign_tools([_tool("look_up", [])], signer=job.lead, on_signed=seen.append)[0]("C1")
    assert not _plain_call(seen[0])
    # With a guard here, a call that is off the card does not run.
    ran: List[Any] = []
    (tool,) = vouch.sign_tools([ran.append], action="drop", signer=job.lead, guard=job.guard)
    with pytest.raises(SigningRefusedError):
        tool("C1")
    assert ran == []


@pytest.mark.parametrize("who", ["first", "replica"])
def test_a_helper_signs_nothing_outside_its_grant(job, who):
    agent = job.first if who == "first" else issue_replica_identity(job.first)[0]
    with pytest.raises(ValueError):
        sign_intent("note", target="log", resource="day/1", signer=agent)
    with pytest.raises(ValueError):
        delegate(action="read", target="r", resource="r", to=job.owner.did, signer=agent)
    with pytest.raises(SigningRefusedError):
        vouch.sign_tools([lambda customer: None], action="note", signer=agent)[0]("C1")


def test_a_replica_under_no_card_signs_as_before_and_under_its_grant_when_given(kind):
    """As on 5.0.0: its grant is for ``replica.sign``, until you pass it."""
    parent = AgentIdentity(persist=False)
    ran: List[Any] = []
    replica, grant = issue_replica_identity(
        parent, action="send_email", target="mail", resource="mail/asha"
    )
    seen: List[Any] = []
    on = {"signer": replica, "resource": "mail/{to}", "on_signed": seen.append}
    (plain,) = kind.sign([kind.make(_send_email(ran))], **on)
    kind.run(plain, {"to": "bob"})
    assert seen[0]["issuer"] == replica.did and _plain_call(seen[0])
    (granted,) = kind.sign([kind.make(_send_email(ran))], parent_credential=grant, **on)
    kind.run(granted, {"to": "asha"})
    (link,) = seen[1]["credentialSubject"]["delegationChain"]
    assert link["parentCredential"] == grant
    assert "was not run" in _said(kind, granted, {"to": "bob"})
    assert len(ran) == len(seen) == 2


def test_a_replica_of_a_helper_works_under_the_card(job, kind):
    ran: List[Any] = []
    # The lead's grant names the helper's key, so its grant needs both proofs.
    single, _ = issue_replica_identity(job.first, post_quantum=False)
    (tool,) = kind.sign([kind.make(_send_email(ran))], signer=single, guard=job.guard)
    assert "was not run" in _said(kind, tool, {"to": "asha@acme.com"}) and not ran
    replica, _ = issue_replica_identity(job.first)
    (tool,) = kind.sign([kind.make(_send_email(ran))], signer=replica, guard=job.guard)
    kind.run(tool, {"to": "asha@acme.com"})
    assert len(ran) == 1
    assert "was not run" in _said(kind, tool, {"to": "asha@acme.com"})


def test_sign_intent_signs_a_helpers_call_as_sign_call_does(job):
    theirs = job.first.sign_call("look_up", customer="C1")["credential"]
    resource = theirs["credentialSubject"]["intent"]["resource"]
    for who in (job.first, job.lead):
        made = sign_intent("look_up", target=TARGET, resource=resource, signer=who)
        assert _suites(made) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
        call = {"action": "look_up", "arguments": {"customer": "C1"}, "credential": made}
        assert job.guard.check_call(call).allowed
    one = sign_intent(
        "look_up", target=TARGET, resource=resource, signer=job.first, post_quantum=False
    )
    assert _suites(one) == ["eddsa-jcs-2022"]
    with pytest.raises(ValueError, match="post_quantum is True or False"):
        sign_intent("look_up", target=TARGET, resource=resource, post_quantum="no")


def test_delegate_gives_the_chain_when_a_helper_hands_on_its_grant(job):
    on_card = {"target": TARGET, "resource": job.card["credentialSubject"]["intent"]["resource"]}
    for who in (job.first, job.lead):
        worker = AgentIdentity(persist=False)
        chain = delegate(action="look_up", to=worker.agent_line, signer=who, **on_card)
        assert isinstance(chain, list) and chain[0] == job.card
        call = worker.sign_call("look_up", customer="C1", parent_credential=chain)
        assert job.guard.check_call(call).allowed
    with pytest.raises(ValueError):  # not one of the actions this helper has
        delegate(action="deploy", to=job.owner.did, signer=job.first, **on_card)
