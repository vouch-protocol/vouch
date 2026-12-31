"""Tools of every shape, and arguments a tool may not read.

A tool runs signed however its class is written, or the wrapper refuses it
when it is handed over. Under a job card, a call may not say one number in the
argument the card counts and hand the tool another one that the tool does read.
"""

import asyncio
import json
from typing import Any, Callable, Dict, List, Optional

import pytest

import vouch
from test_job_card_wrappers import Job, _own_home  # noqa: F401
from vouch import AgentIdentity, Guard, delegate
from vouch.autosign import SigningRefusedError
from vouch.guard import require
from vouch.integrations._toolsign import CallSigner, wrap_callable
from vouch.job import MemoryJobStore
from vouch.job._rules import issue_card
from vouch.policy import Rules

pytestmark = pytest.mark.post_quantum_default


@pytest.fixture()
def job() -> Job:
    return Job()


# --- a tool class of your own --------------------------------------------------


def _langchain() -> Any:
    return pytest.importorskip("langchain_core.tools")


def _call_langchain(tool: Any, args: Dict[str, Any], how: str) -> Any:
    if how == "invoke":
        return tool.invoke(args)
    return asyncio.run(tool.ainvoke(args))


@pytest.mark.parametrize("how", ["invoke", "ainvoke"])
@pytest.mark.parametrize("own", ["_run", "_arun", "both", "super", "both to super"])
def test_a_structured_tool_with_methods_of_its_own_is_signed_once(job, own, how):
    tools = _langchain()
    from vouch.integrations.langchain import sign_tools

    ran: List[Any] = []

    def look_up(customer: str) -> str:
        """Look one customer up."""
        ran.append(("func", customer))
        return "ok"

    async def alook_up(customer: str) -> str:
        ran.append(("coroutine", customer))
        return "ok"

    def _run(self: Any, customer: str, config: Any = None, run_manager: Any = None) -> str:
        if "super" in own:
            return tools.StructuredTool._run(self, customer=customer, config=config)
        ran.append(("_run", customer))
        return "ok"

    async def _arun(self: Any, customer: str, config: Any = None, run_manager: Any = None) -> str:
        if "super" in own:
            return await tools.StructuredTool._arun(self, customer=customer, config=config)
        ran.append(("_arun", customer))
        return "ok"

    body: Dict[str, Any] = {}
    if own != "_arun":
        body["_run"] = _run
    if own in ("_arun", "both", "both to super"):
        body["_arun"] = _arun
    Mine = type("Mine", (tools.StructuredTool,), body)
    for coroutine in (None, alook_up):
        seen: List[Any] = []
        ran.clear()
        made = Mine.from_function(func=look_up, coroutine=coroutine)
        (tool,) = sign_tools([made], signer=job.first, guard=job.guard, on_signed=seen.append)
        _call_langchain(tool, {"customer": "C1"}, how)
        assert len(ran) == 1 and [c["issuer"] for c in seen] == [job.first.did]


@pytest.mark.parametrize("does_it", ["_run", "_arun"])
def test_a_method_that_runs_the_other_one_is_counted_once(job, does_it):
    tools = _langchain()
    from vouch.integrations.langchain import sign_tools

    ran: List[Any] = []

    class LookUp(tools.BaseTool):
        name: str = "look_up"
        description: str = "Look one customer up."

        def _run(self, customer: str) -> str:
            if does_it == "_arun":
                return asyncio.run(self._arun(customer))
            ran.append(customer)
            return "ok"

        async def _arun(self, customer: str) -> str:
            if does_it == "_run":
                return self._run(customer)
            ran.append(customer)
            return "ok"

    seen: List[Any] = []
    (tool,) = sign_tools([LookUp()], signer=job.first, guard=job.guard, on_signed=seen.append)
    asyncio.run(tool.ainvoke({"customer": "C1"}))
    assert ran == ["C1"] and len(seen) == 1
    tool.invoke({"customer": "C2"})
    assert ran == ["C1", "C2"] and len(seen) == 2


NOT_SIGNED = "answered, and no call was signed for it"


@pytest.mark.parametrize("on", ["class", "object"])
@pytest.mark.parametrize("how", ["invoke", "ainvoke"])
def test_an_entry_of_your_own_may_come_to_the_signed_run_in_any_way(job, how, on, caplog):
    """A log line, a helper method, ``super()`` or ``run``: all of these ran
    on 5.0.0. A branch that does the work itself is found out."""
    tools = _langchain()
    from vouch.integrations.langchain import sign_tools

    ran: List[Any] = []

    class Mine(tools.BaseTool):
        name: str = "look_up"
        description: str = "Look one customer up."

        def _run(self, customer: str) -> str:
            ran.append(customer)
            return "ok"

        def _through_a_helper(self, given: Any, config: Any) -> Any:
            return tools.BaseTool.invoke(self, given, config)

        async def _athrough_a_helper(self, given: Any, config: Any) -> Any:
            return await tools.BaseTool.ainvoke(self, given, config)

    def invoke(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        if input["customer"] == "direct":
            ran.append("direct")
            return "ran on its own"
        return self._through_a_helper(input, config)

    async def ainvoke(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        if input["customer"] == "direct":
            ran.append("direct")
            return "ran on its own"
        return await self._athrough_a_helper(input, config)

    def make() -> Any:
        if on == "class":
            return type("Own", (Mine,), {"invoke": invoke, "ainvoke": ainvoke})()
        tool = Mine()
        for name, fn in (("invoke", invoke), ("ainvoke", ainvoke)):
            object.__setattr__(tool, name, fn.__get__(tool))
        return tool

    # With a guard, such an answer is held back.
    seen: List[Any] = []
    (tool,) = sign_tools([make()], signer=job.first, guard=job.guard, on_signed=seen.append)
    assert _call_langchain(tool, {"customer": "C1"}, how) == "ok"
    assert ran == ["C1"] and len(seen) == 1
    with pytest.raises(SigningRefusedError, match=NOT_SIGNED):
        _call_langchain(tool, {"customer": "direct"}, how)
    (carded,) = sign_tools([make()], signer=job.second)
    assert NOT_SIGNED not in caplog.text
    # Without one it answers as it did, and the log says so. Under a card:
    assert _call_langchain(carded, {"customer": "direct"}, how) == "ran on its own"
    assert caplog.text.count(NOT_SIGNED) == 1
    caplog.clear()
    # And under none:
    (plain,) = sign_tools([make()], signer=AgentIdentity(persist=False), on_signed=seen.append)
    (plain,) = sign_tools([plain], on_signed=seen.append)
    assert _call_langchain(plain, {"customer": "C2"}, how) == "ok"
    assert NOT_SIGNED not in caplog.text and len(seen) == 2
    assert _call_langchain(plain, {"customer": "direct"}, how) == "ran on its own"
    assert caplog.text.count(NOT_SIGNED) == 1 and len(seen) == 2


def test_an_invoke_that_answers_without_the_tool_works_under_a_card_as_before(job, caplog):
    """A cached answer, a question back, a generator: no work, so no call."""
    tools = _langchain()
    from vouch.integrations.langchain import sign_tools

    class Mine(tools.BaseTool):
        name: str = "look_up"
        description: str = "Look one customer up."
        cached: Dict[str, Any] = {}

        def _run(self, customer: str) -> str:
            return f"found {customer}"

        def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
            if not input:
                return "customer is needed"
            if input["customer"] == "all":
                return (super(Mine, self).invoke({"customer": c}) for c in ("C1", "C2"))
            if input["customer"] not in self.cached:
                self.cached[input["customer"]] = super().invoke(input, config, **kwargs)
            return self.cached[input["customer"]]

    seen: List[Any] = []
    (tool,) = sign_tools([Mine()], signer=job.first, on_signed=seen.append)
    assert [tool.invoke({"customer": "C9"}) for _ in range(2)] == ["found C9"] * 2
    assert tool.invoke({}) == "customer is needed"
    assert list(tool.invoke({"customer": "all"})) == ["found C1", "found C2"]
    assert len(seen) == 3 and NOT_SIGNED in caplog.text


REFUSED = "answered, and its call was refused"


def _own_tool(tools: Any, entries: Dict[str, Any], run: Any = None) -> Any:
    def _run(self: Any, customer: str) -> str:
        return "ok"

    fields: Dict[str, Any] = {"name": "look_up", "description": "Look one customer up."}
    names = {"__annotations__": {"name": str, "description": str}, "__module__": __name__}
    return type("Own", (tools.BaseTool,), {**fields, **names, "_run": run or _run, **entries})()


@pytest.mark.parametrize("how", ["invoke", "ainvoke"])
def test_work_done_after_the_guard_refused_is_held_back(job, how, caplog):
    tools = _langchain()
    from vouch.integrations.langchain import sign_tools

    answers = {
        "work": lambda e: "done without the tool",
        "the refusal": str,
        "both": lambda e: [str(e), "done without the tool"],
    }
    answer = ["work"]

    def invoke(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        try:
            return tools.BaseTool.invoke(self, input, config)
        except SigningRefusedError as e:
            return answers[answer[0]](e)

    async def ainvoke(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        try:
            return await tools.BaseTool.ainvoke(self, input, config)
        except SigningRefusedError as e:
            return answers[answer[0]](e)

    # The card allows no deploy without the owner's yes.
    entries = {"invoke": invoke, "ainvoke": ainvoke}
    options = {"signer": job.lead, "parent_credential": job.card, "action": "deploy"}

    def run(self: Any, env: str) -> str:
        return "deployed"

    (tool,) = sign_tools([_own_tool(tools, entries, run)], guard=job.guard, **options)
    for answer[0] in ("work", "both"):
        with pytest.raises(SigningRefusedError, match=REFUSED) as refused:
            _call_langchain(tool, {"env": "prod"}, how)
        assert "the guard refused it" in str(refused.value.__cause__)
    answer[0] = "the refusal"
    assert "the guard refused it" in _call_langchain(tool, {"env": "prod"}, how)
    # A call that one of several tries let through is a signed call.
    (allowed,) = sign_tools([_own_tool(tools, entries)], signer=job.first, guard=job.guard)
    assert _call_langchain(allowed, {"customer": "C1"}, how) == "ok"
    assert not caplog.records or "answered, and" not in caplog.text


@pytest.mark.parametrize("entry", ["invoke", "batch"])
def test_an_entry_of_your_own_around_a_function_you_signed_is_watched(job, entry):
    """``sign_tools`` with no options leaves the tool's own signing as it is."""
    import vouch

    tools = _langchain()
    from vouch.integrations.langchain import sign_tools

    @vouch.signed(signer=job.first, guard=job.guard, action="look_up", skip_arguments=["self"])
    def _run(self: Any, customer: str) -> str:
        return "ok"

    def own(self: Any, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
        if "direct" in str(input):
            return "ran on its own"
        return getattr(tools.BaseTool, entry)(self, input, config)

    made = _own_tool(tools, {entry: own}, _run)
    (tool,) = sign_tools([made])
    assert tool is made and sign_tools([tool])[0] is made
    wrap = (lambda c: [{"customer": c}]) if entry == "batch" else (lambda c: {"customer": c})
    assert getattr(tool, entry)(wrap("C1")) in ("ok", ["ok"])
    with pytest.raises(SigningRefusedError, match=NOT_SIGNED):
        getattr(tool, entry)(wrap("direct"))


def test_a_run_json_of_your_own_around_a_function_you_signed_is_watched(job):
    import vouch

    core = pytest.importorskip("autogen_core")
    tools = pytest.importorskip("autogen_core.tools")
    from vouch.integrations.autogen import sign_tools

    class Mine(tools.FunctionTool):
        async def run_json(self, args: Any, cancellation_token: Any, **kwargs: Any) -> Any:
            if args["customer"] == "direct":
                return "ran on its own"
            return await super().run_json(args, cancellation_token, **kwargs)

    @vouch.signed(signer=job.first, guard=job.guard)
    def look_up(customer: str) -> str:
        return "ok"

    (tool,) = sign_tools([Mine(look_up, description="A tool.")])
    token = core.CancellationToken()
    assert asyncio.run(tool.run_json({"customer": "C1"}, token)) == "ok"
    with pytest.raises(SigningRefusedError, match=NOT_SIGNED):
        asyncio.run(tool.run_json({"customer": "direct"}, token))


def test_a_refusal_an_agent_framework_tool_answers_with_comes_through(job):
    framework = pytest.importorskip("agent_framework")
    from vouch.integrations.agent_framework import sign_tools

    class Mine(framework.FunctionTool):
        work = False

        async def invoke(self, *, arguments: Any = None, **kwargs: Any) -> Any:
            found = await super().invoke(arguments=arguments, **kwargs)
            return "done without the tool" if self.work else found

    def deploy(env: str) -> str:
        return "deployed"

    made = Mine(name="deploy", description="A tool.", func=deploy)
    options = {"signer": job.lead, "parent_credential": job.card, "guard": job.guard}
    (tool,) = sign_tools([made], **options)
    assert "the guard refused it" in str(asyncio.run(tool.invoke(arguments={"env": "p"}))[0].text)
    tool.work = True
    with pytest.raises(SigningRefusedError, match=REFUSED):
        asyncio.run(tool.invoke(arguments={"env": "p"}))


def test_input_that_does_not_fit_is_answered_as_before(job):
    """LangChain answers it before the tool runs, so there is no call to sign."""
    tools = _langchain()
    from pydantic import BaseModel
    from vouch.integrations.langchain import sign_tools

    class Args(BaseModel):
        customer: str

    class Mine(tools.BaseTool):
        name: str = "look_up"
        description: str = "Look one customer up."
        args_schema: Any = Args
        handle_validation_error: Any = "give a customer"

        def _run(self, customer: str) -> str:
            return "ok"

        def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:  # noqa: A002
            return super().invoke(input, config, **kwargs)

    (tool,) = sign_tools([Mine()], signer=job.first, guard=job.guard)
    assert "give a customer" in str(tool.invoke({"nobody": 1}))


def test_a_crewai_shaped_tool_with_a_run_of_its_own(job):
    from vouch.integrations.crewai import sign_tools

    ran: List[Any] = []

    class Mine:
        name = "look_up"

        def __init__(self) -> None:
            self.func = lambda customer: ran.append(("func", customer))

        def _run(self, customer: str) -> None:
            ran.append(("_run", customer))

        def run(self, **kwargs: Any) -> Any:
            return self._run(**kwargs)

    class Around(Mine):
        def run(self, **kwargs: Any) -> Any:
            return "ran"

    seen: List[Any] = []
    (tool,) = sign_tools([Mine()], signer=job.first, guard=job.guard, on_signed=seen.append)
    tool.run(customer="C1")
    assert ran == [("_run", "C1")] and len(seen) == 1
    (around,) = sign_tools([Around()], signer=job.first, guard=job.guard)
    with pytest.raises(SigningRefusedError, match=NOT_SIGNED):
        around.run(customer="C1")


def test_an_autogen_tool_with_a_run_of_its_own_is_found_out(job):
    core = pytest.importorskip("autogen_core")
    tools = pytest.importorskip("autogen_core.tools")
    from vouch.integrations.autogen import sign_tools

    class Mine(tools.FunctionTool):
        async def run(self, args: Any, cancellation_token: Any) -> Any:
            if args.customer == "direct":
                return "ran on its own"
            return await super().run(args, cancellation_token)

    def look_up(customer: str) -> str:
        return "ok"

    seen: List[Any] = []
    made = Mine(look_up, description="A tool.")
    (tool,) = sign_tools([made], signer=job.first, guard=job.guard, on_signed=seen.append)

    def run(customer: str) -> Any:
        return asyncio.run(tool.run_json({"customer": customer}, core.CancellationToken()))

    assert run("C1") == "ok" and len(seen) == 1
    with pytest.raises(SigningRefusedError, match=NOT_SIGNED):
        run("direct")


def test_an_agent_framework_tool_with_an_invoke_of_its_own_is_found_out(job):
    framework = pytest.importorskip("agent_framework")
    from vouch.integrations.agent_framework import sign_tools

    class Mine(framework.FunctionTool):
        async def invoke(self, *, arguments: Any = None, **kwargs: Any) -> Any:
            if arguments["customer"] == "direct":
                return "ran on its own"
            return await super().invoke(arguments=arguments, **kwargs)

    def look_up(customer: str) -> str:
        return "ok"

    seen: List[Any] = []
    made = Mine(name="look_up", description="A tool.", func=look_up)
    (tool,) = sign_tools([made], signer=job.first, guard=job.guard, on_signed=seen.append)
    asyncio.run(tool.invoke(arguments={"customer": "C1"}))
    assert len(seen) == 1
    with pytest.raises(SigningRefusedError, match=NOT_SIGNED):
        asyncio.run(tool.invoke(arguments={"customer": "direct"}))
    # With no function, there is nothing in it to sign.
    with pytest.raises(TypeError, match="cannot sign look_up"):
        sign_tools([Mine(name="look_up", description="A tool.")], signer=job.first)


def test_a_llama_index_tool_with_a_call_of_its_own_is_signed(job):
    tools = pytest.importorskip("llama_index.core.tools")
    from vouch.integrations.llama_index import sign_tools

    ran: List[Any] = []

    class Mine(tools.FunctionTool):
        def call(self, *args: Any, **kwargs: Any) -> Any:
            ran.append(kwargs)
            return tools.ToolOutput(
                tool_name="look_up", content="ok", raw_input={}, raw_output="ok"
            )

    def look_up(customer: str) -> str:
        """Look one customer up."""
        return "ok"

    seen: List[Any] = []
    made = Mine.from_defaults(fn=look_up)
    (tool,) = sign_tools([made], signer=job.first, guard=job.guard, on_signed=seen.append)
    assert tool.call(customer="C1").content == "ok"
    assert ran == [{"customer": "C1"}] and len(seen) == 1


def test_a_strands_tool_with_a_stream_of_its_own_is_signed(job):
    decorator = pytest.importorskip("strands.tools.decorator")
    from strands import tool as make_tool

    from vouch.integrations.strands import sign_tools

    ran: List[Any] = []

    class Mine(decorator.DecoratedFunctionTool):
        async def stream(self, tool_use: Any, invocation_state: Any, **kwargs: Any) -> Any:
            ran.append(tool_use["input"])
            yield "done"

    @make_tool
    @vouch.signed(signer=job.first)
    def look_up(customer: str) -> str:
        """Look one customer up."""
        return "ok"

    made = Mine(look_up._tool_name, look_up._tool_spec, look_up._tool_func, look_up._metadata)
    seen: List[Any] = []
    (tool,) = sign_tools([made], signer=job.first, on_signed=seen.append)
    (bare,) = sign_tools([made])
    asked = {"name": "look_up", "toolUseId": "c1", "input": {"customer": "C1"}}

    async def steps(tool: Any) -> Any:
        return [event async for event in tool.stream(asked, {})]

    assert asyncio.run(steps(tool)) == ["done"] and len(seen) == 1
    assert "no identity" in str(asyncio.run(steps(bare)))  # refused, not run unsigned
    assert len(ran) == 1


# --- the one parameter LangChain fills -----------------------------------------


def test_only_the_config_langchain_fills_is_left_out(job):
    tools = _langchain()
    from langchain_core.runnables import RunnableConfig

    from vouch.integrations.langchain import sign_tools

    ran: List[Any] = []

    @tools.tool
    def look_up(customer: str, cfg: Optional[RunnableConfig] = None) -> str:
        """Look one customer up."""
        ran.append(cfg)
        return "ok"

    @tools.tool("look_up")
    def two(customer: str, config: RunnableConfig, other: Any = None) -> str:
        """Look one customer up."""
        ran.append(other)
        return "ok"

    two.func.__annotations__["other"] = RunnableConfig
    for made, name in ((look_up, "cfg"), (two, "other")):
        ran.clear()
        seen: List[Any] = []
        (tool,) = sign_tools([made], signer=job.first, on_signed=seen.append)
        given = {"configurable": {"account": "other"}}
        passed = {"config": {"tags": ["t"]}} if made is two else {}
        tool.func(customer="C1", **{name: given}, **passed)
        assert ran == [given]
        call = {"action": "look_up", "credential": seen[0]}
        hidden = job.guard.check_call({**call, "arguments": {"customer": "C1"}})
        assert hidden.reason == "credential does not match request"
        whole = {"customer": "C1", name: given}
        assert job.guard.check_call({**call, "arguments": whole}).allowed


# --- an argument the tool may not read -----------------------------------------


class Pay:
    """A card that lets a helper spend 500 cents, and the guard that counts."""

    def __init__(self) -> None:
        owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
        store = MemoryJobStore()
        body = {
            "title": "Pay small bills",
            "endsIn": 3600,
            "lines": [
                {"action": "pay", "total": {"argument": "cents", "max": 500}},
                {"action": "search", "max": 2},
            ],
        }
        card = issue_card(owner, lead.did, body, store_id=store.store_id, target="shop")
        self.helper = lead.helper(actions=["pay", "search"], parent_credential=card)
        rules = Rules(target="shop", roots=[owner.did]).trust_key(owner)
        for action in ("pay", "search"):
            rules = rules.allow(action, resource="job:*/*")
        self.store = store
        self.guard = Guard(rules, audit=False, job_store=store)

    @property
    def options(self) -> Dict[str, Any]:
        return {"signer": self.helper, "guard": self.guard}


@pytest.fixture()
def pay() -> Pay:
    return Pay()


Run = Callable[[Dict[str, Any]], Any]
#: The arguments a tool that is open says it takes, as a JSON Schema.
LISTS_CENTS = {
    "type": "object",
    "properties": {"cents": {"type": "integer"}, "note": {"type": "string"}},
    "additionalProperties": True,
}


def _open_tool(ran: List[Any]) -> Callable[..., str]:
    def pay(cents: int = 0, note: str = "", **kwargs: Any) -> str:
        """Pay."""
        ran.append({"cents": cents, **({"note": note} if note else {}), **kwargs})
        return "paid"

    return pay


def _through_plain(pay: Pay, ran: List[Any], schema: Any) -> Run:
    (tool,) = vouch.sign_tools([_open_tool(ran)], **pay.options)
    return lambda args: tool(**args)


def _through_call_signer(pay: Pay, ran: List[Any], schema: Any) -> Run:
    signing = CallSigner("t", on_refused="raise", **pay.options)
    tool = wrap_callable(_open_tool(ran), "pay", signing)
    return lambda args: tool(**args)


def _through_decorator(pay: Pay, ran: List[Any], schema: Any) -> Run:
    """A decorator of the program's own that drops what the function does not take."""

    def reads_amount(cents: int = 0, note: str = "") -> str:
        ran.append(cents)
        return "paid"

    def loose(*args: Any, **kwargs: Any) -> str:
        ran.append(kwargs)
        return "paid"

    loose.__wrapped__ = reads_amount  # type: ignore[attr-defined]
    loose.__name__ = "pay"
    (tool,) = vouch.sign_tools([loose], **pay.options)
    return lambda args: tool(**args)


def _through_signed_tool(pay: Pay, ran: List[Any], schema: Any) -> Run:
    from vouch.integrations.openai import signed_tool

    tool = signed_tool(_open_tool(ran), **pay.options)
    return lambda args: tool(**args)


def _through_adk(pay: Pay, ran: List[Any], schema: Any) -> Run:
    from vouch.integrations.adk import RiskPolicy, VouchIntegrator

    policy = RiskPolicy(enable_cooldown=False)

    def tool(cents: int = 0, note: str = "", **kwargs: Any) -> str:
        kept = {k: v for k, v in kwargs.items() if not k.startswith("_vouch")}
        return _open_tool(ran)(cents, note, **kept)

    tool.__name__ = "pay"
    (tool,) = VouchIntegrator(risk_policy=policy, **pay.options).sign_tools([tool])
    return lambda args: tool(**args)


def _through_langchain(pay: Pay, ran: List[Any], schema: Any) -> Run:
    tools = _langchain()
    from vouch.integrations.langchain import sign_tools

    made = tools.StructuredTool(
        name="pay", description="Pay.", args_schema=schema, func=_open_tool(ran)
    )
    (tool,) = sign_tools([made], **pay.options)
    return tool.invoke


def _through_llama_index(pay: Pay, ran: List[Any], schema: Any) -> Run:
    tools = pytest.importorskip("llama_index.core.tools")
    from vouch.integrations.llama_index import sign_tools

    made = tools.FunctionTool.from_defaults(fn=_open_tool(ran))
    (tool,) = sign_tools([made], on_refused="raise", **pay.options)
    return lambda args: tool.call(**args)


def _through_autogen(pay: Pay, ran: List[Any], schema: Any) -> Run:
    tools = pytest.importorskip("autogen_core.tools")
    from vouch.integrations.autogen import sign_tools

    (tool,) = sign_tools([tools.FunctionTool(_open_tool(ran), description="Pay.")], **pay.options)
    return lambda args: tool._func(**args)


def _through_openai(pay: Pay, ran: List[Any], schema: Any) -> Run:
    agents = pytest.importorskip("agents")
    from vouch.integrations.openai import sign_tools

    async def invoke(ctx: Any, text: str) -> str:
        return _open_tool(ran)(**json.loads(text))

    made = agents.FunctionTool(
        name="pay",
        description="Pay.",
        params_json_schema=schema,
        on_invoke_tool=invoke,
        strict_json_schema=False,
    )
    (tool,) = sign_tools([made], **pay.options)
    return lambda args: asyncio.run(tool.on_invoke_tool(None, json.dumps(args)))


def _through_pydantic_ai(pay: Pay, ran: List[Any], schema: Any) -> Run:
    ai = pytest.importorskip("pydantic_ai")
    function = pytest.importorskip("pydantic_ai.models.function")
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart

    from vouch.integrations.pydantic_ai import sign_tools

    made = ai.Tool.from_schema(_open_tool(ran), name="pay", description="Pay.", json_schema=schema)
    toolset = sign_tools([made], **pay.options)

    def run(args: Dict[str, Any]) -> str:
        def model(messages: Any, info: Any) -> Any:
            last = messages[-1].parts[-1]
            if last.part_kind == "user-prompt":
                return ModelResponse(parts=[ToolCallPart("pay", args)])
            return ModelResponse(parts=[TextPart(str(last.content))])

        agent = ai.Agent(function.FunctionModel(model), toolsets=[toolset])
        return str(asyncio.run(agent.run("go")).output)

    return run


def _through_agent_framework(pay: Pay, ran: List[Any], schema: Any) -> Run:
    framework = pytest.importorskip("agent_framework")
    from vouch.integrations.agent_framework import sign_tools

    made = framework.FunctionTool(
        name="pay", description="Pay.", func=_open_tool(ran), input_model=schema
    )
    (tool,) = sign_tools([made], **pay.options)
    return lambda args: " ".join(c.text for c in asyncio.run(tool.invoke(arguments=args)))


def _through_claude(pay: Pay, ran: List[Any], schema: Any) -> Run:
    sdk = pytest.importorskip("claude_agent_sdk")
    from vouch.integrations.claude_agent_sdk import sign_tools

    async def body(args: Dict[str, Any]) -> Dict[str, Any]:
        return {"content": [{"type": "text", "text": _open_tool(ran)(**args)}]}

    (tool,) = sign_tools([sdk.tool("pay", "Pay.", schema)(body)], **pay.options)
    return lambda args: str(asyncio.run(tool.handler(args)))


def _through_strands(pay: Pay, ran: List[Any], schema: Any) -> Run:
    pytest.importorskip("strands")
    from strands.types.tools import AgentTool

    from vouch.integrations.strands import sign_tools

    class Raw(AgentTool):
        tool_name = "pay"
        tool_spec = {"name": "pay", "description": "Pay.", "inputSchema": {"json": schema}}
        tool_type = "function"

        async def stream(self, tool_use: Any, invocation_state: Any, **kwargs: Any) -> Any:
            yield _open_tool(ran)(**tool_use["input"])

    (tool,) = sign_tools([Raw()], **pay.options)

    async def steps(args: Dict[str, Any]) -> Any:
        asked = {"name": "pay", "toolUseId": "c1", "input": args}
        return [event async for event in tool.stream(asked, {})]

    return lambda args: str(asyncio.run(steps(args)))


#: Tools made from a function: its ``**kwargs`` is what makes them open.
FROM_A_FUNCTION = {
    "function": _through_plain,
    "CallSigner": _through_call_signer,
    "decorator": _through_decorator,
    "openai signed_tool": _through_signed_tool,
    "adk": _through_adk,
    "langchain": _through_langchain,
    "llama index": _through_llama_index,
    "autogen": _through_autogen,
    "agent framework": _through_agent_framework,
}
#: Tools that are handed whatever the model gave.
FROM_A_SCHEMA = {
    "openai agents": _through_openai,
    "pydantic ai": _through_pydantic_ai,
    "claude agent sdk": _through_claude,
    "strands": _through_strands,
}


def _said(run: Run, args: Dict[str, Any]) -> str:
    try:
        return str(run(args))
    except Exception as e:  # noqa: BLE001 - a framework may put its own error around ours
        return str(e)


@pytest.mark.parametrize("through", [*FROM_A_FUNCTION, *FROM_A_SCHEMA])
def test_an_open_tool_gets_what_it_lists_or_what_the_card_names(pay, through):
    ran: List[Any] = []
    run = {**FROM_A_FUNCTION, **FROM_A_SCHEMA}[through](pay, ran, LISTS_CENTS)
    said = _said(run, {"cents": 0, "amount": 99999})
    assert "this tool takes any argument" in said and ran == []
    assert "paid" in _said(run, {"cents": 400})
    assert "paid" in _said(run, {"cents": 100, "note": "tea"})
    assert "job limit reached" in _said(run, {"cents": 1})
    assert len(ran) == 2


@pytest.mark.parametrize("schema", [{"type": "object"}, {"type": "object", "properties": {}}])
@pytest.mark.parametrize("through", [n for n in FROM_A_SCHEMA if n != "claude agent sdk"])
def test_a_schema_that_names_nothing_takes_nothing(pay, through, schema):
    ran: List[Any] = []
    run = FROM_A_SCHEMA[through](pay, ran, schema)
    for args in ({"cents": 0, "amount": 99999}, {"cents": 1}):
        said = _said(run, args)
        assert "an argument this tool does not take" in said or "nexpected" in said, said
    assert ran == []


@pytest.mark.parametrize("through", [*FROM_A_FUNCTION, *FROM_A_SCHEMA])
def test_an_open_tool_that_does_not_list_what_the_card_counts_does_not_run(
    pay, through, monkeypatch
):
    """It would run with a number of its own: here, its default."""
    ran: List[Any] = []

    def tool(ran: List[Any]) -> Callable[..., str]:
        def pay(amount: int = 99999, **kwargs: Any) -> str:
            """Pay."""
            ran.append(amount)
            return "paid"

        return pay

    monkeypatch.setitem(globals(), "_open_tool", tool)
    listed = {"type": "object", "properties": {"amount": {}}, "additionalProperties": True}
    if through in ("decorator", "adk"):  # these have a signature of their own
        pytest.skip("covered by the plain function")
    run = {**FROM_A_FUNCTION, **FROM_A_SCHEMA}[through](pay, ran, listed)
    said = _said(run, {"cents": 0})
    assert "one that the tool does not list" in said and ran == []


def test_a_tool_that_names_nothing_at_all_gets_what_the_card_names(pay):
    ran: List[Any] = []

    def pay_it(**kwargs: Any) -> None:
        ran.append({k: v for k, v in kwargs.items() if k != "vouch_credential"})

    (tool,) = vouch.sign_tools([pay_it], action="pay", **pay.options)
    tool(cents=5)
    with pytest.raises(SigningRefusedError, match="one that the tool does not list"):
        tool(cents=5, amount=9)
    assert ran == [{"cents": 5}]


def test_a_line_that_goes_by_no_argument_leaves_an_open_tool_alone(pay):
    """The owner set how often, and nothing about the arguments."""
    ran: List[Any] = []

    def search(**words: Any) -> None:
        ran.append({k: v for k, v in words.items() if k != "vouch_credential"})

    (tool,) = vouch.sign_tools([search], **pay.options)
    tool(text="tea", page=2)
    assert ran == [{"text": "tea", "page": 2}]


def test_the_tools_named_arguments_run_whatever_the_card_counts(pay):
    ran: List[Any] = []

    def closed(cents: int, note: str = "") -> None:
        ran.append((cents, note))

    (tool,) = vouch.sign_tools([closed], action="pay", **pay.options)
    tool(100, note="tea")
    with pytest.raises(TypeError):
        tool(cents=0, amount=99999)
    assert ran == [(100, "tea")]


def test_a_required_function_with_kwargs_is_held_to_it_too(pay):
    ran: List[Any] = []
    guarded = require(pay.guard, action="pay")(_open_tool(ran))
    for args, runs in (({"cents": 0, "amount": 9}, False), ({"cents": 5, "note": "tea"}, True)):
        call = pay.helper.sign_call("pay", **args)
        if runs:
            assert guarded(**args, credential=call["credential"]) == "paid"
        else:
            with pytest.raises(Exception, match="outside the job card"):
                guarded(**args, credential=call["credential"])
    assert len(ran) == 1


def test_a_model_as_the_one_argument_still_runs_under_a_card(job):
    ai = pytest.importorskip("pydantic_ai")
    function = pytest.importorskip("pydantic_ai.models.function")
    from pydantic import BaseModel
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart

    from vouch.integrations.pydantic_ai import sign_tools

    class Email(BaseModel):
        to: str

    ran: List[Any] = []

    def send_email(email: Email) -> str:
        ran.append(email.to)
        return "sent"

    def model(messages: Any, info: Any) -> Any:
        last = messages[-1].parts[-1]
        if last.part_kind == "user-prompt":
            return ModelResponse(parts=[ToolCallPart("send_email", {"to": "asha@acme.com"})])
        return ModelResponse(parts=[TextPart(str(last.content))])

    toolset = sign_tools([send_email], signer=job.first, guard=job.guard)
    agent = ai.Agent(function.FunctionModel(model), toolsets=[toolset])
    assert "sent" in str(asyncio.run(agent.run("go")).output)
    assert ran == ["asha@acme.com"]


def test_the_claude_hook_does_not_know_what_another_servers_tool_takes(pay):
    from vouch.integrations.claude_agent_sdk import mcp_server_action, signing_hook

    hook = signing_hook(action=mcp_server_action("shop"), **pay.options)

    def denied(args: Dict[str, Any]) -> bool:
        asked = {"hook_event_name": "PreToolUse", "tool_name": "mcp__shop__pay", "tool_input": args}
        return "deny" in str(asyncio.run(hook(asked, "1", None)))

    assert denied({"cents": 0, "amount": 99999})
    assert not denied({"cents": 5})
