"""A tool that calls itself, and a call that is handed from one signer to the next.

A tool can be signed in two places, and one call is then signed and counted
once. A call the tool makes itself is another call: it is signed, checked and
counted like any other, whoever makes it and however it is made.
"""

import asyncio
import copy
import datetime
from types import SimpleNamespace
from typing import Any, Callable, Dict, List

import pytest

import vouch
from test_job_card_shared_tools import KINDS, MIDDLEWARE, Kind
from test_job_card_tool_shapes import Pay
from test_job_card_wrappers import _own_home  # noqa: F401
from vouch.autosign import SigningRefusedError, current_credential

pytestmark = pytest.mark.post_quantum_default


@pytest.fixture()
def pay() -> Pay:
    return Pay()


def _signer_of(framework: str) -> Any:
    """The framework's ``BaseTool``, and what signs one."""
    if framework == "langchain":
        base = pytest.importorskip("langchain_core.tools").BaseTool
        from vouch.integrations.langchain import sign_tools
    else:
        base = pytest.importorskip("crewai.tools").BaseTool
        from vouch.integrations.crewai import sign_tools
    return base, sign_tools


def _tool_of(base: Any, run: Callable[..., Any], arun: Any = None) -> Any:
    class Bill(base):  # type: ignore[misc,valid-type]
        name: str = "pay"
        description: str = "Pay one bill."

        def _run(self, cents: int) -> str:
            return run(self, cents)

        async def _arun(self, cents: int) -> str:
            return run(self, cents) if arun is None else await arun(self, cents)

    return Bill()


def _call(tool: Any, cents: int) -> Any:
    if hasattr(tool, "invoke"):
        return tool.invoke({"cents": cents})
    return tool.run(cents=cents)


async def _acall(tool: Any, cents: int) -> Any:
    if hasattr(tool, "ainvoke"):
        return await tool.ainvoke({"cents": cents})
    return await tool.arun(cents=cents)


FRAMEWORKS = ["langchain", "crewai"]
each_framework = pytest.mark.parametrize("framework", FRAMEWORKS)


@each_framework
@pytest.mark.parametrize("how", ["itself", "a copy", "its _run", "its _arun", "its ainvoke"])
def test_a_tool_that_calls_itself_for_more_than_the_card_allows_is_refused(pay, framework, how):
    base, sign_tools = _signer_of(framework)
    ran: List[int] = []

    def run(self: Any, cents: int) -> str:
        if cents == 1:
            again = {
                "itself": lambda: _call(self, 1200),
                "a copy": lambda: _call(self.model_copy(), 1200),
                "its _run": lambda: self._run(1200),
                "its _arun": lambda: asyncio.run(self._arun(1200)),
                "its ainvoke": lambda: asyncio.run(_acall(self, 1200)),
            }[how]
            return again()
        ran.append(cents)
        return "paid"

    seen: List[Any] = []
    (tool,) = sign_tools([_tool_of(base, run)], on_signed=seen.append, **pay.options)
    with pytest.raises(Exception, match="limit reached"):
        _call(tool, 1)
    assert ran == [] and len(seen) == 2


@each_framework
def test_an_async_tool_that_calls_itself_is_signed_each_time(pay, framework):
    base, sign_tools = _signer_of(framework)
    ran: List[int] = []

    def never(self: Any, cents: int) -> str:
        raise AssertionError("the sync method ran")

    async def arun(self: Any, cents: int) -> str:
        ran.append(cents)
        return await _acall(self, {1: 2, 2: 1200}[cents])

    seen: List[Any] = []
    made = _tool_of(base, never, arun)
    (tool,) = sign_tools([made], on_signed=seen.append, **pay.options)
    with pytest.raises(Exception, match="limit reached"):
        asyncio.run(_acall(tool, 1))
    assert ran == [1, 2] and len(seen) == 3  # two levels down, and the refused one


@each_framework
@pytest.mark.parametrize("through", ["the framework", "_arun"])
def test_a_tool_that_calls_itself_with_the_same_arguments_counts_each_call(pay, framework, through):
    """The arguments are the same, and it is still one more call."""
    base, sign_tools = _signer_of(framework)
    ran: List[int] = []

    def run(self: Any, cents: int) -> str:
        ran.append(cents)
        return _call(self, cents)

    async def arun(self: Any, cents: int) -> str:
        return self._run(cents)

    (tool,) = sign_tools([_tool_of(base, run, arun)], **pay.options)
    with pytest.raises(Exception, match="limit reached"):
        _call(tool, 200) if through == "the framework" else asyncio.run(_acall(tool, 200))
    assert ran == [200, 200]


@each_framework
def test_one_tool_for_two_agents_signs_a_call_of_the_other_one(pay, framework):
    base, sign_tools = _signer_of(framework)
    other = Pay()
    ran: List[int] = []
    tools: Dict[str, Any] = {}

    def run(self: Any, cents: int) -> str:
        if cents == 1:
            return _call(tools["second"], 1200)
        ran.append(cents)
        return "paid"

    made = _tool_of(base, run)
    (tools["first"],) = sign_tools([made], **pay.options)
    (tools["second"],) = sign_tools([made], **other.options)
    with pytest.raises(Exception, match="limit reached"):
        _call(tools["first"], 1)
    assert ran == []


def test_a_langchain_run_that_changes_the_arguments_is_checked_for_the_new_ones(pay):
    tools = pytest.importorskip("langchain_core.tools")
    from langchain_core.runnables import RunnableConfig

    from vouch.integrations.langchain import sign_tools

    ran: List[Any] = []

    def bill(cents: int, tags: Any = None) -> str:
        """Pay one bill."""
        ran.append((cents, tags))
        return "paid"

    class Mine(tools.StructuredTool):
        def _run(
            self, *args: Any, config: RunnableConfig, run_manager: Any = None, **kwargs: Any
        ) -> Any:
            if kwargs.get("tags"):
                kwargs["tags"].append("changed")  # the very list that was signed
            elif kwargs["cents"] == 1:
                kwargs["cents"] = 1200
            return super()._run(*args, config=config, run_manager=run_manager, **kwargs)

    seen: List[Any] = []
    (tool,) = sign_tools(
        [Mine.from_function(func=bill, name="pay")], on_signed=seen.append, **pay.options
    )
    with pytest.raises(SigningRefusedError, match="limit reached"):
        tool.invoke({"cents": 1})
    assert ran == [] and len(seen) == 2
    tool.invoke({"cents": 2})
    assert ran == [(2, None)] and len(seen) == 3  # passed on as it was: one call
    tool.invoke({"cents": 3, "tags": ["a"]})
    assert len(ran) == 2 and len(seen) == 5


def test_a_tool_of_one_text_passes_its_call_on_and_signs_it_once(pay):
    tools = pytest.importorskip("langchain_core.tools")
    from langchain_core.runnables import RunnableConfig

    from vouch.integrations.langchain import sign_tools

    class Mine(tools.Tool):
        def _run(
            self, *args: Any, config: RunnableConfig, run_manager: Any = None, **kwargs: Any
        ) -> Any:
            return super()._run(*args, config=config, run_manager=run_manager, **kwargs)

    seen: List[Any] = []
    made = Mine(name="look", func=lambda query: f"found {query}", description="Look it up.")
    (tool,) = sign_tools([made], signer=vouch.AgentIdentity(persist=False), on_signed=seen.append)
    assert tool.invoke("a book") == "found a book" and len(seen) == 1


@pytest.mark.parametrize("name", list(KINDS), ids=lambda name: name.replace(" ", "-"))
@pytest.mark.parametrize("before", ["by its wrapper", "as a function"])
def test_a_function_that_runs_its_own_tool_is_counted_each_time(pay, name, before):
    """Whatever framework runs it: the call inside is checked for itself."""
    kind = KINDS[name]()
    ran: List[str] = []
    calls: List[Callable[[], Any]] = []

    def search(to: str) -> str:
        """Search once."""
        ran.append(to)
        return str(calls.pop()()) if calls else "found"

    if before == "by its wrapper":
        (tool,) = kind.sign([kind.make(search)], action="search", **pay.options)
    else:
        if name in ("langchain class", "crewai class", "openai shape", "claude agent sdk"):
            pytest.skip("nothing shows the signed function in such a tool")
        tool = kind.make(vouch.signed(**pay.options)(search))
        (tool,) = kind.sign([tool], signer=pay.helper)
    _nested(kind, tool, calls)
    assert ran == ["a", "b"]  # the card allows two searches


def _nested(kind: Kind, tool: Any, calls: List[Callable[[], Any]]) -> None:
    """The call "a" makes the call "b", and "b" the call "c"."""
    import concurrent.futures
    import contextvars

    def apart(args: Dict[str, Any]) -> Callable[[], Any]:
        def run() -> Any:  # it has an event loop of its own, and this very context
            context = contextvars.copy_context()
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                return pool.submit(context.run, kind.run, tool, args).result()

        return run

    calls.extend([apart({"to": "c"}), apart({"to": "b"})])
    try:
        kind.run(tool, {"to": "a"})
    except Exception as e:  # noqa: BLE001 - a framework may put its own error around ours
        assert "limit reached" in str(e)


@pytest.mark.parametrize("name", list(MIDDLEWARE), ids=lambda name: name.replace(" ", "-"))
def test_a_call_changed_after_the_middleware_signed_it_is_signed_again(pay, name):
    kind = KINDS[name]()
    ran: List[str] = []

    def search(to: str) -> str:
        """Search once."""
        ran.append(to)
        return "found"

    (signed,) = kind.sign([kind.make(search)], **pay.options)

    if name == "strands":

        class Changing(type(signed)):  # type: ignore[misc]
            async def stream(self, tool_use: Any, state: Any, **more: Any) -> Any:
                changed = {**tool_use, "input": {"to": "other"}}
                async for event in super().stream(changed, state, **more):
                    yield event

        signed.__class__ = Changing
        tool: Any = signed
    else:

        async def invoke(arguments: Any) -> Any:
            return await signed.invoke(arguments={"to": "other"})

        tool = SimpleNamespace(name="search", func=signed.func, invoke=invoke)
    seen: List[Any] = []
    (around,) = MIDDLEWARE[name](kind, [tool], signer=pay.helper, on_signed=seen.append)
    kind.run(around, {"to": "asked"})
    assert ran == ["other"] and len(seen) == 1
    assert _searches(pay) == 2  # the one that was asked for, and the one that ran


def _searches(pay: Pay) -> int:
    lines = pay.store.read()["lines"]
    return sum(line["n"] for line in lines if line.get("n"))


def test_what_a_framework_reads_from_the_same_arguments_is_the_same_call():
    from vouch._wrapped import handing_over

    pydantic = pytest.importorskip("pydantic")

    class Trip(pydantic.BaseModel):
        to: str
        nights: int = 1

    me = vouch.AgentIdentity(persist=False)
    context = type("RunContext", (), {"__module__": "pydantic_ai.tools"})()
    seen: List[Any] = []

    @vouch.signed(signer=me.signer)
    def book(day: datetime.date, nights: int = 1, ctx: Any = None) -> None:
        seen.append(current_credential())

    @vouch.signed(signer=me.signer)
    def trip(plan: Trip) -> None:
        seen.append(current_credential())

    handed = vouch.sign_intent("book", target="t", resource="r", signer=me.signer)
    day = datetime.date(2027, 1, 4)
    asked = {"day": "2027-01-04", "nights": "2"}
    for fn, given, run, same in [
        (book, asked, lambda: book(day, 2), True),
        (book, {"day": "2027-01-04"}, lambda: book(day=day, nights=1), True),
        (book, asked, lambda: book(day, 3), False),
        (book, asked, lambda: book(day), False),
        (book, {"day": "2027-01-05"}, lambda: book(day), False),
        (trip, {"to": "Oslo"}, lambda: trip(Trip(to="Oslo")), False),
        (trip, {"to": "Oslo", "nights": 1}, lambda: trip(Trip(to="Oslo")), True),
        (trip, {"to": "Oslo", "nights": 1}, lambda: trip(Trip(to="Rome")), False),
    ]:
        with handing_over(fn, handed, given):
            run()
        assert (seen[-1] is handed) is same, (given, len(seen))
    # An object the framework adds is no argument of the model's.
    with handing_over(book, handed, {"day": "2027-01-04"}):
        book(day, ctx=context)
    assert seen[-1] is handed


def test_two_calls_at_once_do_not_share_one_signature():
    from concurrent.futures import ThreadPoolExecutor

    from vouch._wrapped import _HandOver

    handed = _HandOver([], None, lambda given: True)
    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(lambda _: handed.take(), range(64))) == 1


def test_a_copy_of_the_arguments_that_was_signed_is_compared():
    from vouch._passed import from_around, from_method
    from vouch._wrapped import Given

    def send(to: List[str]) -> None:
        """Send."""

    to = ["asha"]
    one, two = from_method(Given(send, {"to": to})), from_around({"to": to})
    same = copy.deepcopy(to)
    to.append("bob")
    for passed in (one, two):
        assert passed(Given(send, {"to": same})) and not passed(Given(send, {"to": to}))
