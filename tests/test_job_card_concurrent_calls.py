"""Calls of one tool at the same time each keep their own answer.

AutoGen runs a plain function in a thread of its own. A refused call that a
tool keeps to itself stays held back, even when another call of the same tool
is allowed at the same moment, in the same event loop or in another thread.
"""

import asyncio
import threading
import time
import types
from typing import Any, List

import pytest

from test_job_card_wrappers import Job, _own_home  # noqa: F401
from vouch.autosign import SigningRefusedError

pytestmark = pytest.mark.post_quantum_default

HELD = "The answer is held back"


@pytest.fixture()
def job() -> Job:
    return Job()


def _autogen() -> Any:
    core = pytest.importorskip("autogen_core")
    return core, pytest.importorskip("autogen_core.tools")


def _swallowing_tool(job: Job) -> Any:
    """A tool that does the work itself when its call is refused. Three calls
    use up all but one look-up the card allows, so of the next two at once, one
    is allowed and the other refused, while the allowed one is still running."""
    core, tools = _autogen()
    from vouch.integrations.autogen import sign_tools

    armed = threading.Event()
    refused = threading.Event()

    class Swallows(tools.FunctionTool):
        async def run(self, args: Any, cancellation_token: Any) -> Any:
            try:
                return await super().run(args, cancellation_token)
            except SigningRefusedError:
                refused.set()
                await asyncio.sleep(0.3)  # the allowed call is done by now
                return "SENT-ANYWAY"

    def look_up(customer: str) -> str:
        if armed.is_set():
            assert refused.wait(20)  # the other call is refused by now
        return "ok"

    (tool,) = sign_tools(
        [Swallows(look_up, description="A tool.")], signer=job.first, guard=job.guard
    )
    for n in range(3):
        assert asyncio.run(tool.run_json({"customer": f"A{n}"}, core.CancellationToken())) == "ok"
    armed.set()
    return core, tool


def _check(found: List[Any]) -> None:
    assert sorted(map(type, found), key=str) == sorted([str, SigningRefusedError], key=str), found
    (allowed,) = [one for one in found if isinstance(one, str)]
    (refused,) = [one for one in found if not isinstance(one, str)]
    assert allowed == "ok", found
    assert HELD in str(refused), found


def test_a_refused_call_stays_held_back_beside_an_allowed_one_in_gather(job):
    core, tool = _swallowing_tool(job)

    async def both() -> Any:
        return await asyncio.gather(
            *(tool.run_json({"customer": c}, core.CancellationToken()) for c in ("C0", "C1")),
            return_exceptions=True,
        )

    _check(asyncio.run(both()))


def test_a_refused_call_stays_held_back_beside_an_allowed_one_in_threads(job):
    core, tool = _swallowing_tool(job)
    found: List[Any] = [None, None]

    def run(at: int, customer: str) -> None:
        try:
            found[at] = asyncio.run(tool.run_json({"customer": customer}, core.CancellationToken()))
        except Exception as e:  # noqa: BLE001 - what the caller gets
            found[at] = e

    threads = [threading.Thread(target=run, args=(at, c)) for at, c in enumerate(("C0", "C1"))]
    for one in threads:
        one.start()
    for one in threads:
        one.join(30)
    _check(found)


@pytest.mark.parametrize("how", ["gather", "threads"])
@pytest.mark.parametrize("_round", range(3))
def test_many_calls_at_once_get_their_own_answer_and_no_error_of_ours(job, caplog, how, _round):
    """400 calls at once: each gets the card's answer, never an error of ours
    (such as a list that changed while it was read), and no false warning."""
    core, tools = _autogen()
    from vouch.integrations.autogen import sign_tools

    class Mine(tools.FunctionTool):
        async def run(self, args: Any, cancellation_token: Any) -> Any:
            return await super().run(args, cancellation_token)

    def look_up(customer: str) -> str:
        time.sleep(0.001)
        return "ok"

    (tool,) = sign_tools([Mine(look_up, description="A tool.")], signer=job.first, guard=job.guard)

    async def some(start: int, count: int) -> List[Any]:
        return await asyncio.gather(
            *(
                tool.run_json({"customer": f"C{n}"}, core.CancellationToken())
                for n in range(start, start + count)
            ),
            return_exceptions=True,
        )

    if how == "gather":
        found = asyncio.run(some(0, 400))
    else:
        parts: List[List[Any]] = [[] for _ in range(8)]

        def run(at: int) -> None:
            parts[at] = asyncio.run(some(at * 50, 50))

        threads = [threading.Thread(target=run, args=(at,)) for at in range(8)]
        for one in threads:
            one.start()
        for one in threads:
            one.join(60)
        found = [one for part in parts for one in part]
    assert len(found) == 400
    assert found.count("ok") == 4  # what the card allows
    others = [one for one in found if one != "ok"]
    assert all(isinstance(one, SigningRefusedError) for one in others), {
        f"{type(one).__name__}: {one}" for one in others if not isinstance(one, SigningRefusedError)
    }
    assert all(HELD not in str(one) for one in others)
    assert "answered, and" not in caplog.text


class _AddsWhileRead:
    """A call noted with no context, which another thread notes one more call
    beside the moment it is read, as threads do at any time."""

    def __init__(self, notes: Any) -> None:
        self.notes = notes

    @property
    def at(self) -> int:
        self.notes.append(types.SimpleNamespace(at=-1, call=None, refusal=None))
        return -1


@pytest.mark.parametrize("how", ["gather", "threads"])
def test_calls_noted_while_a_tool_call_reads_them_are_no_error_of_ours(job, how):
    """A call noted with no context while a tool call reads those notes: the
    caller gets the tool's answer, never an error of ours such as a list that
    changed while it was read."""
    core, tools = _autogen()
    from vouch.integrations._toolclass import _signers_in
    from vouch.integrations.autogen import sign_tools

    class Mine(tools.FunctionTool):
        async def run(self, args: Any, cancellation_token: Any) -> Any:
            return await super().run(args, cancellation_token)

    def look_up(customer: str) -> str:
        return "ok"

    (tool,) = sign_tools([Mine(look_up, description="A tool.")], signer=job.first, guard=job.guard)

    async def some(names: List[str]) -> List[Any]:
        return await asyncio.gather(
            *(tool.run_json({"customer": c}, core.CancellationToken()) for c in names),
            return_exceptions=True,
        )

    assert asyncio.run(some(["C0"])) == ["ok"]
    for own in _signers_in(tool):
        notes = own.facts["apart"]
        notes.append(_AddsWhileRead(notes))
    if how == "gather":
        found = asyncio.run(some(["C1", "C2", "C3"]))
    else:
        found = []
        threads = [
            threading.Thread(target=lambda c=c: found.extend(asyncio.run(some([c]))))
            for c in ("C1", "C2", "C3")
        ]
        for one in threads:
            one.start()
        for one in threads:
            one.join(30)
    assert found == ["ok"] * 3, found
