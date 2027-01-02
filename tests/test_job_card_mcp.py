"""Job cards and helpers over MCP: a guarded server checks calls signed by
``AgentIdentity.call``, by the LangChain interceptor ``SignEachCall`` and by
hand with ``sign_call``, all under one job card, with the real post-quantum
defaults on both sides. And a card that a vitals service counts, where the
job pass and the session proof travel with the call."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Dict, List

import pytest

pytest.importorskip("mcp")

import vouch
from _mcp_kit import connect, is_error, lowlevel_server
from test_job_card_wrappers import LIMITS, TARGET, TOOLS, Job, _own_home  # noqa: F401
from vouch import AgentIdentity, Guard
from vouch.autosign import SigningRefusedError
from vouch.exceptions import CallNotSent
from vouch.guard._resource import (
    CREDENTIAL_META_KEY,
    LIVE_PASS_META_KEY,
    SESSION_PROOF_META_KEY,
)
from vouch.guard.mcp import FastMCP, guard_server
from vouch.integrations._toolsign import CallSigner
from vouch.job import MemoryJobStore, approve_request
from vouch.job._rules import issue_card
from vouch.policy import Rules
from vouch.replay import MemoryReplayStore

pytestmark = pytest.mark.post_quantum_default


@pytest.fixture()
def job() -> Job:
    return Job()


def _server(kind: str, guard: Guard, ran: List[str]) -> Any:
    """A guarded server with the three tools: ours, or the SDK's own one
    guarded with guard_server."""

    def look_up(customer: str, fields: str = "all") -> str:
        ran.append(customer)
        return f"found {customer}"

    def send_email(to: str) -> str:
        ran.append(to)
        return f"sent to {to}"

    def deploy(env: str) -> str:
        ran.append(env)
        return f"deployed {env}"

    if kind == "guarded":
        server = FastMCP(TARGET, guard=guard)
    else:
        from _mcp_kit import SdkFastMCP

        server = SdkFastMCP(TARGET)
    for tool in (look_up, send_email, deploy):
        server.tool()(tool)
    return server if kind == "guarded" else guard_server(server, guard=guard)


KINDS = ["guarded", "guard_server"]


def _text(result: Any) -> Any:
    text = result.content[0].text
    return json.loads(text) if is_error(result) else text


@pytest.mark.parametrize("kind", KINDS)
def test_one_card_over_mcp_from_start_to_stop(job, kind):
    ran: List[str] = []

    async def main() -> None:
        async with connect(_server(kind, job.guard, ran)) as session:
            # The target comes from the card, so nobody has to say it.
            for n, who in enumerate((job.lead, job.first, job.second, job.first)):
                assert _text(await who.call(session, "look_up", customer=f"C{n}")) == f"found C{n}"
            full = _text(await job.second.call(session, "look_up", customer="C9"))
            assert full["reason"] == "job limit reached"

            with pytest.raises(CallNotSent, match="outside the job card|scope|action"):
                await job.first.call(session, "deploy", env="prod")

            asked = _text(await job.lead.call(session, "deploy", env="prod"))
            assert asked["reason"] == "needs the owner's approval"
            request = next(r for r in job.store.read()["requests"] if r["action"] == "deploy")
            approve_request(job.owner, job.store, request["n"], job.card)
            assert _text(await job.lead.call(session, "deploy", env="prod")) == "deployed prod"

            job.stop()
            stopped = _text(await job.first.call(session, "send_email", to="asha@acme.com"))
            assert stopped["reason"] == "job stopped"

    asyncio.run(main())
    assert ran == ["C0", "C1", "C2", "C3", "prod"]


@pytest.mark.parametrize("kind", KINDS)
def test_a_credential_for_other_arguments_is_refused_over_mcp(job, kind):
    ran: List[str] = []

    async def main() -> None:
        async with connect(_server(kind, job.guard, ran)) as session:
            for signed, sent in (
                ({"customer": "C1"}, {"customer": "C2"}),
                ({"customer": "C1"}, {"customer": "C1", "fields": "secret"}),
                ({"customer": "C1", "fields": "secret"}, {"customer": "C1"}),
            ):
                request = job.first.sign_call("look_up", **signed)
                meta = {CREDENTIAL_META_KEY: request["credential"]}
                refused = _text(await session.call_tool("look_up", sent, meta=meta))
                assert refused["reason"] == "credential does not match request"

    asyncio.run(main())
    assert ran == []


@pytest.mark.parametrize("kind", KINDS)
def test_a_tool_with_a_resource_template_takes_a_call_under_a_card(job, kind):
    """The card, not the server's template, says what a call under it signs."""

    def look_up(customer: str) -> str:
        return f"found {customer}"

    if kind == "guarded":
        server = FastMCP(TARGET, guard=job.guard)
        server.tool(resource="customers/{customer}")(look_up)
    else:
        from _mcp_kit import SdkFastMCP

        server = SdkFastMCP(TARGET)
        server.tool()(look_up)
        guard_server(server, guard=job.guard, resource={"look_up": "customers/{customer}"})

    async def main() -> None:
        async with connect(server) as session:
            assert _text(await job.first.call(session, "look_up", customer="C1")) == "found C1"

    asyncio.run(main())


def test_an_agent_with_no_grant_still_has_to_say_the_target(job):
    async def main() -> None:
        async with connect(_server("guarded", job.guard, [])) as session:
            with pytest.raises(CallNotSent, match="target="):
                await AgentIdentity(persist=False).call(session, "look_up", customer="C1")

    asyncio.run(main())


# --- LangChain MCP tools -----------------------------------------------------------


def _langchain(job: Job, server: Any, body: Any) -> None:
    pytest.importorskip("langchain_mcp_adapters")

    async def main() -> None:
        async with connect(server) as session:
            await body(session)

    asyncio.run(main())


@pytest.mark.parametrize("how", ["interceptor", "sign_tools"])
def test_a_helpers_langchain_mcp_tools_work_under_its_card(job, how):
    ran: List[str] = []

    async def body(session: Any) -> None:
        from langchain_mcp_adapters.tools import load_mcp_tools

        from vouch.integrations.langchain import SignEachCall, sign_tools

        if how == "interceptor":
            signing = [SignEachCall(session, signer=job.first)]
            tools = await load_mcp_tools(session, tool_interceptors=signing)
        else:
            tools = sign_tools(await load_mcp_tools(session), signer=job.first)
        look_up = next(t for t in tools if t.name == "look_up")
        deploy = next(t for t in tools if t.name == "deploy")
        for n in range(4):
            assert f"found C{n}" in str(await look_up.ainvoke({"customer": f"C{n}"}))
        assert "job limit reached" in await _answer(look_up, {"customer": "C9"})
        assert "deploy was not sent" in await _answer(deploy, {"env": "prod"})

    async def _answer(tool: Any, args: Dict[str, Any]) -> str:
        try:
            return str(await tool.ainvoke(args))
        except Exception as e:  # the adapter may raise a tool's error
            return str(e)

    _langchain(job, _server("guarded", job.guard, ran), body)
    assert ran == ["C0", "C1", "C2", "C3"]


def test_an_interceptor_with_no_grant_still_needs_a_target():
    pytest.importorskip("langchain_core")
    from vouch.integrations.langchain import SignEachCall

    with pytest.raises(ValueError, match="needs a target"):
        SignEachCall(object(), signer=AgentIdentity(persist=False))
    with pytest.raises(ValueError, match="non-empty string"):
        SignEachCall(object(), signer=Job().first, target="")


def test_with_several_servers_the_card_does_not_choose_the_target(job):
    """The card is for one server. A call to another is signed for that one's
    own name, so the card's credential never goes to it."""
    pytest.importorskip("langchain_core")
    from vouch.integrations.langchain import SignEachCall

    servers = {TARGET: {"transport": "x"}, "other": {"transport": "y"}}
    each = SignEachCall(connections=servers, signer=job.first)
    assert each._target_for(TARGET) == TARGET
    assert each._target_for("other") == "other"
    from vouch._mcp_sign import NotSent

    with pytest.raises(NotSent):
        asyncio.run(each._signing.meta_for("look_up", {"customer": "C1"}, "other"))


# --- a card counted at a vitals service ---------------------------------------------


class VitalsJob(Job):
    def __init__(self, url: str, vitals: AgentIdentity, owner: AgentIdentity) -> None:
        from vouch.job.vitals import VitalsJobStore

        self.owner = owner
        self.lead = AgentIdentity(persist=False)
        self.card = self.owner.job_card(
            "Look up customers",
            to=self.lead.agent_line,
            tools=TOOLS,
            limits=LIMITS,
            target=TARGET,
            approve=lambda screen, body: True,
            vitals=url,
            vitals_did=vitals.agent_line,
        )
        self.store = VitalsJobStore.of(url, self.card)
        self.guard = self.new_guard()

    def new_guard(self) -> Guard:
        rules = Rules(target=TARGET, roots=[self.owner.did]).trust_key(self.owner)
        for tool in TOOLS:
            rules = rules.allow(tool["name"], resource="job:*/*")
        return Guard(rules, job_store=self.store, replay_store=MemoryReplayStore(), audit=False)


@pytest.fixture()
def vitals_job():
    for needed in ("fastapi", "uvicorn", "httpx"):
        pytest.importorskip(needed)
    from test_vitals_count import serving
    from vouch.heartbeat.vitals import HeartbeatVitals
    from vouch.servers.vitals.count import VitalsCounter
    from vouch.servers.vitals.server import create_vitals_app

    vitals, owner = AgentIdentity(persist=False), AgentIdentity(persist=False)
    counter = VitalsCounter(
        MemoryJobStore(store_id=vitals.did),
        signer=vitals._signer,
        owners=[owner.did],
        owner_keys={
            owner.did: {
                "ed25519": owner.signer.get_public_key_multikey(),
                "mldsa": owner.signer.public_key_mldsa_multikey(),
            }
        },
    )
    coordinator = HeartbeatVitals(
        key_resolver=lambda did: did.split(":", 2)[2], vitals_did=vitals.did
    )
    app = create_vitals_app(coordinator=coordinator, signer=vitals._signer, counter=counter)
    with serving(app) as url:
        job = VitalsJob(url, vitals, owner)
        agents = [job.lead]
        try:
            # The service knows each agent's second key, so it checks both signatures.
            coordinator.trust_agent(job.lead)
            job.lead.start_heartbeats(url, every=20, card=job.card)
            job.first, job.second = (
                job.lead.helper(actions=["look_up"], parent_credential=job.card) for _ in "12"
            )
            for helper in (job.first, job.second):
                coordinator.trust_agent(helper)
                helper.start_heartbeats(url, every=20)
                agents.append(helper)
            for agent in agents:
                for _ in range(200):
                    if agent.live_pass is not None:
                        break
                    time.sleep(0.05)
                assert agent.live_pass is not None
            yield job
        finally:
            for agent in agents:
                agent.stop_heartbeats()


def _look_up(ran: List[str]) -> Any:
    def look_up(customer: str) -> str:
        ran.append(customer)
        return f"found {customer}"

    return look_up


@pytest.mark.parametrize("seam", ["sign_tools", "CallSigner"])
def test_a_guard_in_the_wrapper_reads_the_agents_job_pass(vitals_job, seam):
    job, ran = vitals_job, []

    def run(who: AgentIdentity, customer: str) -> None:
        if seam == "sign_tools":
            (tool,) = vouch.sign_tools([_look_up(ran)], signer=who, guard=job.guard)
            tool(customer)
        else:
            signing = CallSigner("test", signer=who, guard=job.guard)
            signing.sign("look_up", {"customer": customer})
            ran.append(customer)

    for n, who in enumerate((job.lead, job.first, job.second, job.first)):
        run(who, f"C{n}")
    with pytest.raises(SigningRefusedError) as refused:
        run(job.second, "C9")
    assert refused.value.code == "job_full"
    # Once its heartbeats stop there is no pass, and nothing runs.
    job.first.stop_heartbeats()
    with pytest.raises(SigningRefusedError) as refused:
        run(job.first, "C9")
    assert refused.value.code == "job_pass_missing"
    assert ran == ["C0", "C1", "C2", "C3"]


def test_the_job_pass_travels_with_a_call_over_mcp(vitals_job):
    job, ran = vitals_job, []

    async def main() -> None:
        async with connect(_server("guarded", job.guard, ran)) as session:
            for n, who in enumerate((job.lead, job.first, job.second, job.first)):
                assert _text(await who.call(session, "look_up", customer=f"C{n}")) == f"found C{n}"
            full = _text(await job.second.call(session, "look_up", customer="C9"))
            assert full["reason"] == "job limit reached"
            job.first.stop_heartbeats()
            missing = _text(await job.first.call(session, "look_up", customer="C9"))
            assert missing["reason"] == "no job pass"

    asyncio.run(main())
    assert ran == ["C0", "C1", "C2", "C3"]


def test_no_pass_goes_with_a_card_counted_on_this_computer(job):
    from vouch._mcp_sign import CallSigning

    meta = asyncio.run(CallSigning(signer=job.first).meta_for("look_up", {"customer": "C"}, None))
    assert set(meta) == {CREDENTIAL_META_KEY}
    assert not {LIVE_PASS_META_KEY, SESSION_PROOF_META_KEY} & set(meta)


# --- a card counts by an argument the tool really reads ------------------------


@pytest.fixture()
def pay_job() -> Any:
    """A helper that may pay up to 500 cents in all, and the server's guard."""
    owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)
    store = MemoryJobStore()
    card = issue_card(
        owner,
        lead.agent_line,
        {
            "title": "Pay small bills",
            "endsIn": 3600,
            "lines": [{"action": "pay", "total": {"argument": "cents", "max": 500}}],
        },
        store_id=store.store_id,
        target=TARGET,
    )
    rules = (
        Rules(target=TARGET, roots=[owner.did]).trust_key(owner).allow("pay", resource="job:*/*")
    )
    guard = Guard(rules, job_store=store, audit=False)
    return lead.helper(actions=["pay"], parent_credential=card), guard


def _paid(server: Any, helper: AgentIdentity, args: Dict[str, Any]) -> Any:
    async def main() -> Any:
        async with connect(server) as session:
            meta = {CREDENTIAL_META_KEY: helper.sign_call("pay", **args)["credential"]}
            return _text(await session.call_tool("pay", args, meta=meta))

    return asyncio.run(main())


NOT_TAKEN = "the call has an argument this tool does not take"


@pytest.mark.parametrize("kind", KINDS)
def test_an_argument_the_tool_does_not_take_is_refused_under_a_card(pay_job, kind, caplog):
    from _mcp_kit import SdkFastMCP

    helper, guard = pay_job
    ran: List[Any] = []

    def reads_cents(cents: int, memo: str = "") -> str:
        ran.append(("cents", cents))
        return "paid"

    def reads_amount(amount: int, memo: str = "") -> str:
        ran.append(("amount", amount))
        return "paid"

    def server(tool: Any) -> Any:
        made = FastMCP(TARGET, guard=guard) if kind == "guarded" else SdkFastMCP(TARGET)
        made.tool(name="pay")(tool)
        return made if kind == "guarded" else guard_server(made, guard=guard)

    for tool, args in (
        (reads_amount, {"cents": 1, "amount": 99999}),
        (reads_cents, {"cents": 1, "amount": 99999}),
    ):
        caplog.clear()
        refused = _paid(server(tool), helper, args)
        assert refused["reason"] == "outside the job card", refused
        assert NOT_TAKEN in json.dumps(refused) + caplog.text
    assert ran == []
    # Nothing refused was counted: the whole 500 is still there.
    assert _paid(server(reads_cents), helper, {"cents": 400}) == "paid"
    assert _paid(server(reads_cents), helper, {"cents": 100, "memo": "tea"}) == "paid"
    assert _paid(server(reads_cents), helper, {"cents": 1})["reason"] == "job limit reached"
    assert ran == [("cents", 400), ("cents", 100)]


@pytest.mark.parametrize(
    "schema, runs",
    [
        ({"properties": {"amount": {"type": "integer"}}}, False),
        ({"properties": {}}, False),
        ({"properties": {"cents": {}, "amount": {}}}, True),
        # One that names none takes none.
        ({}, False),
        # These take more than they list, so nobody can say which one they read.
        ({"properties": {"amount": {}}, "additionalProperties": True}, False),
        ({"properties": {"amount": {}}, "additionalProperties": {}}, False),
        ({"properties": {"amount": {}}, "patternProperties": {"^c": {}}}, False),
        ({"additionalProperties": True}, False),
        ({"properties": {"cents": {}, "amount": {}}, "additionalProperties": True}, True),
    ],
)
def test_a_low_level_tool_is_held_to_the_arguments_it_lists(pay_job, schema, runs):
    import mcp.types as types

    helper, guard = pay_job
    ran: List[Any] = []

    async def tools() -> List[Any]:
        return [
            types.Tool(name="pay", description="Pay.", inputSchema={"type": "object", **schema})
        ]

    async def call(name: str, arguments: Dict[str, Any]) -> str:
        ran.append(arguments)
        return "paid"

    server = guard_server(lowlevel_server(TARGET, tools=tools, call=call), guard=guard)
    answer = _paid(server, helper, {"cents": 1, "amount": 99999})
    assert (answer == "paid") is runs, answer
    assert bool(ran) is runs


def test_without_a_card_an_extra_argument_is_the_sdks_business(pay_job):
    """As in 5.0.0: the SDK drops it, and nothing counts by it."""
    agent = AgentIdentity(persist=False)
    rules = Rules(target=TARGET).trust_key(agent).allow("pay", resource="**")
    server = FastMCP(TARGET, guard=Guard(rules, audit=False))
    server.tool(name="pay")(lambda amount: f"paid {amount}")

    async def main() -> Any:
        async with connect(server) as session:
            return _text(await agent.call(session, "pay", target=TARGET, amount=5, extra=1))

    assert asyncio.run(main()) == "paid 5"


@pytest.mark.parametrize(
    "framework", ["openai", "strands", "claude", "claude schema", "claude typed"]
)
def test_a_wrapper_with_the_guard_refuses_it_too(pay_job, framework):
    """These frameworks hand the tool what the model gave, unread names too."""
    from typing import TypedDict

    from test_job_card_shared_tools import KINDS as TOOL_KINDS

    helper, guard = pay_job
    ran: List[Any] = []

    def pay(amount: int = 0, cents: int = 0) -> str:
        """Pay."""
        ran.append((amount, cents))
        return "paid"

    def pay_amount(amount: int) -> str:
        """Pay."""
        ran.append(amount)
        return "paid"

    pay_amount.__name__ = "pay"
    named = {"openai": "openai agents", "strands": "strands"}.get(framework, "claude agent sdk")
    kind = TOOL_KINDS[named]()

    def make(fn: Any, names: List[str]) -> Any:
        if not framework.startswith("claude"):
            return kind.make(fn)
        import claude_agent_sdk as sdk

        given: Any = {name: int for name in names}
        if framework == "claude schema":
            given = {"type": "object", "properties": {name: {"type": "integer"} for name in names}}
        elif framework == "claude typed":
            given = TypedDict("Pay", given)  # type: ignore[operator, misc]

        async def body(args: Dict[str, Any]) -> Dict[str, Any]:
            return {"content": [{"type": "text", "text": fn(**{n: args.get(n, 0) for n in names})}]}

        return sdk.tool("pay", "Pay.", given)(body)

    (tool,) = kind.sign([make(pay_amount, ["amount"])], signer=helper, guard=guard)
    assert NOT_TAKEN in str(kind.run(tool, {"cents": 1, "amount": 99999}))
    assert ran == []
    (tool,) = kind.sign([make(pay, ["amount", "cents"])], signer=helper, guard=guard)
    kind.run(tool, {"cents": 500, "amount": 2})
    assert ran == [(2, 500)]
