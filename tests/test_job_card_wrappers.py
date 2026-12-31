"""Job cards and helpers through every wrapper that signs a tool call.

An owner signs one job card. The lead works under it and makes two helpers,
and each of them calls its tools through a wrapper, given nothing but the
agent itself: ``sign_tools([look_up], signer=helper)``. The guard is a default
one (both proofs asked for, the owner pinned with both keys), so these run
with the real post-quantum defaults.

Each wrapper goes through the same story: calls in the job run, the number on
the card is shared by all three, an action the helper was not given is refused
and its tool does not run, a changed argument is refused, an action that needs
the owner's yes waits for it, and nothing runs once the owner stops the job.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Dict, List, Optional

import pytest

import vouch
from vouch import AgentIdentity, Guard
from vouch.autosign import SigningRefusedError, _current_credential
from vouch.integrations._toolsign import CallSigner, wrap_callable
from vouch.job import MemoryJobStore, approve_request, sign_stop
from vouch.policy import Rules

pytestmark = pytest.mark.post_quantum_default

TARGET = "crm"
TOOLS = [
    {"name": "look_up", "arguments": ["customer"]},
    {"name": "send_email", "arguments": ["to"]},
    {"name": "deploy", "arguments": ["env"]},
]
LIMITS = """
limited:
  - look_up: { max: 4 }
  - send_email: { max: 1 }
ask_first:
  - deploy
"""


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


class Job:
    """One job: the owner's card, a lead, two helpers, and the server's guard."""

    def __init__(self) -> None:
        self.owner = AgentIdentity(persist=False)
        self.lead = AgentIdentity(persist=False)
        self.store = MemoryJobStore()
        self.card = self.owner.job_card(
            "Look up customers, then email one",
            to=self.lead.did,
            tools=TOOLS,
            limits=LIMITS,
            target=TARGET,
            approve=lambda screen, body: True,
            store=self.store,
        )
        self.guard = self.new_guard()
        self.first, self.second = (
            self.lead.helper(actions=["look_up", "send_email"], parent_credential=self.card)
            for _ in range(2)
        )

    def new_guard(self) -> Guard:
        rules = Rules(target=TARGET, roots=[self.owner.did]).trust_key(self.owner)
        for tool in TOOLS:
            rules = rules.allow(tool["name"], resource="job:*/*")
        return Guard(rules, job_store=self.store, audit=False)

    def stop(self) -> None:
        self.store.stop(sign_stop(self.owner, self.card), self.card)


@pytest.fixture()
def job() -> Job:
    return Job()


def _suites(credential: Dict[str, Any]) -> List[str]:
    proof = credential["proof"]
    return [p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof])]


# --- one call through each wrapper ---------------------------------------------
#
# Each takes (agent, tool name, arguments, options), runs the call through the
# wrapper, and gives back the credential the tool ran with. It raises
# SigningRefusedError when the wrapper refused, and then the tool did not run.

Options = Dict[str, Any]
Sign = Callable[[AgentIdentity, str, Dict[str, Any], Options], Dict[str, Any]]


def _tool(name: str, seen: List[Any]) -> Callable[..., str]:
    """The tool ``name``, with the parameters the card lists."""

    def look_up(customer: str) -> str:
        """Look one customer up."""
        seen.append(vouch.current_credential())
        return f"found {customer}"

    def send_email(to: str) -> str:
        """Send one email."""
        seen.append(vouch.current_credential())
        return f"sent to {to}"

    def deploy(env: str) -> str:
        """Deploy."""
        seen.append(vouch.current_credential())
        return f"deployed {env}"

    return {"look_up": look_up, "send_email": send_email, "deploy": deploy}[name]


def _ran(seen: List[Any], answer: Any) -> Dict[str, Any]:
    if not seen:
        raise SigningRefusedError(str(answer))
    (credential,) = seen
    return credential


def _call_signer(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    made = CallSigner("test", signer=agent, on_refused="raise", **options).sign(name, args)
    assert made is not None
    return made


def _wrapped_callable(
    agent: Any, name: str, args: Dict[str, Any], options: Options
) -> Dict[str, Any]:
    seen: List[Any] = []
    signing = CallSigner("test", signer=agent, **options)
    return _ran(seen, wrap_callable(_tool(name, seen), name, signing)(**args))


def _autosign(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    seen: List[Any] = []
    (tool,) = vouch.sign_tools([_tool(name, seen)], signer=agent, **options)
    return _ran(seen, tool(**args))


def _langchain(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    tools = pytest.importorskip("langchain_core.tools")
    from vouch.integrations.langchain import sign_tools

    seen: List[Any] = []
    (tool,) = sign_tools([tools.tool(_tool(name, seen))], signer=agent, **options)
    return _ran(seen, tool.invoke(args))


def _autogen(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    core = pytest.importorskip("autogen_core")
    tools = pytest.importorskip("autogen_core.tools")
    from vouch.integrations.autogen import sign_tools

    seen: List[Any] = []
    made = tools.FunctionTool(_tool(name, seen), description="A tool.", name=name)
    (tool,) = sign_tools([made], signer=agent, **options)
    return _ran(seen, asyncio.run(tool.run_json(args, core.CancellationToken())))


def _mcp_core(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    from vouch._mcp_sign import CREDENTIAL_META_KEY, CallSigning, NotSent

    options = dict(options)
    if "parent_credential" in options:
        options["parent"] = options.pop("parent_credential")
    try:
        meta = asyncio.run(CallSigning(signer=agent, **options).meta_for(name, args, TARGET))
    except NotSent as e:
        raise SigningRefusedError(str(e)) from e
    return meta[CREDENTIAL_META_KEY]


def _openai(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    from vouch.integrations.openai import signed_tool

    seen: List[Any] = []
    return _ran(seen, signed_tool(_tool(name, seen), signer=agent, **options)(**args))


def _openai_agents(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    from vouch.integrations.openai import sign_tools

    seen: List[Any] = []

    class FunctionTool:  # the shape of the Agents SDK's own
        def __init__(self) -> None:
            self.name = name

            async def invoke(ctx: Any, text: str) -> str:
                return _tool(name, seen)(**json.loads(text))

            self.on_invoke_tool = invoke

    (tool,) = sign_tools([FunctionTool()], signer=agent, **options)
    return _ran(seen, asyncio.run(tool.on_invoke_tool(None, json.dumps(args))))


def _openai_request(
    agent: Any, name: str, args: Dict[str, Any], options: Options
) -> Dict[str, Any]:
    from vouch.integrations.openai import sign_tool_call

    asked = {"function": {"name": name, "arguments": json.dumps(args)}}
    try:
        made = sign_tool_call(asked, signer=agent, **options)
    except ValueError as e:
        raise SigningRefusedError(str(e)) from e
    assert made is not None
    return made


def _adk(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    from vouch.integrations.adk import VouchIntegrator

    seen: List[Any] = []
    (tool,) = VouchIntegrator(signer=agent, block_high_risk=False, **options).sign_tools(
        [_tool(name, seen)]
    )
    return _ran(seen, tool(**args))


def _pydantic_ai(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    pytest.importorskip("pydantic_ai")
    from pydantic_ai import Agent
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    from vouch.integrations.pydantic_ai import sign_tools

    def model(messages: Any, info: Any) -> Any:
        if len(messages) == 1:
            return ModelResponse(parts=[ToolCallPart(name, args)])
        return ModelResponse(parts=[TextPart(str(messages[-1].parts[0].content))])

    seen: List[Any] = []
    toolset = sign_tools([_tool(name, seen)], signer=agent, **options)
    return _ran(seen, Agent(FunctionModel(model), toolsets=[toolset]).run_sync("go").output)


def _agent_framework(
    agent: Any, name: str, args: Dict[str, Any], options: Options
) -> Dict[str, Any]:
    pytest.importorskip("agent_framework")
    from vouch.integrations.agent_framework import sign_tools

    seen: List[Any] = []
    (tool,) = sign_tools([_tool(name, seen)], signer=agent, **options)
    answer = asyncio.run(tool.invoke(arguments=args))
    return _ran(seen, " ".join(str(getattr(part, "text", part)) for part in answer))


def _llama_index(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    pytest.importorskip("llama_index.core")
    from vouch.integrations.llama_index import sign_tools

    seen: List[Any] = []
    (tool,) = sign_tools([_tool(name, seen)], signer=agent, **options)
    return _ran(seen, tool.call(**args))


def _claude(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    sdk = pytest.importorskip("claude_agent_sdk")
    from vouch.integrations.claude_agent_sdk import sign_tools

    seen: List[Any] = []

    async def body(given: Dict[str, Any]) -> Dict[str, Any]:
        seen.append(vouch.current_credential())
        return {"content": []}

    asked = sdk.tool(name, "A tool.", {k: str for k in args})(body)
    (tool,) = sign_tools([asked], signer=agent, **options)
    return _ran(seen, asyncio.run(tool.handler(args)))


def _strands(agent: Any, name: str, args: Dict[str, Any], options: Options) -> Dict[str, Any]:
    strands = pytest.importorskip("strands")
    from vouch.integrations.strands import sign_tools

    seen: List[Any] = []
    (tool,) = sign_tools([strands.tool(_tool(name, seen))], signer=agent, **options)
    asked = {"name": name, "toolUseId": "c1", "input": args}

    async def run() -> Any:
        return [event async for event in tool.stream(asked, {})]

    return _ran(seen, asyncio.run(run()))


WRAPPERS: Dict[str, Sign] = {
    "CallSigner": _call_signer,
    "wrap_callable": _wrapped_callable,
    "vouch.sign_tools": _autosign,
    "langchain sign_tools": _langchain,
    "autogen": _autogen,
    "MCP CallSigning": _mcp_core,
    "openai signed_tool": _openai,
    "openai agents": _openai_agents,
    "openai sign_tool_call": _openai_request,
    "google adk": _adk,
    "pydantic ai": _pydantic_ai,
    "agent framework": _agent_framework,
    "llama index": _llama_index,
    "claude agent sdk": _claude,
    "strands": _strands,
}


@pytest.fixture(params=list(WRAPPERS), ids=lambda name: name.replace(" ", "-"))
def sign(request) -> Sign:
    return WRAPPERS[request.param]


def _decide(
    job: Job,
    sign: Sign,
    agent: AgentIdentity,
    name: str,
    sent: Optional[Dict[str, Any]] = None,
    **args: Any,
) -> Any:
    """The guard's decision on one call through the wrapper: ``args`` are what
    was signed, ``sent`` what the server gets (default: the same)."""
    credential = sign(agent, name, args, {})
    # Only an identity made by helper() signs its calls with Ed25519 alone.
    alone = agent.did != job.lead.did
    assert _suites(credential) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"][: 1 if alone else 2]
    return job.guard.check_call(
        {"action": name, "arguments": args if sent is None else sent, "credential": credential}
    )


# --- the story -----------------------------------------------------------------


def test_the_lead_and_its_helpers_share_the_number_on_the_card(job, sign):
    calls = [job.lead, job.first, job.second, job.first, job.second, job.lead]
    decisions = [
        _decide(job, sign, who, "look_up", customer=f"C{n}") for n, who in enumerate(calls)
    ]
    assert [d.allowed for d in decisions] == [True] * 4 + [False] * 2, decisions
    assert {d.code for d in decisions[4:]} == {"job_full"}
    # Another action has a number of its own, shared the same way.
    assert _decide(job, sign, job.first, "send_email", to="asha@acme.com").allowed
    assert _decide(job, sign, job.second, "send_email", to="asha@acme.com").code == "job_full"


def test_a_helper_cannot_use_an_action_it_was_not_given(job, sign):
    with pytest.raises(SigningRefusedError):
        sign(job.first, "deploy", {"env": "prod"}, {})


def test_an_action_that_is_not_on_the_card_is_refused(job, sign, monkeypatch):
    # ``look_up`` stands in as the tool; the wrapper signs it as something the
    # card does not name. The lead is held to its card when you give it.
    if sign in (_openai_request, _adk):
        pytest.skip("this one takes no action= setting")
    off_card = {"action": "drop_table"}
    for who, given in ((job.first, {}), (job.lead, {"parent_credential": job.card})):
        with pytest.raises(SigningRefusedError):
            sign(who, "look_up", {"customer": "C1"}, {**off_card, **given})


def test_a_changed_argument_is_refused(job, sign):
    changed = _decide(job, sign, job.first, "look_up", customer="C1", sent={"customer": "C2"})
    assert not changed.allowed
    assert changed.reason == "credential does not match request"


def test_the_owner_says_yes_first(job, sign):
    assert _decide(job, sign, job.lead, "deploy", env="prod").code == "job_ask"
    (request,) = job.store.read()["requests"]
    approve_request(job.owner, job.store, request["n"], job.card)
    # The yes is for that deploy, not another one.
    assert _decide(job, sign, job.lead, "deploy", env="staging").code == "job_ask"
    assert _decide(job, sign, job.lead, "deploy", env="prod").allowed


def test_nothing_runs_once_the_owner_stops_the_job(job, sign):
    assert _decide(job, sign, job.first, "look_up", customer="C1").allowed
    job.stop()
    for who in (job.lead, job.first, job.second):
        assert _decide(job, sign, who, "look_up", customer="C2").code == "job_stopped"


# --- which grant, target and proofs --------------------------------------------


def test_the_call_is_signed_as_sign_call_signs_it(job, sign):
    ours = sign(job.first, "look_up", {"customer": "C1"}, {})["credentialSubject"]
    theirs = job.first.sign_call("look_up", customer="C1")["credential"]["credentialSubject"]
    for name in ("action", "target", "resource"):
        assert ours["intent"][name] == theirs["intent"][name]
    ours, theirs = (
        [link["parentCredential"] for link in subject["delegationChain"]]
        for subject in (ours, theirs)
    )
    assert ours == theirs == job.first._held


def test_a_grant_given_in_code_comes_first(job, sign):
    if sign is _openai_request:
        pytest.skip("sign_tool_call takes no grant in code")
    other = Job()
    # The lead of one job is handed the card of another: it is not the one
    # that card names, so the call is refused. Its own card does not step in.
    with pytest.raises(SigningRefusedError):
        sign(job.first, "look_up", {"customer": "C1"}, {"parent_credential": other.card})
    # The very card it holds, given in code, gives the same call.
    made = sign(job.first, "look_up", {"customer": "C1"}, {"parent_credential": job.first._held})
    assert job.guard.check_call(
        {"action": "look_up", "arguments": {"customer": "C1"}, "credential": made}
    ).allowed


def test_the_grant_the_operator_named_does_not_replace_the_held_one(
    job, sign, tmp_path, monkeypatch
):
    path = tmp_path / "other.json"
    path.write_text(json.dumps(Job().card))
    monkeypatch.setenv("VOUCH_GRANT", str(path))
    assert _decide(job, sign, job.first, "look_up", customer="C1").allowed


def test_the_grant_the_operator_named_is_used_when_none_is_held(job, sign, tmp_path, monkeypatch):
    path = tmp_path / "card.json"
    path.write_text(json.dumps(job.card))
    monkeypatch.setenv("VOUCH_GRANT", str(path))
    job.lead._held = None
    assert _decide(job, sign, job.lead, "look_up", customer="C1").allowed


def test_both_proofs_can_be_asked_for(job, sign):
    both = sign(job.first, "look_up", {"customer": "C1"}, {"post_quantum": True})
    assert _suites(both) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def test_a_call_under_no_card_still_carries_both_proofs(sign):
    made = sign(AgentIdentity(persist=False), "look_up", {"customer": "C1"}, {})
    assert _suites(made) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    assert "delegationChain" not in made["credentialSubject"]


def test_a_refused_call_leaves_no_credential_current(job):
    _current_credential.set({"id": "earlier"})
    with pytest.raises(SigningRefusedError):
        vouch.sign_tools([_tool("deploy", [])], signer=job.first)[0]("prod")
    assert vouch.current_credential() is None


# --- guard=: the wrapper checks each call itself, before the tool runs ----------

#: The wrappers whose tool runs in this process. The others hand the
#: credential to a server, which has the guard.
TAKES_GUARD = {
    name: sign
    for name, sign in WRAPPERS.items()
    if name not in ("MCP CallSigning", "openai sign_tool_call")
}


@pytest.fixture(params=list(TAKES_GUARD), ids=lambda name: name.replace(" ", "-"))
def guarded(request) -> Sign:
    return TAKES_GUARD[request.param]


def test_the_guard_counts_each_call_before_the_tool_runs(job, guarded):
    given = {"guard": job.guard}
    for n, who in enumerate((job.lead, job.first, job.second, job.first)):
        guarded(who, "look_up", {"customer": f"C{n}"}, given)
    for who in (job.lead, job.first, job.second):
        with pytest.raises(SigningRefusedError, match="job limit reached"):
            guarded(who, "look_up", {"customer": "C9"}, given)


def test_the_guard_waits_for_the_owner_and_stops_with_the_job(job, guarded):
    given = {"guard": job.guard}
    with pytest.raises(SigningRefusedError, match="needs the owner's approval"):
        guarded(job.lead, "deploy", {"env": "prod"}, given)
    (request,) = job.store.read()["requests"]
    approve_request(job.owner, job.store, request["n"], job.card)
    guarded(job.lead, "deploy", {"env": "prod"}, given)
    job.stop()
    with pytest.raises(SigningRefusedError, match="job stopped"):
        guarded(job.first, "look_up", {"customer": "C1"}, given)


def test_a_call_under_no_card_is_refused_when_a_guard_is_given(job, guarded):
    with pytest.raises(SigningRefusedError, match="under none"):
        guarded(AgentIdentity(persist=False), "look_up", {"customer": "C1"}, {"guard": job.guard})


def test_something_that_is_not_a_guard_is_refused_at_once(job, guarded):
    with pytest.raises(TypeError, match="guard= takes a vouch.Guard"):
        guarded(job.first, "look_up", {"customer": "C1"}, {"guard": lambda call: True})


def test_the_guards_code_and_help_are_on_the_error(job):
    ran: List[Any] = []
    (deploy,) = vouch.sign_tools([_tool("deploy", ran)], signer=job.lead, guard=job.guard)
    with pytest.raises(SigningRefusedError) as refused:
        deploy("prod")
    assert ran == []
    assert refused.value.code == "job_ask"
    assert refused.value.decision.reason == "needs the owner's approval"
    assert refused.value.help == refused.value.decision.help is not None
    assert vouch.current_credential() is None  # none left for a call that did not run


def test_a_call_whose_record_cannot_be_kept_is_not_counted(job):
    def full_disk(credential: Any) -> None:
        raise OSError("disk full")

    ran: List[Any] = []
    (look_up,) = vouch.sign_tools(
        [_tool("look_up", ran)], signer=job.first, guard=job.guard, on_signed=full_disk
    )
    with pytest.raises(OSError):
        look_up("C1")
    assert ran == [] and _used(job, "look_up") == 0


def _used(job: Job, action: str) -> int:
    """How many calls of ``action`` the card still lets through, taken from 4."""
    left = 0
    while _decide(job, _call_signer, job.lead, action, customer=f"left-{left}").allowed:
        left += 1
    return 4 - left


def test_a_tool_that_fails_after_it_was_let_through_stays_counted(job):
    def look_up(customer: str) -> str:
        raise ConnectionError("the database is down")

    (tool,) = vouch.sign_tools([look_up], signer=job.first, guard=job.guard)
    with pytest.raises(ConnectionError):
        tool("C1")
    assert _used(job, "look_up") == 1


def test_a_second_guard_does_not_let_the_same_credential_through(job):
    """Why guard= is for tools that run here: a server that keeps the same
    record of used credentials refuses the call as a repeat."""
    made = _autosign(job.first, "look_up", {"customer": "C1"}, {"guard": job.guard})
    again = job.guard.check_call(
        {"action": "look_up", "arguments": {"customer": "C1"}, "credential": made}
    )
    assert again.code == "nonce_replay"


def test_a_guard_that_breaks_refuses_the_call(job, monkeypatch):
    def broken(self: Any, request: Any, **call: Any) -> Any:
        raise RuntimeError("secret path /srv/x")

    monkeypatch.setattr(Guard, "check_call", broken)
    ran: List[Any] = []
    (look_up,) = vouch.sign_tools([_tool("look_up", ran)], signer=job.first, guard=job.guard)
    with pytest.raises(SigningRefusedError) as refused:
        look_up("C1")
    assert ran == [] and "secret" not in str(refused.value)


@pytest.mark.parametrize("seam", ["sign_tools", "wrap_callable", "openai", "adk"])
def test_an_async_tool_is_checked_off_the_event_loop(job, monkeypatch, seam):
    import threading

    from vouch.integrations.adk import VouchIntegrator
    from vouch.integrations.openai import signed_tool

    threads: List[int] = []
    whole = Guard.check_call

    def spied(self: Any, request: Any, **call: Any) -> Any:
        threads.append(threading.get_ident())
        return whole(self, request, **call)

    monkeypatch.setattr(Guard, "check_call", spied)
    seen: List[Any] = []

    async def look_up(customer: str) -> str:
        seen.append(vouch.current_credential())
        return f"found {customer}"

    given: Dict[str, Any] = {"signer": job.first, "guard": job.guard}
    tool = {
        "sign_tools": lambda: vouch.sign_tools([look_up], **given)[0],
        "wrap_callable": lambda: wrap_callable(
            look_up, "look_up", CallSigner("t", on_refused="raise", **given)
        ),
        "openai": lambda: signed_tool(look_up, **given),
        "adk": lambda: VouchIntegrator(**given).sign_tools([look_up])[0],
    }[seam]()

    async def main() -> None:
        for n in range(4):
            assert await tool(f"C{n}") == f"found C{n}"
        with pytest.raises(SigningRefusedError) as refused:
            await tool("C5")
        assert refused.value.code == "job_full"

    asyncio.run(main())
    assert len(seen) == 4 and None not in seen
    assert len(threads) == 5 and threading.get_ident() not in threads


def test_one_more_setting_keeps_the_guard(job):
    ran: List[Any] = []
    once = vouch.sign_tools([_tool("deploy", ran)], signer=job.lead, guard=job.guard)
    (twice,) = vouch.sign_tools(once, valid_seconds=30)
    with pytest.raises(SigningRefusedError) as refused:
        twice("prod")
    assert refused.value.code == "job_ask" and ran == []


def test_adk_logs_a_call_the_guard_refused_as_one_that_did_not_run(job, monkeypatch):
    from vouch.integrations.adk import VouchIntegrator

    entries: List[Any] = []
    monkeypatch.setattr(
        VouchIntegrator, "_log_to_cloud", lambda self, entry, level: entries.append(entry)
    )
    (deploy,) = VouchIntegrator(signer=job.lead, guard=job.guard).sign_tools([_tool("deploy", [])])
    with pytest.raises(SigningRefusedError) as refused:
        deploy("prod")
    assert refused.value.code == "job_ask"
    (entry,) = entries
    assert entry.execution_allowed is False and "approval" in entry.error
    assert entry.agent_id == job.lead.did


def test_the_check_for_openai_tool_calls_counts_a_call_under_a_card(job):
    from vouch.guard.openai import check_tool_call

    codes = []
    for n in range(5):
        args = {"customer": f"C{n}"}
        asked = {"function": {"name": "look_up", "arguments": json.dumps(args)}}
        signed = job.first.sign_call("look_up", **args)
        said = check_tool_call(job.guard, asked, signed["credential"])
        codes.append(said.code if not said.allowed else "ran")
    assert codes == ["ran"] * 4 + ["job_full"]
    # A changed argument is refused.
    signed = job.second.sign_call("send_email", to="asha@acme.com")
    other = {"function": {"name": "send_email", "arguments": '{"to": "eve@evil.com"}'}}
    assert not check_tool_call(job.guard, other, signed["credential"]).allowed


# --- what cannot be signed under a card ------------------------------------------


@pytest.mark.parametrize("arguments", [["C1"], "C1", 7])
def test_arguments_with_no_names_are_refused_under_a_card(job, arguments):
    signing = CallSigner("test", signer=job.first)
    with pytest.raises(SigningRefusedError, match="by name"):
        signing.sign("look_up", arguments)


def test_the_holder_gives_way_to_nothing_but_a_grant_in_code(job):
    """A bare signer holds no grant: only the agent itself does."""
    made = _call_signer(job.first.signer, "look_up", {"customer": "C1"}, {})
    assert "delegationChain" not in made["credentialSubject"]
    assert not job.guard.check_call(
        {"action": "look_up", "arguments": {"customer": "C1"}, "credential": made}
    ).allowed


@pytest.mark.parametrize("value", ["yes", 1, 0])
def test_post_quantum_is_true_false_or_left_out(job, value):
    with pytest.raises(ValueError, match="True or False"):
        CallSigner("test", signer=job.first, post_quantum=value)
    with pytest.raises(ValueError, match="True or False"):
        vouch.sign_tools([_tool("look_up", [])], signer=job.first, post_quantum=value)
