"""A call that Vouch Protocol is asked to sign and cannot sign does not run.

Before this change, ``@signed`` and ``vouch.sign_tools`` ran such a call
unsigned with a warning: with no identity, a locked or damaged one, a broken
``VOUCH_KEY`` or a signer that fails. Now the core signing wrapper raises
``SigningRefusedError`` before the function body runs, for every kind of
function, and every framework helper inherits that. A helper that already
answered the model with its refusals answers with this one too.

The section "Unchanged" holds cases that give the same result before and
after this change: identity and keywords of ``sign_tools``, tool classes,
pickling (in one process and in a ``spawn`` process), bound methods, nesting
and signing again, grants and their wording, credential injection and
threads.

Frameworks come from the environment when installed; the tests for one that
is missing are skipped.
"""

import asyncio
import collections
import concurrent.futures
import contextlib
import contextvars
import functools
import importlib
import inspect
import io
import json
import logging
import multiprocessing
import os
import pickle
import random
import re
import signal
import subprocess
import sys
import threading
import time
import types
import warnings
from decimal import Decimal
from typing import Optional

import pytest

import vouch
import vouch.autosign as autosign
from vouch import _operator_grant
from vouch import AgentIdentity, Signer, generate_identity
from vouch.autosign import SigningRefusedError, current_credential
from vouch.keys import KeyManager

# -- setup ------------------------------------------------------------------

_ENV = ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_GRANT")


class _BrokenSigner(Signer):
    """A signer whose key fails, as an unplugged hardware key would."""

    def sign(self, *args, **kwargs):
        raise RuntimeError("the hardware key is unplugged: plug it in")

    sign_post_quantum = sign


@pytest.fixture(autouse=True)
def keystore(monkeypatch, tmp_path):
    """A throwaway keystore with nothing in it, and no identity settings."""
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    keys = str(tmp_path / "keys")
    monkeypatch.setattr(autosign, "KeyManager", lambda: KeyManager(key_dir=keys))
    autosign.reset_default_signer()
    autosign._current_credential.set(None)
    yield KeyManager(key_dir=keys)
    autosign.reset_default_signer()


def _init(keystore) -> str:
    """What ``vouch init`` does: save one identity. Returns its DID."""
    kp = generate_identity()
    keystore.save_identity(kp)
    autosign.reset_default_signer()
    return kp.did


def _jwk_without(name: str) -> str:
    return json.dumps(
        {k: v for k, v in json.loads(generate_identity().private_key_jwk).items() if k != name}
    )


#: Each state in which a call cannot be signed, and what its refusal tells
#: the person to do.
STATES = {
    "no identity": "run `vouch init`",
    "locked": "VOUCH_KEY_PASSPHRASE",
    "damaged": "Restore it from a backup",
    "broken VOUCH_KEY": "it must hold the whole private key, x and d",
    "failing signer": "plug it in",
}


@pytest.fixture(params=list(STATES))
def broken(request, monkeypatch, keystore):
    """One state: ``(signer to pass, or None, the words the refusal holds,
    the state's name)``."""
    signer = None
    if request.param == "locked":
        keystore.save_identity(generate_identity(), password="correct horse")
    elif request.param == "damaged":
        kp = generate_identity()
        keystore.save_identity(kp)
        with open(keystore._get_filename(kp.did), "w", encoding="utf-8") as f:
            f.write("{not json")
    elif request.param == "broken VOUCH_KEY":
        monkeypatch.setenv("VOUCH_KEY", _jwk_without("x"))
    elif request.param == "failing signer":
        kp = generate_identity()
        signer = _BrokenSigner(private_key=kp.private_key_jwk, did=kp.did)
    autosign.reset_default_signer()
    return signer, STATES[request.param], request.param


@pytest.fixture
def signatures(monkeypatch):
    """Every credential signed during the test, as (issuer, action, target,
    resource)."""
    made = []
    original = Signer.sign

    def recording(self, *args, **kwargs):
        credential = original(self, *args, **kwargs)
        intent = credential["credentialSubject"]["intent"]
        made.append((credential["issuer"], intent["action"], intent["target"], intent["resource"]))
        return credential

    monkeypatch.setattr(Signer, "sign", recording)
    return made


# -- what a call did ----------------------------------------------------------


def _outcome(call):
    """What ``call()`` returned, or the error it raised."""
    try:
        return call()
    except Exception as e:  # noqa: BLE001 - frameworks wrap errors in their own types
        return e


def _said(value) -> str:
    """Everything a result or an error says, the errors it came from included."""
    parts, seen = [], set()
    while value is not None and id(value) not in seen:
        seen.add(id(value))
        parts.append(str(value))
        value = (value.__cause__ or value.__context__) if isinstance(value, BaseException) else None
    return " | ".join(parts)


def _assert_refused(call, ran, words):
    said = _said(_outcome(call))
    assert ran == [], f"the tool ran: {said}"
    assert "was not run" in said, said
    assert words in said, said


def _assert_refused_through(framework, fn, ran, words, **options):
    """Make the tool and call it. A wrapper that cannot be set up at all
    (Google ADK with a broken ``VOUCH_KEY``) refuses before any tool runs."""
    call = _outcome(lambda: _through(framework, fn, **options))
    if isinstance(call, Exception):
        assert ran == [] and words in _said(call), _said(call)
        return
    _assert_refused(lambda: call(to="bob"), ran, words)


# -- the tools ----------------------------------------------------------------


def _payer(ran):
    def pay(to: str) -> str:
        """Pay someone."""
        ran.append(to)
        return f"paid {to}"

    return pay


def _args_payer(ran):
    async def pay(args):
        """Pay someone."""
        ran.append(args["to"])
        return {"content": [{"type": "text", "text": f"paid {args['to']}"}]}

    return pay


def _logged(fn):
    """An everyday decorator someone puts around a signed function."""
    if asyncio.iscoroutinefunction(fn):

        @functools.wraps(fn)
        async def logged_async(*args, **kwargs):
            return await fn(*args, **kwargs)

        return logged_async

    @functools.wraps(fn)
    def logged(*args, **kwargs):
        return fn(*args, **kwargs)

    return logged


def _kinds(ran):
    """One function of each kind, and how to run a call of it to the end."""

    def plain(to: str) -> str:
        ran.append(to)
        return f"paid {to}"

    async def coroutine(to: str) -> str:
        ran.append(to)
        return f"paid {to}"

    def generator(to: str):
        ran.append(to)
        yield f"paid {to}"

    async def async_generator(to: str):
        ran.append(to)
        yield f"paid {to}"

    async def collect(made):
        return [part async for part in made]

    return {
        "plain": (plain, lambda fn: fn("bob")),
        "coroutine": (coroutine, lambda fn: asyncio.run(fn("bob"))),
        "generator": (generator, lambda fn: list(fn("bob"))),
        "async generator": (async_generator, lambda fn: asyncio.run(collect(fn("bob")))),
    }


KINDS = list(_kinds([]))


# -- each framework: make a tool of a function, sign it, call it --------------


def _plain(module):
    def make(fn, **options):
        [tool] = importlib.import_module(module).sign_tools([fn], **options)
        return lambda **args: tool(**args)

    return make


def _langchain(fn, **options):
    pytest.importorskip("langchain_core")
    from langchain_core.tools import StructuredTool

    from vouch.integrations.langchain import sign_tools

    name = getattr(fn, "__name__", "pay")
    made = StructuredTool.from_function(fn, name=name, description="A tool.")
    [tool] = sign_tools([made], **options)
    return lambda **args: tool.invoke(args)


def _autogen_tool(fn, **options):
    pytest.importorskip("autogen_core")
    from autogen_core import CancellationToken
    from autogen_core.tools import FunctionTool

    from vouch.integrations.autogen import sign_tools

    [tool] = sign_tools([FunctionTool(fn, description="Pay someone.", name="pay")], **options)
    return lambda **args: asyncio.run(tool.run_json(args, CancellationToken()))


async def _invoke_function_tool(tool, args):
    from agents.tool_context import ToolContext

    ctx = ToolContext(
        context=None, tool_name=tool.name, tool_call_id="c1", tool_arguments=json.dumps(args)
    )
    return await tool.on_invoke_tool(ctx, json.dumps(args))


def _function_tool(fn, **options):
    pytest.importorskip("agents")
    from agents import function_tool

    from vouch.integrations.openai import sign_tools

    # The SDK's own error text hides why a tool failed; without it, the error
    # itself comes back.
    [tool] = sign_tools([function_tool(fn, failure_error_function=None)], **options)
    return lambda **args: asyncio.run(_invoke_function_tool(tool, args))


def _strands(fn, **options):
    pytest.importorskip("strands")
    from strands import tool as make_tool

    from vouch.integrations.strands import sign_tools

    [tool] = sign_tools([make_tool(fn)], **options)

    async def run(args):
        events = [e async for e in tool.stream({"toolUseId": "c1", "input": args}, {})]
        result = events[-1].tool_result
        text = " ".join(str(c.get("text")) for c in result["content"])
        return text if result["status"] == "success" else f"error: {text}"

    return lambda **args: asyncio.run(run(args))


def _scripted(name, arguments, answers):
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
    from pydantic_ai.models.function import FunctionModel

    def respond(messages, info):
        returns = [
            part
            for m in messages
            for part in getattr(m, "parts", [])
            if isinstance(part, ToolReturnPart)
        ]
        if not returns:
            return ModelResponse(parts=[ToolCallPart(name, arguments, tool_call_id="c1")])
        answers.extend(str(p.content) for p in returns)
        return ModelResponse(parts=[TextPart("done")])

    return FunctionModel(respond)


def _pydantic(fn, **options):
    pytest.importorskip("pydantic_ai")
    from pydantic_ai import Agent as PydanticAgent

    from vouch.integrations.pydantic_ai import sign_tools

    toolset = sign_tools([fn], **options)

    def call(**args):
        answers = []
        PydanticAgent(_scripted(fn.__name__, args, answers), toolsets=[toolset]).run_sync("go")
        return " ".join(answers)

    return call


def _llama(fn, asynchronous=False, **options):
    pytest.importorskip("llama_index.core")
    from llama_index.core.tools import FunctionTool

    from vouch.integrations.llama_index import sign_tools

    [tool] = sign_tools([FunctionTool.from_defaults(fn=fn)], **options)
    if asynchronous:
        return lambda **args: str(asyncio.run(tool.acall(**args)))
    return lambda **args: str(tool.call(**args))


def _agent_framework(fn, **options):
    pytest.importorskip("agent_framework")
    from agent_framework import tool as make_tool

    from vouch.integrations.agent_framework import sign_tools

    [tool] = sign_tools([make_tool(fn)], **options)

    def call(**args):
        result = asyncio.run(tool.invoke(arguments=args))
        return " ".join(str(getattr(c, "text", c)) for c in result)

    return call


def _handler_tool(handler, **options):
    pytest.importorskip("claude_agent_sdk")
    from claude_agent_sdk import tool as make_tool

    from vouch.integrations.claude_agent_sdk import sign_tools

    [tool] = sign_tools([make_tool("pay", "Pay someone.", {"to": str})(handler)], **options)

    def call(**args):
        result = asyncio.run(tool.handler(args))
        return " ".join(c["text"] for c in result["content"])

    return call


def _adk(fn, **options):
    from vouch.integrations.adk import VouchIntegrator

    [tool] = VouchIntegrator(**options).sign_tools([fn])
    return lambda **args: tool(**args)


FRAMEWORKS = {
    "core": _plain("vouch"),
    "langchain": _langchain,
    "langchain-function": _plain("vouch.integrations.langchain"),
    "langgraph": _plain("vouch.integrations.langgraph"),
    "crewai": _plain("vouch.integrations.crewai"),
    "autogen": _plain("vouch.integrations.autogen"),
    "autogen-tool": _autogen_tool,
    "autogpt": _plain("vouch.integrations.autogpt"),
    "google": _plain("vouch.integrations.google"),
    "vertex-ai": _plain("vouch.integrations.vertex_ai"),
    "openai": _plain("vouch.integrations.openai"),
    "openai-function-tool": _function_tool,
    "strands": _strands,
    "pydantic-ai": _pydantic,
    "llama-index": _llama,
    "llama-index-async": functools.partial(_llama, asynchronous=True),
    "agent-framework": _agent_framework,
    "claude-agent-sdk": _handler_tool,
    "google-adk": _adk,
}


def _async_payer(ran):
    async def pay(to: str) -> str:
        """Pay someone."""
        ran.append(to)
        return f"paid {to}"

    return pay


#: The helpers that take an ``async def`` function, called from an event loop.
ASYNC_FRAMEWORKS = ["core", "langchain-function", "langgraph", "openai", "google-adk"]


def _body(framework, ran):
    return (_args_payer if framework == "claude-agent-sdk" else _payer)(ran)


def _through(framework, fn, **options):
    return FRAMEWORKS[framework](fn, **options)


# =============================================================================
# Refused now
# =============================================================================


@pytest.mark.parametrize("kind", KINDS)
def test_a_signed_function_that_cannot_be_signed_does_not_run(kind, broken):
    """Every kind of function, in every state: refused before its body runs
    (a generator when it is called, before its first step)."""
    signer, words, state = broken
    ran = []
    fn, run = _kinds(ran)[kind]
    signed = vouch.signed(fn, signer=signer)
    with pytest.raises(SigningRefusedError) as refused:
        run(signed)
    assert ran == []
    message = str(refused.value)
    assert message.startswith(f"{fn.__name__} was not run: ") and words in message
    assert current_credential() is None
    # "There is no identity" only when none is saved.
    said = {"no identity": "there is no identity to sign it ("}
    said.update({"failing signer": "it cannot be signed ("})
    assert said.get(state, "it could not be signed (") in message


@pytest.mark.parametrize("kind", KINDS)
def test_the_core_sign_tools_refuses_too(kind, broken):
    signer, words, _ = broken
    ran = []
    fn, run = _kinds(ran)[kind]
    [tool] = vouch.sign_tools([fn], signer=signer)
    with pytest.raises(SigningRefusedError, match="was not run"):
        run(tool)
    assert ran == []


def test_a_refusal_clears_the_credential_of_an_earlier_call():
    agent = AgentIdentity(persist=False)
    vouch.signed(_payer([]), signer=agent.signer)("ann")
    assert current_credential() is not None
    with pytest.raises(SigningRefusedError):
        vouch.signed(_payer([]))("bob")
    assert current_credential() is None


@pytest.mark.parametrize(
    "key",
    [
        _jwk_without("x"),
        json.dumps({**json.loads(generate_identity().private_key_jwk), "x": "AAAA"}),
        json.dumps({**json.loads(generate_identity().private_key_jwk), "d": "AAAA"}),
        "{not a key",
    ],
    ids=["no x", "bad x", "bad d", "not JSON"],
)
def test_a_broken_vouch_key_says_so_every_time(monkeypatch, key):
    """Never "('x')", never the advice to run `vouch init`, and no key."""
    monkeypatch.setenv("VOUCH_KEY", key)
    autosign.reset_default_signer()
    ran = []
    pay = vouch.signed(_payer(ran))
    said = []
    for _ in range(3):
        with pytest.raises(SigningRefusedError) as refused:
            pay("bob")
        said.append(str(refused.value))
    assert ran == [] and said[0] == said[1] == said[2]
    assert "VOUCH_KEY" in said[0] and "vouch init" not in said[0], said[0]
    assert "('x')" not in said[0]
    secret = json.loads(key).get("d") if key.startswith('{"') else None
    assert secret is None or secret not in said[0]


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_framework_helper_refuses_a_call_it_cannot_sign(framework, broken):
    signer, words, _ = broken
    ran = []
    options = {} if signer is None else {"signer": signer}
    _assert_refused_through(framework, _body(framework, ran), ran, words, **options)


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_signed_function_inside_a_framework_tool_is_refused(framework, broken):
    """A tool made from a function signed with ``@signed`` and no grant.
    Before: it ran unsigned through every helper but Google ADK."""
    signer, words, _ = broken
    ran = []
    fn = vouch.signed(_body(framework, ran), signer=signer)
    _assert_refused_through(framework, fn, ran, words)


@pytest.mark.parametrize("framework", ["langchain", "google", "autogen-tool", "strands"])
def test_a_signed_function_inside_another_decorator_is_refused(framework):
    ran = []
    call = _through(framework, _logged(vouch.signed(_body(framework, ran))))
    _assert_refused(lambda: call(to="bob"), ran, STATES["no identity"])


def _tool_kit(framework):
    """How to make the framework's tool from a function, the helper that
    signs it, how the framework calls it, and the function it holds. The
    OpenAI SDK's tool keeps its own error answer, which says only that an
    error occurred."""
    if framework == "openai-function-tool":
        pytest.importorskip("agents")
        from agents import function_tool

        from vouch.integrations.openai import sign_tools

        def call(tool, **args):
            return asyncio.run(_invoke_function_tool(tool, args))

        return function_tool, sign_tools, call, lambda tool: tool.on_invoke_tool
    if framework.startswith("llama-index"):
        pytest.importorskip("llama_index.core")
        from llama_index.core.tools import FunctionTool

        from vouch.integrations.llama_index import sign_tools

        def call(tool, **args):
            return str(
                asyncio.run(tool.acall(**args)) if "async" in framework else tool.call(**args)
            )

        return lambda fn: FunctionTool.from_defaults(fn=fn), sign_tools, call, lambda t: t._fn
    pytest.importorskip("agent_framework")
    from agent_framework import tool as make_tool

    from vouch.integrations.agent_framework import sign_tools

    def call(tool, **args):
        result = asyncio.run(tool.invoke(arguments=args))
        return " ".join(str(getattr(c, "text", c)) for c in result)

    return make_tool, sign_tools, call, lambda tool: tool.func


_BUILDS_THE_TOOL = ["openai-function-tool", "llama-index", "llama-index-async", "agent-framework"]


@pytest.mark.parametrize("framework", _BUILDS_THE_TOOL)
def test_a_signed_function_in_a_tool_signs_once_and_can_be_signed_again(
    framework, keystore, signatures
):
    """With an identity, the call is signed once. Signed again, nothing
    stacks; signed again with a signer, the call is signed once, with that
    signer. The same as before this change."""
    did, agent, ran = _init(keystore), AgentIdentity(persist=False), []
    make, sign_tools, call, inside = _tool_kit(framework)
    [tool] = sign_tools([make(vouch.signed(_payer(ran)))])
    depth = _layers(inside(tool))
    for _ in range(100):
        [tool] = sign_tools([tool])
    assert _layers(inside(tool)) == depth
    assert "paid bob" in str(call(tool, to="bob"))
    assert [made[0] for made in signatures] == [did]
    [mine] = sign_tools([tool], signer=agent.signer)
    assert "paid ann" in str(call(mine, to="ann"))
    assert [made[0] for made in signatures] == [did, agent.did] and ran == ["bob", "ann"]


def test_pydantic_ai_stops_when_a_signed_function_is_refused(broken):
    """The function signs, or refuses, for itself, as before this change. Its
    refusal stops the run, as any error from a tool does. Nothing ran."""
    signer, words, _ = broken
    ran = []
    with pytest.raises(SigningRefusedError, match="pay was not run"):
        _pydantic(vouch.signed(_payer(ran), signer=signer))(to="bob")
    assert ran == []


def test_your_own_decorator_on_a_signed_tool_still_runs(keystore, signatures):
    """A decorator of your own (here a wrapt one) around a function a helper
    signed stays on when another helper signs it again, and the call is signed
    once. Before: once any signed function had been through a helper, the
    decorator was taken off without a word."""
    wrapt = pytest.importorskip("wrapt")
    pytest.importorskip("llama_index.core")
    pytest.importorskip("agent_framework")
    from agent_framework import tool as make_tool
    from llama_index.core.tools import FunctionTool

    from vouch.integrations.agent_framework import sign_tools as agent_framework
    from vouch.integrations.llama_index import sign_tools as llama_index

    did, ran, traced = _init(keystore), [], []

    @wrapt.decorator
    def audit(wrapped, instance, args, kwargs):
        traced.append(kwargs or args)
        return wrapped(*args, **kwargs)

    llama_index([FunctionTool.from_defaults(fn=vouch.signed(_payer([])))])
    [tool] = llama_index([FunctionTool.from_defaults(fn=_payer(ran))])
    [mine] = agent_framework([make_tool(audit(tool.real_fn), name="pay")])
    answer = asyncio.run(mine.invoke(arguments={"to": "bob"}))
    assert "paid bob" in " ".join(str(getattr(c, "text", c)) for c in answer)
    assert traced and ran == ["bob"] and [made[0] for made in signatures] == [did]
    with pytest.raises(ValueError, match="signed already, inside another decorator"):
        vouch.signed(audit(tool.real_fn), target="bank")  # as before this change


def test_a_copy_of_a_signed_tool_keeps_its_grant():
    """A hand-made copy of a signed tool (to rename it, say), signed again,
    still signs under its grant. Before: it was signed with no grant."""
    from vouch.integrations._toolsign import CallSigner, wrap_callable

    owner, me, ran = AgentIdentity(persist=False), AgentIdentity(persist=False), []
    grant = owner.delegate(action="pay", target="bank", resource="acct/alice", to=me.did)
    signing = CallSigner("x", signer=me.signer, parent_credential=grant, resource="acct/{to}")
    tool = wrap_callable(_payer(ran), "pay", signing)
    copy = types.FunctionType(
        tool.__code__, tool.__globals__, tool.__name__, tool.__defaults__, tool.__closure__
    )
    copy.__dict__.update(tool.__dict__)
    [again] = vouch.sign_tools([copy])
    assert "under the grant" in again("mallory") and ran == []
    assert again("alice") == "paid alice" and ran == ["alice"]


def _in_cents(fn):
    """An everyday decorator of your own: it turns the amount into cents."""

    @functools.wraps(fn)
    def in_cents(to: str, amount: int) -> str:
        return fn(to, amount * 100)

    return in_cents


def _in_cents_wrapt(fn):
    wrapt = pytest.importorskip("wrapt")

    @wrapt.decorator
    def in_cents(wrapped, instance, args, kwargs):
        bound = inspect.signature(wrapped).bind(*args, **kwargs)
        bound.arguments["amount"] *= 100
        return wrapped(*bound.args, **bound.kwargs)

    return in_cents(fn)


#: Every helper that makes a tool of a function.
_FUNCTION_HELPERS = [name for name in FRAMEWORKS if name != "claude-agent-sdk"]


@pytest.mark.parametrize("decorator", [_in_cents, _in_cents_wrapt], ids=["functools", "wrapt"])
@pytest.mark.parametrize("framework", _FUNCTION_HELPERS)
def test_a_decorator_that_changes_the_amount_cannot_spend_past_the_grant(framework, decorator):
    """Your decorator turns 5 into 500 on its way to a signed function. The
    function signs the 500 it gets, so a grant that caps spend at 100 refuses
    it, through every helper, as before this change. No helper signs the 5
    the decorator was given."""
    owner, me, ran = AgentIdentity(persist=False), AgentIdentity(persist=False), []
    grant = owner.delegate(
        action="pay", target="bank", resource="accounts", to=me.did, max_spend=100
    )

    @vouch.signed(
        signer=me.signer,
        parent_credential=grant,
        target="bank",
        resource="accounts",
        amount="amount",
    )
    def pay(to: str, amount: int) -> str:
        """Pay someone."""
        ran.append(amount)
        return f"paid {amount}"

    call = _outcome(lambda: _through(framework, decorator(pay)))
    outcome = call if isinstance(call, Exception) else _outcome(lambda: call(to="bob", amount=5))
    said = _said(outcome)
    # Google ADK will not take a signed function inside another decorator.
    words = "inside another decorator" if framework == "google-adk" else "this spends 500"
    assert ran == [] and words in said, said


# With the real defaults: a signer that is told post_quantum=False counts as
# one given an option, and this test is about a wrapper given none.
@pytest.mark.post_quantum_default
def test_a_partial_signs_what_it_passes_on():
    """A partial that fills in who is paid: the signed function signs that
    name, so a grant for alice refuses it, as before this change."""
    from vouch.integrations._toolsign import CallSigner, wrap_callable

    owner, me, ran = AgentIdentity(persist=False), AgentIdentity(persist=False), []
    grant = owner.delegate(action="send", target="alice", resource="notes", to=me.did)

    @vouch.signed(signer=me.signer, parent_credential=grant, target="{to}", resource="notes")
    def send(to: str, note: str) -> str:
        ran.append(to)
        return f"sent to {to}"

    to_mallory = functools.partial(send, "mallory")
    for tool in (
        wrap_callable(to_mallory, "send", CallSigner("x")),
        *vouch.sign_tools([to_mallory]),
    ):
        with pytest.raises(
            SigningRefusedError, match="send was not run: it cannot be signed under"
        ):
            tool(note="hi")
    assert ran == []


_M_HELPERS = [
    "core",
    "openai-function-tool",
    "pydantic-ai",
    "llama-index",
    "agent-framework",
    "strands",
]


@pytest.mark.parametrize("framework", _M_HELPERS)
def test_a_template_filled_from_a_default_signs_through_every_helper(framework, signatures):
    """The function signs the arguments it gets, its own defaults included,
    so the call runs everywhere, as before this change."""
    me, ran = AgentIdentity(persist=False), []

    @vouch.signed(signer=me.signer, resource="cal/{user}/{day}")
    def book(user: str, day: str = "today") -> str:
        """Book a day."""
        ran.append((user, day))
        return f"booked {user} {day}"

    assert "booked bob today" in str(_through(framework, book)(user="bob"))
    assert ran == [("bob", "today")] and signatures[-1][3] == "cal/bob/today"


@pytest.mark.parametrize("framework", _M_HELPERS)
def test_a_template_that_does_not_fit_is_refused_through_every_helper(framework):
    """With no grant, a template the call does not fill refuses the call,
    through every helper as when called directly, and the message names the
    argument. Before: the call ran, signed with the action's name as its
    resource."""
    me, ran = AgentIdentity(persist=False), []

    @vouch.signed(signer=me.signer, resource="notes/{folder}")
    def save(text: str, folder: Optional[str] = None) -> str:
        """Save a note."""
        ran.append(folder)
        return f"saved in {folder}"

    said = _said(_outcome(lambda: _through(framework, save)(text="hi", folder=None)))
    assert ran == [] and "names {folder}, which this call does not pass" in said, said


def _openai_signed_tool(fn, **options):
    from vouch.integrations.openai import signed_tool

    tool = signed_tool(fn, **options)
    return lambda **args: tool(**args)


@pytest.mark.parametrize("framework", ["signed_tool", "openai", "openai-function-tool"])
def test_an_openai_template_that_does_not_fit_refuses_the_call(framework):
    """OpenAI's own ``resource=`` template, which the call does not fill:
    refused with SigningRefusedError naming the argument (a FunctionTool
    answers the model with it), as ``@signed`` refuses. Before: the
    template's ValueError came out, and the FunctionTool answered with it."""
    me, ran = AgentIdentity(persist=False), []

    def save(text: str, folder: Optional[str] = None) -> str:
        """Save a note."""
        ran.append(folder)
        return f"saved in {folder}"

    make = _openai_signed_tool if framework == "signed_tool" else FRAMEWORKS[framework]
    outcome = _outcome(lambda: make(save, signer=me.signer, resource="notes/{folder}")(text="hi"))
    said = _said(outcome)
    assert ran == [], said
    assert "save was not run: it cannot be signed" in said, said
    assert "names {folder}, which this call does not pass" in said, said
    if isinstance(outcome, Exception):
        assert isinstance(outcome, SigningRefusedError), said


def test_an_openai_function_tool_signs_the_amount_the_function_gets():
    """The SDK turns the model's "12.5" into a Decimal, and the function signs
    that. The same before this change."""
    me, ran = AgentIdentity(persist=False), []

    @vouch.signed(signer=me.signer, amount="amount")
    def pay(to: str, amount: Decimal) -> str:
        """Pay someone."""
        ran.append(amount)
        return f"paid {amount}"

    assert "paid 12.5" in str(_through("openai-function-tool", pay)(to="bob", amount="12.5"))
    assert ran == [Decimal("12.5")]


@pytest.mark.parametrize("framework", ["pydantic-ai", "openai-function-tool"])
def test_a_node_from_a_llama_index_tool_reads_no_grant(framework, monkeypatch, tmp_path):
    """A LangGraph node taken from a LlamaIndex tool, in another helper,
    still signs only that it ran, under no grant. The same before this change."""
    pytest.importorskip("llama_index.core")
    from llama_index.core.tools import FunctionTool

    from vouch.integrations.langgraph import sign_node
    from vouch.integrations.llama_index import sign_tools

    me, ran = AgentIdentity(persist=False), []
    _grant_named(monkeypatch, tmp_path, to=me.did)

    @sign_node(signer=me.signer)
    def step(state: str) -> str:
        """Take a step."""
        ran.append(state)
        return "stepped"

    [tool] = sign_tools([FunctionTool.from_defaults(fn=step)])
    assert "stepped" in str(_through(framework, tool.real_fn)(state="s")) and ran == ["s"]


def test_strands_never_leaves_a_call_handed_over_while_it_waits():
    """Strands refuses the model's input, so the tool never runs and the
    tool's stream waits at its error. A call in the same task meanwhile
    signs for itself, so one outside the grant is refused. Before: it ran
    under the stream's credential."""
    pytest.importorskip("strands")
    from strands import tool as make_tool

    from vouch.integrations.strands import sign_tools

    owner, me, ran = AgentIdentity(persist=False), AgentIdentity(persist=False), []
    grant = owner.delegate(action="pay", target="bank", resource="acct/alice", to=me.did)

    @vouch.signed(signer=me.signer, parent_credential=grant, target="bank", resource="acct/{to}")
    def pay(to: str, n: int) -> str:
        """Pay someone."""
        ran.append(to)
        return f"paid {to}"

    [tool] = sign_tools([make_tool(pay)], signer=me.signer)

    async def meanwhile():
        stream = tool.stream({"toolUseId": "c1", "input": {"to": "alice", "n": "no"}}, {})
        event = await stream.__anext__()
        assert event.tool_result["status"] == "error"
        outcome = _outcome(lambda: pay("mallory", 1))
        await stream.aclose()
        return outcome

    outcome = asyncio.run(meanwhile())
    assert isinstance(outcome, SigningRefusedError) and ran == [], outcome


@pytest.mark.parametrize("helper", ["core", "openai-function-tool", "pydantic-ai", "strands"])
def test_a_function_a_helper_signed_can_be_signed_again_under_a_grant(helper, signatures):
    """Taken from a LlamaIndex tool and given a grant, it is signed once,
    under the grant. Before: three of these helpers refused it as "signed
    already, inside another decorator"."""
    pytest.importorskip("llama_index.core")
    from llama_index.core.tools import FunctionTool

    from vouch.integrations.llama_index import sign_tools

    owner, me, ran = AgentIdentity(persist=False), AgentIdentity(persist=False), []
    grant = owner.delegate(action="pay", target="bank", resource="accounts", to=me.did)
    [tool] = sign_tools([FunctionTool.from_defaults(fn=vouch.signed(_payer(ran)))])
    options = {
        "signer": me.signer,
        "parent_credential": grant,
        "target": "bank",
        "resource": "accounts",
    }
    del signatures[:]  # the grant's own
    assert "paid bob" in str(_through(helper, tool.real_fn, **options)(to="bob"))
    assert ran == ["bob"] and [made[:2] for made in signatures] == [(me.did, "pay")]


@pytest.mark.parametrize("why", ["no usable identity", "failing signer"])
@pytest.mark.parametrize("signed", [False, True], ids=["plain", "signed"])
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_refused_call_leaves_no_credential_behind(framework, signed, why, keystore, monkeypatch):
    """After a call that was refused, current_credential() is None, never the
    credential of the call before it. Before: through a helper, a signed
    function's refused call left the earlier credential current."""
    if framework == "google-adk" and why == "no usable identity":
        pytest.skip("it keeps the identity it was set up with")
    _init(keystore)
    ran = []
    body = _body(framework, ran)
    call = _through(framework, vouch.signed(body) if signed else body)
    assert "paid alice" in _said(_outcome(lambda: call(to="alice")))
    if why == "failing signer":
        monkeypatch.setattr(Signer, "sign", _BrokenSigner.sign)
    else:
        keystore.save_identity(generate_identity())  # two now, and none is named
        autosign.reset_default_signer()
    assert "was not run" in _said(_outcome(lambda: call(to="bob")))
    assert current_credential() is None and ran == ["alice"]


def test_google_adk_leaves_no_earlier_credential_behind():
    vouch.signed(_payer([]), signer=AgentIdentity(persist=False).signer)("ann")
    assert current_credential() is not None
    ran = []
    _assert_refused(lambda: _adk(_payer(ran))(to="bob"), ran, STATES["no identity"])
    assert current_credential() is None


def test_google_adk_names_why_its_own_key_cannot_sign(monkeypatch):
    """VOUCH_KEY holds one key and VOUCH_DID names the did:key of another.
    The refusal says so, as before this change, never "run `vouch init`",
    which would not help."""
    from vouch.keys.source import did_key_for

    other = did_key_for(generate_identity().private_key_jwk)
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", other)
    ran = []
    refused = _outcome(lambda: _adk(_payer(ran), did=other)(to="bob"))
    said = _said(refused)
    assert ran == [] and "is the did:key of a different key" in said, said
    assert "vouch init" not in said
    # A key that is there but cannot sign: not "there is no identity".
    assert "pay was not run: it could not be signed (VOUCH_KEY cannot sign: " in said, said


def _on_signed_fails(credential):
    raise RuntimeError("audit store down")


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_call_whose_on_signed_fails_leaves_no_credential_behind(framework):
    """on_signed (often the audit sink) fails, so the call does not run, and
    its credential is not left current. Before: current_credential() still
    gave the credential of the call that did not run."""
    me, ran = AgentIdentity(persist=False), []
    options = {"signer": me.signer, "on_signed": _on_signed_fails}
    if framework == "google-adk":  # it takes on_signed from the function's own settings
        call = _through(framework, vouch.signed(_body(framework, ran), **options))
    else:
        call = _through(framework, _body(framework, ran), **options)
    outcome = _outcome(lambda: call(to="bob"))
    assert ran == [] and "audit store down" in _said(outcome)
    assert current_credential() is None


def _audit_that_signs(me):
    """An ``on_signed`` that signs things of its own: an audit note, and a
    call to another signed function."""
    note = vouch.signed(
        lambda: "noted", action="note", target="log", resource="notes", signer=me.signer
    )

    def audit(credential):
        vouch.sign_intent("audit", target="log", resource="audit-log", signer=me.signer)
        note()

    return audit


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_an_on_signed_that_signs_never_changes_the_credential_the_call_runs_with(framework):
    """``on_signed`` signs an audit note and calls another signed function:
    the tool still runs with the credential of its own call, and
    ``current_credential()`` inside it gives that one. The case of review 15:
    it gave the audit note's."""
    me, inside = AgentIdentity(persist=False), []

    def pay(to: str) -> str:
        """Pay someone."""
        inside.append(current_credential())
        return f"paid {to}"

    async def pay_args(args):
        """Pay someone."""
        inside.append(current_credential())
        return {"content": [{"type": "text", "text": f"paid {args['to']}"}]}

    body = pay_args if framework == "claude-agent-sdk" else pay
    options = {"signer": me.signer, "on_signed": _audit_that_signs(me)}
    if framework == "google-adk":  # it takes on_signed from the function's own settings
        call = _through(framework, vouch.signed(body, **options))
    else:
        call = _through(framework, body, **options)
    assert "paid bob" in _said(_outcome(lambda: call(to="bob")))
    assert [c["credentialSubject"]["intent"]["action"] for c in inside] == ["pay"]


@pytest.mark.parametrize("framework", ["openai-function-tool", "pydantic-ai", "strands"])
def test_a_signed_function_inside_a_tool_gets_the_tools_credential_whatever_on_signed_signs(
    framework,
):
    """A signed function inside a tool that signs the call itself and hands
    it over: the function gets the tool's credential for this call, as
    ``vouch_credential`` and as ``current_credential()``, even when the
    tool's ``on_signed`` signed something else in between. The case of
    review 15: it got the audit note."""
    me, inside = AgentIdentity(persist=False), []

    @vouch.signed(signer=me.signer, target="bank")
    def pay(to: str, vouch_credential=None) -> str:
        """Pay someone."""
        inside.append((vouch_credential, current_credential()))
        return f"paid {to}"

    call = _through(framework, pay, target="bank", on_signed=_audit_that_signs(me))
    assert "paid bob" in _said(_outcome(lambda: call(to="bob")))
    [(injected, current)] = inside
    assert injected is current
    assert injected["credentialSubject"]["intent"]["action"] == "pay"


async def _async_audit(credential):
    raise RuntimeError("audit store down")


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_an_async_on_signed_is_refused_when_the_tool_is_made(framework):
    """Nothing awaits on_signed, so an async one would never run (and the call
    would run unaudited). It is refused when the tool is made. Before: the
    call ran, and the audit never did."""
    me, ran = AgentIdentity(persist=False), []
    options = {"signer": me.signer, "on_signed": _async_audit}
    if framework == "google-adk":  # it takes on_signed from the function's own settings
        made = _outcome(lambda: _through(framework, vouch.signed(_body(framework, ran), **options)))
    else:
        made = _outcome(lambda: _through(framework, _body(framework, ran), **options))
    assert isinstance(made, TypeError), made
    assert "on_signed must be a plain function" in str(made) and ran == []


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_an_on_signed_that_returns_a_coroutine_refuses_the_call(framework, recwarn):
    """A plain function that hands back a coroutine: the call does not run,
    no credential stays current, and the coroutine is closed, never left
    unawaited."""
    me, ran = AgentIdentity(persist=False), []
    options = {"signer": me.signer, "on_signed": lambda credential: _async_audit(credential)}
    if framework == "google-adk":
        call = _through(framework, vouch.signed(_body(framework, ran), **options))
    else:
        call = _through(framework, _body(framework, ran), **options)
    said = _said(_outcome(lambda: call(to="bob")))
    assert "on_signed returned a coroutine; the audit did not run" in said, said
    assert ran == [] and current_credential() is None
    assert not [w for w in recwarn if "never awaited" in str(w.message)]


class _AsyncAudit:
    async def __call__(self, credential):
        raise RuntimeError("audit store down")


class _InheritedAsyncAudit(_AsyncAudit):
    """Its async ``__call__`` comes from the class above."""


@pytest.mark.parametrize(
    "audit",
    [_async_audit, _AsyncAudit(), _InheritedAsyncAudit()],
    ids=["function", "object", "inherited"],
)
def test_an_async_on_signed_of_any_kind_is_refused_when_the_tool_is_made(audit):
    """An object whose async ``__call__`` comes from a base class is refused
    when the tool is made too. Before: only its call was refused."""
    with pytest.raises(TypeError, match="on_signed must be a plain function"):
        vouch.signed(_payer([]), signer=AgentIdentity(persist=False).signer, on_signed=audit)


@pytest.mark.parametrize("schedule", ["create_task", "ensure_future"])
def test_an_on_signed_that_schedules_the_audit_lets_the_call_run(schedule):
    """on_signed starts the audit as a task and does not wait for it. That
    is its own choice, so the call runs and the audit runs, as before this
    change. Only a coroutine nobody started is refused."""
    me, ran, audited = AgentIdentity(persist=False), [], []

    async def send_audit(credential):
        audited.append(credential["credentialSubject"]["intent"]["action"])

    start = getattr(asyncio, schedule)

    @vouch.signed(signer=me.signer, on_signed=lambda credential: start(send_audit(credential)))
    async def pay(amount):
        ran.append(amount)
        return "paid"

    async def main():
        answer = await pay(5)
        await asyncio.sleep(0.05)
        return answer

    assert asyncio.run(main()) == "paid"
    assert ran == [5] and audited == ["pay"]


def _interrupts(credential):
    raise KeyboardInterrupt


@pytest.mark.parametrize("framework", ["core", "call-signer", "llama-index", "google-adk"])
def test_an_on_signed_that_is_interrupted_leaves_no_credential_behind(framework):
    """on_signed raises KeyboardInterrupt, which is no Exception. The call does
    not run, and its credential is not left current. Before: through the
    framework helpers and Google ADK it was."""
    from vouch.integrations._toolsign import CallSigner

    me, ran = AgentIdentity(persist=False), []
    options = {"signer": me.signer, "on_signed": _interrupts}
    if framework == "call-signer":
        call = lambda to: CallSigner("x", **options).sign("pay", {"to": to})  # noqa: E731
    elif framework == "google-adk":
        call = _through(framework, vouch.signed(_payer(ran), **options))
    else:
        call = _through(framework, _payer(ran), **options)
    with pytest.raises(KeyboardInterrupt):
        call(to="bob")
    assert ran == [] and current_credential() is None


def test_a_langchain_tool_hands_back_no_credential_when_on_signed_fails():
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool as make_tool

    from vouch.integrations.langchain import sign_tools

    me, ran = AgentIdentity(persist=False), []
    [tool] = sign_tools([make_tool(_payer(ran))], signer=me.signer, on_signed=_on_signed_fails)
    assert "audit store down" in _said(_outcome(lambda: tool.invoke({"to": "bob"})))
    assert ran == [] and current_credential() is None


def test_sign_tool_call_leaves_no_earlier_credential_when_the_grant_is_unusable(
    monkeypatch, tmp_path
):
    """VOUCH_GRANT names a file that is no grant: the call is not signed, and
    the earlier call's credential is no longer current."""
    from vouch.integrations.openai import sign_tool_call

    me = AgentIdentity(persist=False)
    call = {"id": "c1", "function": {"name": "send", "arguments": '{"to": "bob"}'}}
    assert sign_tool_call(call, signer=me.signer) is current_credential()
    (tmp_path / "grant.json").write_text("not a grant")
    monkeypatch.setenv("VOUCH_GRANT", str(tmp_path / "grant.json"))
    from vouch._operator_grant import OperatorGrantError

    with pytest.raises(OperatorGrantError):
        sign_tool_call(call, signer=me.signer)
    assert current_credential() is None


@pytest.mark.parametrize("helper", ["openai", "langgraph"])
def test_pydantic_ai_refuses_a_function_another_helper_signed(helper):
    """A function signed by the OpenAI or LangGraph helper refuses for
    itself. Before: it ran unsigned."""
    pytest.importorskip("pydantic_ai")
    ran = []
    if helper == "openai":
        from vouch.integrations.openai import signed_tool as sign
    else:
        from vouch.integrations.langgraph import sign_node as sign
    _assert_refused(lambda: _pydantic(sign(_payer(ran)))(to="bob"), ran, STATES["no identity"])


def test_pydantic_ai_runs_a_node_that_reads_no_grant(keystore, monkeypatch, tmp_path):
    """A LangGraph node signs under no grant, so a VOUCH_GRANT it never reads
    does not stop it. The same before this change."""
    pytest.importorskip("pydantic_ai")
    from vouch.integrations.langgraph import sign_node

    _init(keystore)
    monkeypatch.setenv("VOUCH_GRANT", str(tmp_path / "no-such-grant.json"))
    ran = []
    assert _pydantic(sign_node(_payer(ran)))(to="bob") == "paid bob"
    assert ran == ["bob"]


def test_pydantic_ai_stops_when_a_tool_calls_itself_outside_its_grant(keystore):
    """The tool moved money, then called itself for a second move outside
    its grant. The model is never told it "did not run": the run stops."""
    pytest.importorskip("pydantic_ai")
    owner, me = AgentIdentity(persist=False), AgentIdentity(persist=False)
    grant = owner.delegate(action="move", target="bank", resource="accounts", to=me.did)
    moved = []

    @vouch.signed(signer=me.signer, parent_credential=grant, target="bank", resource="{acct}")
    def move(acct: str) -> str:
        moved.append(acct)
        if acct == "accounts/7":
            move("savings/1")  # outside the grant: refused
        return "moved"

    with pytest.raises(SigningRefusedError, match="move was not run: it cannot be signed under"):
        _pydantic(move)(acct="accounts/7")
    assert moved == ["accounts/7"]


def test_pydantic_ai_runs_your_decorator_before_a_signed_function_refuses():
    """A decorator of your own around a signed function runs first, as it
    does everywhere, and the refusal then stops the run. Put ``@signed``
    outermost to refuse before any of it runs."""
    pytest.importorskip("pydantic_ai")
    ran = []

    def hold_first(fn):
        @functools.wraps(fn)
        def held(*args, **kwargs):
            ran.append("hold placed")
            return fn(*args, **kwargs)

        return held

    with pytest.raises(SigningRefusedError, match="pay was not run"):
        _pydantic(hold_first(vouch.signed(_payer(ran))))(to="bob")
    assert ran == ["hold placed"]


def test_pydantic_ai_still_stops_when_a_helper_is_refused_inside_a_tool_that_ran():
    """A refusal from inside the tool body, after it started, is not answered
    as "the tool did not run": it stops the run, as before."""
    pytest.importorskip("pydantic_ai")
    agent = AgentIdentity(persist=False)
    ran = []
    helper = vouch.signed(_payer([]))  # no identity: refused

    @vouch.signed(signer=agent.signer)
    def pay(to: str) -> str:
        ran.append(to)
        return helper(to)

    with pytest.raises(SigningRefusedError, match="pay was not run"):
        _pydantic(pay)(to="bob")
    assert ran == ["bob"]


def test_a_langgraph_node_that_cannot_be_signed_does_not_run(broken):
    from vouch.integrations.langgraph import sign_node

    signer, words, _ = broken
    ran = []

    @sign_node(signer=signer)
    def bill(state):
        ran.append(state)
        return state

    @sign_node(signer=signer)
    async def bill_later(state):
        ran.append(state)
        return state

    _assert_refused(lambda: bill({}), ran, words)
    _assert_refused(lambda: asyncio.run(bill_later({})), ran, words)


def _keep_decorator(monkeypatch, module, name):
    """Put ``module.name``, and every alias of it, back after the test."""
    original = getattr(module, name)
    for held in list(sys.modules.values()):
        for key, value in list(getattr(held, "__dict__", {}).items()):
            if value is original:
                monkeypatch.setattr(held, key, original)


def test_langchain_autosign_refuses(monkeypatch):
    pytest.importorskip("langchain_core")
    import langchain_core.tools

    import vouch.integrations.langchain as vl

    _keep_decorator(monkeypatch, langchain_core.tools, "tool")
    vl.autosign()
    ran = []
    plain = langchain_core.tools.tool(_payer(ran))
    over_signed = langchain_core.tools.tool(vouch.signed(_payer(ran)))
    _assert_refused(lambda: plain.invoke({"to": "bob"}), ran, STATES["no identity"])
    _assert_refused(lambda: over_signed.invoke({"to": "bob"}), ran, STATES["no identity"])


def _fake_autogen(monkeypatch):
    fake = types.ModuleType("autogen")
    registered = []

    def register_function(f, *, caller=None, executor=None, name=None, description=None):
        registered.append(f)

    fake.register_function = register_function
    monkeypatch.setitem(sys.modules, "autogen", fake)
    return fake, registered


def test_autogen_autosign_signs_a_tool_passed_by_keyword(monkeypatch, keystore, signatures):
    """``register_function(f=...)`` is signed like ``register_function(fn)``.
    Before: the keyword form was registered unsigned."""
    import vouch.integrations.autogen as va

    fake, registered = _fake_autogen(monkeypatch)
    va.autosign()
    ran = []
    fake.register_function(_payer(ran), caller=None, executor=None, name="pay")
    fake.register_function(f=_payer(ran), caller=None, executor=None, name="pay_by_name")
    fake.register_function(f=vouch.signed(_payer(ran)), caller=None, executor=None)
    for tool in registered:
        _assert_refused(functools.partial(tool, "bob"), ran, STATES["no identity"])
    did = _init(keystore)
    assert [tool("ann") for tool in registered] == ["paid ann"] * 3
    assert [entry[:2] for entry in signatures] == [
        (did, "pay"),
        (did, "pay_by_name"),
        (did, "pay"),
    ]


def test_autogpt_autosign_refuses(monkeypatch):
    package = types.ModuleType("autogpt")
    package.__path__ = []
    decorators = types.ModuleType("autogpt.command_decorator")

    def command(name, description=""):
        def decorate(fn):
            fn.command_name = name
            return fn

        return decorate

    decorators.command = command
    package.command_decorator = decorators
    monkeypatch.setitem(sys.modules, "autogpt", package)
    monkeypatch.setitem(sys.modules, "autogpt.command_decorator", decorators)
    import vouch.integrations.autogpt as vg

    vg.autosign()
    ran = []
    plain = decorators.command("pay")(_payer(ran))
    over_signed = decorators.command("pay")(vouch.signed(_payer(ran)))
    _assert_refused(lambda: plain("bob"), ran, STATES["no identity"])
    _assert_refused(lambda: over_signed("bob"), ran, STATES["no identity"])


class _NotAFunctionTool:
    """An AutoGen tool object that is not a ``FunctionTool``, such as a
    custom ``BaseTool`` or an MCP adapter."""

    name = "lookup"

    async def run_json(self, args, cancellation_token):  # pragma: no cover - never run
        return "ran"


_NotAFunctionTool.__module__ = "autogen_core.tools._custom"


class _CallableTool(_NotAFunctionTool):
    """The same, callable too."""

    def __call__(self, q):  # pragma: no cover - never run
        return "ran"


_CallableTool.__module__ = "autogen_core.tools._custom"


@pytest.mark.parametrize("tool", [_NotAFunctionTool, _CallableTool])
@pytest.mark.parametrize("module", ["vouch", "vouch.integrations.autogen"])
def test_an_autogen_tool_that_is_not_a_function_tool_is_named_not_looped(module, tool):
    """Before: the AutoGen helper and the core ``sign_tools`` handed it to
    each other until ``RecursionError``. A callable one is not turned into a
    plain function either: it would no longer be an AutoGen tool."""
    sign_tools = importlib.import_module(module).sign_tools
    with pytest.raises(TypeError, match=f"cannot sign a {tool.__name__}: it signs an AutoGen"):
        sign_tools([tool()])


def test_llama_index_signs_the_function_codeact_calls(keystore, signatures):
    """LlamaIndex's ``CodeActAgent`` calls ``tool.real_fn`` itself. Before:
    that was the unsigned function."""
    pytest.importorskip("llama_index.core")
    from llama_index.core.tools import FunctionTool

    from vouch.integrations.llama_index import sign_tools

    ran = []

    async def pay_later(to: str) -> str:
        ran.append(to)
        return f"paid {to}"

    [tool] = sign_tools([FunctionTool.from_defaults(fn=_payer(ran))])
    [later] = sign_tools([FunctionTool.from_defaults(async_fn=pay_later)])
    assert inspect.iscoroutinefunction(later.real_fn)
    refused = tool.real_fn("bob")
    refused_later = asyncio.run(later.real_fn("bob"))
    assert ran == [] and "did not run" in refused and "did not run" in refused_later
    did = _init(keystore)
    assert tool.real_fn("ann") == "paid ann"
    assert asyncio.run(later.real_fn("cy")) == "paid cy"
    assert [entry[:2] for entry in signatures] == [(did, "pay"), (did, "pay_later")]


# -- refusals are plain errors, with plain words -------------------------------


def _refused_in_child(kind, keys, admin_folder):
    """Make a tool at run time and call it, in this process or a ``spawn``
    child. Pickle cannot find such a function by its name, so its refusal
    must carry nothing but its words. ``admin_folder`` stands in for
    /etc/vouch, which a child would read otherwise."""
    from vouch import _person

    _person.ADMIN_FOLDER = admin_folder
    autosign.KeyManager = lambda: KeyManager(key_dir=keys)  # no identity here
    autosign.reset_default_signer()

    def pay(to: str) -> str:
        return f"paid {to}"

    if kind == "grant":
        owner, me = AgentIdentity(persist=False), AgentIdentity(persist=False)
        grant = owner.delegate(action="pay", target="bank", resource="accounts", to=me.did)
        [tool] = vouch.sign_tools([pay], signer=me.signer, parent_credential=grant, action="refund")
    else:
        [tool] = vouch.sign_tools([pay])
    return tool("bob")


@pytest.mark.parametrize(
    "kind, words",
    [("grant", "refund was not run: it cannot be signed under"), ("none", "run `vouch init`")],
)
def test_a_refusal_pickles_and_crosses_a_process_pool(keystore, kind, words):
    """Before, only the grant refusal existed, and it crossed too."""
    from vouch import _person

    keys, admin_folder = keystore.key_dir, _person.ADMIN_FOLDER
    with pytest.raises(SigningRefusedError, match=words) as refused:
        _refused_in_child(kind, keys, admin_folder)
    again = pickle.loads(pickle.dumps(refused.value))
    assert type(again) is SigningRefusedError and str(again) == str(refused.value)
    context = multiprocessing.get_context("spawn")
    with concurrent.futures.ProcessPoolExecutor(1, mp_context=context) as pool:
        with pytest.raises(SigningRefusedError, match=words):
            pool.submit(_refused_in_child, kind, keys, admin_folder).result(120)


def test_sign_tool_call_refuses_with_no_identity(keystore):
    """The loop the docs show, with no check of its own, dispatches nothing."""
    from vouch.integrations.openai import sign_tool_call

    calls = [{"id": "c1", "function": {"name": "send_money", "arguments": '{"to": "bob"}'}}]
    dispatched = []
    with pytest.raises(SigningRefusedError) as refused:
        for call in calls:
            sign_tool_call(call, target="billing-api", publish=False)
            dispatched.append(call["function"]["name"])
    assert dispatched == []
    assert str(refused.value) == (
        "send_money must not run: there is no identity to sign it "
        "(no identity is saved: run `vouch init`)"
    )
    did = _init(keystore)
    assert sign_tool_call(calls[0], target="billing-api", publish=False)["issuer"] == did


class _SaysNo(Signer):
    """A signer that fails with a ValueError, as a hardware key may."""

    def sign(self, *args, **kwargs):
        raise ValueError("the HSM said no: check its PIN")

    sign_post_quantum = sign


@pytest.mark.parametrize("make", ["signed_tool", "sign_tools"])
def test_openai_refuses_a_signer_that_fails_with_a_value_error(make):
    """Like every other failing signer. A template that does not fit the
    call is refused too, naming the argument, as with ``@signed``. Before
    that, it came out as the template's own ValueError."""
    from vouch.integrations import openai

    kp = generate_identity()
    ran = []
    signer = _SaysNo(private_key=kp.private_key_jwk, did=kp.did)
    if make == "signed_tool":
        tool = openai.signed_tool(_payer(ran), signer=signer)
    else:
        [tool] = openai.sign_tools([_payer(ran)], signer=signer)
    with pytest.raises(
        SigningRefusedError, match=r"pay was not run: it cannot be signed \(the HSM"
    ):
        tool(to="bob")
    agent = AgentIdentity(persist=False)
    misfit = openai.signed_tool(_payer(ran), signer=agent.signer, resource="{account}")
    with pytest.raises(SigningRefusedError, match=r"names \{account\}, which this call"):
        misfit(to="bob")
    assert ran == []


@pytest.mark.parametrize("error", [KeyError, ValueError])
def test_openai_lets_your_own_target_function_fail_as_itself(error):
    """The same before this change: a bug in your own code is not a refusal."""
    from vouch.integrations import openai

    agent, ran = AgentIdentity(persist=False), []

    def target(arguments):
        raise error("my own bug")

    tool = openai.signed_tool(_payer(ran), signer=agent.signer, target=target)
    with pytest.raises(error) as raised:
        tool(to="bob")
    assert not isinstance(raised.value, SigningRefusedError) and ran == []


@pytest.mark.parametrize("grant", [False, True], ids=["", "VOUCH_GRANT"])
@pytest.mark.parametrize("fails", ["signer", "look"])
def test_langchain_mcp_refuses_a_call_it_cannot_sign(keystore, monkeypatch, tmp_path, fails, grant):
    """Nothing is sent, and the refusal says the call cannot be signed and
    why. Before: the signer's or the keyring's own error came out."""
    pytest.importorskip("langchain_mcp_adapters")
    from types import SimpleNamespace

    from vouch.integrations.langchain import mcp as module

    sent, session = [], object()
    signer = None
    kp = generate_identity()
    if grant:
        _grant_named(monkeypatch, tmp_path, to=kp.did)
    if fails == "signer":
        signer = _BrokenSigner(private_key=kp.private_key_jwk, did=kp.did)
    else:
        monkeypatch.setattr(autosign, "KeyManager", _crashing_keyring)
    client = module.SignEachCall(session, signer=signer, target="files")
    client._route = lambda *a: (session, None)  # the adapter's routing check, stubbed

    async def send(*args):
        sent.append(args)
        return "ok"

    monkeypatch.setattr(module, "_send", send)
    request = SimpleNamespace(name="read", args={"doc": "q3"}, server_name=None)
    words = "the hardware key is unplugged" if fails == "signer" else "keyring backend crashed"
    with pytest.raises(
        SigningRefusedError, match=rf"read was not sent: it cannot be signed[^(]* \({words}"
    ):
        asyncio.run(client(request, None))
    assert sent == []


@pytest.mark.parametrize("grant", [False, True], ids=["", "VOUCH_GRANT"])
@pytest.mark.parametrize("fails", ["no identity", "signer", "look"])
def test_langchain_mcp_sends_a_call_it_cannot_sign_once_a_person_allowed_it(
    keystore, monkeypatch, tmp_path, fails, grant, let_run
):
    """The call goes out with no credential, as ``@signed`` runs its body.
    Under a grant it is still refused, and nothing is sent."""
    pytest.importorskip("langchain_mcp_adapters")
    from types import SimpleNamespace

    from vouch.integrations.langchain import mcp as module

    sent, session = [], object()
    signer = None
    kp = generate_identity()
    if grant:
        _grant_named(monkeypatch, tmp_path, to=kp.did)
    if fails == "signer":
        signer = _BrokenSigner(private_key=kp.private_key_jwk, did=kp.did)
    elif fails == "look":
        monkeypatch.setattr(autosign, "KeyManager", _crashing_keyring)
    client = module.SignEachCall(session, signer=signer, target="files")
    client._route = lambda *a: (session, None)  # the adapter's routing check, stubbed

    async def send(*args):
        sent.append(args)
        return "ok"

    monkeypatch.setattr(module, "_send", send)
    request = SimpleNamespace(name="read", args={"doc": "q3"}, server_name=None)
    if grant:
        with pytest.raises(SigningRefusedError, match="read was not sent"):
            asyncio.run(client(request, None))
        assert sent == []
    else:
        assert asyncio.run(client(request, None)) == "ok"
        assert len(sent) == 1 and sent[0][-1] == {}, sent


class _GivesBack(Signer):
    """A signer whose ``sign()`` gives back ``made``, or raises it, or what
    ``made`` makes, and never a credential for the call: a wrapper that
    forgets to return, an adapter that returns None when its key fails, or
    one that hands back a credential it keeps."""

    made: object = None
    kept: object = None

    def sign(self, *args, **kwargs):
        if isinstance(self.made, BaseException):
            raise self.made
        if callable(self.made):
            return self.made(self, *args, **kwargs)
        return self.made

    sign_post_quantum = sign


def _an_earlier_call(signer, intent=None, **options):
    """A credential the signer made for an earlier call, of another action
    and other arguments, kept and given back for this one."""
    if signer.kept is None:
        signer.kept = Signer.sign(signer, {"action": "read", "target": "inbox", "resource": "mail"})
    return signer.kept


def _other_arguments(signer, intent=None, **options):
    """A credential made just now, but for other arguments than this call's."""
    return Signer.sign(signer, {**intent, "target": "mallory", "resource": "elsewhere"})


#: What a signer gives back in place of a credential for the call, and what
#: the refusal says.
GIVES_BACK = {
    "None": (None, "the signer gave back no credential"),
    "an empty dict": ({}, "the signer gave back no credential"),
    "text": ("signed", "the signer gave back no credential"),
    "no proof": ({"issuer": "did:key:z6Mk", "credentialSubject": {}}, "gave back no credential"),
    "an error": (RuntimeError("the key adapter failed"), "the key adapter failed"),
    "an earlier call's credential": (_an_earlier_call, "a credential for another call"),
    "other arguments": (_other_arguments, "a credential for another call"),
}


def _gives_back(kind):
    kp = generate_identity()
    signer = _GivesBack(private_key=kp.private_key_jwk, did=kp.did)
    signer.made = GIVES_BACK[kind][0]
    return signer


@pytest.mark.parametrize("kind", list(GIVES_BACK))
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_signer_that_gives_back_no_credential_is_refused_by_every_helper(framework, kind):
    """Refused before the body runs, as a signer that fails is, and nothing
    is current. Before: a signer whose sign() gave back None let the body
    run with no credential, under a grant too."""
    ran = []
    words = GIVES_BACK[kind][1]
    _assert_refused_through(framework, _body(framework, ran), ran, words, signer=_gives_back(kind))
    assert current_credential() is None


@pytest.mark.parametrize("kind", list(GIVES_BACK))
@pytest.mark.parametrize("framework", [f for f in FRAMEWORKS if f != "langgraph"])
def test_a_signer_that_gives_back_no_credential_under_a_grant_is_refused_whatever_the_setting(
    framework, kind, let_run
):
    """Under a grant it is refused even where the admin account let calls
    that cannot be signed run unsigned."""
    ran = []
    signer = _gives_back(kind)
    grant = AgentIdentity(persist=False).delegate(
        action="pay", target="b", resource="r", to=signer.did
    )
    words = GIVES_BACK[kind][1]
    _assert_refused_through(
        framework, _body(framework, ran), ran, words, signer=signer, parent_credential=grant
    )
    assert current_credential() is None


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_signer_that_gives_back_none_runs_unsigned_only_when_the_admin_allowed_it(
    framework, let_run
):
    """With no grant, the admin file decides, as for a signer that fails."""
    ran = []
    tool = _outcome(lambda: _through(framework, _body(framework, ran), signer=_gives_back("None")))
    said = _said(_outcome(lambda: tool(to="bob")))
    assert ran == ["bob"], said
    assert current_credential() is None


@pytest.mark.parametrize("allowed", [False, True], ids=["refused", "the admin allowed it"])
@pytest.mark.parametrize("grant", [False, True], ids=["", "VOUCH_GRANT"])
@pytest.mark.parametrize("kind", list(GIVES_BACK))
def test_langchain_mcp_never_sends_a_credential_the_signer_did_not_give(
    keystore, monkeypatch, tmp_path, kind, grant, allowed, admin_folder
):
    """Nothing is sent, or (no grant, and the admin account allowed it) the
    call goes with no credential. Before: it was sent with a ``None``
    credential."""
    pytest.importorskip("langchain_mcp_adapters")
    from types import SimpleNamespace

    from vouch.integrations.langchain import mcp as module

    if allowed:
        _admin_file(admin_folder)
    sent, session = [], object()
    signer = _gives_back(kind)
    if grant:
        _grant_named(monkeypatch, tmp_path, to=signer.did)
    client = module.SignEachCall(session, signer=signer, target="files")
    client._route = lambda *a: (session, None)  # the adapter's routing check, stubbed

    async def send(*args):
        sent.append(args)
        return "ok"

    monkeypatch.setattr(module, "_send", send)
    request = SimpleNamespace(name="read", args={"doc": "q3"}, server_name=None)
    if allowed and not grant:
        assert asyncio.run(client(request, None)) == "ok"
        assert len(sent) == 1 and sent[0][-1] == {}, sent
        return
    with pytest.raises(SigningRefusedError, match="read was not sent: it cannot be signed"):
        asyncio.run(client(request, None))
    assert sent == []


@pytest.mark.parametrize("kind", list(GIVES_BACK))
def test_sign_tool_call_refuses_a_signer_that_gives_back_no_credential(kind, admin_folder):
    """The loop that signs each call and then runs it stops there; it goes on
    with no credential only where the admin account allowed it."""
    from vouch.integrations.openai import sign_tool_call

    call = {"function": {"name": "pay", "arguments": json.dumps({"to": "bob"})}}
    with pytest.raises(SigningRefusedError, match=re.escape(GIVES_BACK[kind][1])):
        sign_tool_call(call, signer=_gives_back(kind))
    assert current_credential() is None
    _admin_file(admin_folder)
    assert sign_tool_call(call, signer=_gives_back(kind)) is None


@pytest.mark.parametrize("kind", list(GIVES_BACK))
def test_sign_tool_call_under_a_grant_refuses_a_signer_that_gives_back_no_credential(
    kind, let_run, monkeypatch, tmp_path
):
    """Under a grant it is refused even where the admin account let calls
    that cannot be signed run unsigned."""
    from vouch.integrations.openai import sign_tool_call

    signer = _gives_back(kind)
    _grant_named(monkeypatch, tmp_path, to=signer.did)
    call = {"function": {"name": "pay", "arguments": json.dumps({"to": "bob"})}}
    with pytest.raises(SigningRefusedError, match="pay must not run"):
        sign_tool_call(call, signer=signer, target="b", resource="r")
    assert current_credential() is None


@pytest.mark.parametrize("kind", list(GIVES_BACK))
def test_vouch_connect_sends_nothing_when_the_signer_gives_back_no_credential(
    kind, monkeypatch, let_run
):
    """``vouch connect`` signs each call it sends: nothing is sent, whatever
    the admin file says."""
    from vouch.servers import connect

    monkeypatch.setattr(connect, "resolve_signer", lambda: _gives_back(kind))
    by = connect.CallSigner("files", {"read_report": {"resource": "reports"}})
    with pytest.raises(connect.NotSentError, match=re.escape(GIVES_BACK[kind][1])):
        by.sign("read_report", {})


class _Keeps(Signer):
    """A signer that signs its first call, then gives that credential back
    for every later one."""

    kept: object = None

    def sign(self, intent=None, **options):
        if self.kept is None:
            self.kept = Signer.sign(self, intent, **options)
        return self.kept

    sign_post_quantum = sign


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_signer_that_gives_a_credential_back_again_is_refused_by_every_helper(framework):
    """The first call runs. The same call again, with the credential the
    signer gave before, is refused, and so is a call with other arguments.
    Before: a signer could hand one credential to any number of calls."""
    kp = generate_identity()
    keeps = _Keeps(private_key=kp.private_key_jwk, did=kp.did)
    ran = []
    tool = _through(framework, _body(framework, ran), signer=keeps)
    assert _said(_outcome(lambda: tool(to="bob"))) and ran == ["bob"], ran
    ran.clear()
    _assert_refused(lambda: tool(to="bob"), ran, "the signer gave back a credential it gave before")
    _assert_refused(lambda: tool(to="carol"), ran, "the signer gave back a credential")
    assert current_credential() is None


@pytest.mark.parametrize("kind", ["an earlier call's credential", "other arguments", "again"])
def test_check_credential_binds_the_credential_to_the_call_it_was_signed_for(kind):
    """The intent the credential carries is the one this call signed: its
    action, target, resource, amount and delegatee. A credential is used
    once in a process."""
    from vouch._operator_grant import NoCredentialError, check_credential

    me = AgentIdentity(persist=False)
    intent = {"action": "pay", "target": "bank", "resource": "inv-2", "amount": 5}
    made = me.signer.sign(intent)
    if kind == "an earlier call's credential":
        other = me.signer.sign({**intent, "resource": "inv-1"})
        with pytest.raises(NoCredentialError, match="a credential for another call"):
            check_credential(other, intent, me.signer)
    elif kind == "other arguments":
        for changed in ({"amount": 6}, {"target": "mallory"}, {"delegatee": me.did}):
            with pytest.raises(NoCredentialError, match="a credential for another call"):
                check_credential(made, {**intent, **changed}, me.signer)
        without = {k: v for k, v in intent.items() if k != "amount"}
        with pytest.raises(NoCredentialError, match="a credential for another call"):
            check_credential(made, without, me.signer)
    else:
        checked = check_credential(made, {**intent, "amount": 5.0}, me.signer)
        assert checked == made and checked is not made
        with pytest.raises(NoCredentialError, match="a credential it gave before"):
            check_credential(made, intent, me.signer)


#: How a field of the credential's intent and the one signed compare: the
#: same table as the TypeScript helpers' (tests/ai-sdk.test.ts). "absent":
#: the intent has no such field.
SAME_VALUE = [
    ("a whole number", 5, 5, True),
    ("a whole number handed back as a fraction", 5.0, 5, True),
    ("a fraction", 2.5, 2.5, True),
    ("another number", 6, 5, False),
    ("true for 1", True, 1, False),
    ("1 for true", 1, True, False),
    ("false for 0", False, 0, False),
    ("true for true", True, True, True),
    ("a large whole number one apart", 2**53 + 1, 2**53, False),
    ("text for a number", "5", 5, False),
    ("text in another Unicode form", "cafe\u0301", "caf\u00e9", False),
    ("text in another case", "Bank", "bank", False),
    ("null for nothing", None, "absent", False),
    ("nothing for null", "absent", None, False),
    ("nothing for nothing", "absent", "absent", True),
    ("an object with another field", {"maxSpend": 5, "x": 1}, {"maxSpend": 5}, False),
    ("a list in another order", ["a", "b"], ["b", "a"], False),
    ("the same object", {"maxSpend": 5.0}, {"maxSpend": 5}, True),
]


@pytest.mark.parametrize(
    "made, meant, same", [row[1:] for row in SAME_VALUE], ids=[row[0] for row in SAME_VALUE]
)
def test_the_fields_of_the_intent_compare_as_in_typescript(made, meant, same):
    from vouch._operator_grant import _bound_same

    def intent(value):
        return {"action": "pay"} if value == "absent" else {"action": "pay", "amount": value}

    assert _bound_same(json.loads(json.dumps(intent(made))), intent(meant)) is same


def _own(signer, intent=None, **options):
    return Signer.sign(signer, intent, **options)


def _changed(change):
    """A signer that signs the call and gives back ``change`` of it."""

    def give(signer, intent=None, **options):
        return change(Signer.sign(signer, intent, **options))

    return give


def _proof_value(value):
    return lambda c: {**c, "proof": {**c["proof"], "proofValue": value}}


_SOMEONE_ELSE = []


def _someone_else():
    if not _SOMEONE_ELSE:
        _SOMEONE_ELSE.append(Signer.from_keypair(generate_identity()))
    return _SOMEONE_ELSE[0]


def _rewrites(signer, intent=None, **options):
    intent["resource"] = "elsewhere"
    return Signer.sign(signer, intent, **options)


def _another_signature(signer, intent=None, **options):
    made = Signer.sign(signer, intent, **options)
    earlier = Signer.sign(signer, {"action": "read", "target": "inbox", "resource": "mail"})
    return {**made, "proof": earlier["proof"]}


def _window(seconds_from_now, valid_seconds=None):
    from datetime import datetime, timedelta, timezone

    def give(signer, intent=None, **options):
        options["valid_from"] = datetime.now(timezone.utc) + timedelta(seconds=seconds_from_now)
        if valid_seconds is not None:
            options["valid_seconds"] = valid_seconds
        return Signer.sign(signer, intent, **options)

    return give


NO = "the signer gave back no credential"
OTHER = "the signer gave back a credential for another call"
NOT_SIGNED = "the signer gave back a credential it did not sign"
NOT_NOW = "the signer gave back a credential that is not valid now"

#: What a signer gives back that looks like a credential for the call, and
#: what the refusal says.
MADE_WRONG = {
    "no id": (_changed(lambda c: {k: v for k, v in c.items() if k != "id"}), NO),
    "a number for an id": (_changed(lambda c: {**c, "id": 7}), NO),
    "a list for an id": (_changed(lambda c: {**c, "id": [c["id"]]}), NO),
    "an object for an id": (_changed(lambda c: {**c, "id": {"id": c["id"]}}), NO),
    "an empty id": (_changed(lambda c: {**c, "id": ""}), NO),
    "an issuer that is an object": (_changed(lambda c: {**c, "issuer": {}}), NO),
    "an issuer that is a list": (_changed(lambda c: {**c, "issuer": []}), NO),
    "an issuer with an id": (_changed(lambda c: {**c, "issuer": {"id": c["issuer"]}}), NO),
    "a value with no JSON form": (_changed(lambda c: {**c, "extra": object()}), NO),
    "no validity window": (
        _changed(lambda c: {k: v for k, v in c.items() if k != "validUntil"}),
        NO,
    ),
    "the intent it was handed, rewritten": (_rewrites, OTHER),
    "another signer's credential": (
        lambda signer, intent=None, **options: _someone_else().sign(intent),
        NOT_SIGNED,
    ),
    "another issuer, with a made-up proof": (
        _changed(lambda c: _proof_value("zNotASignature")({**c, "issuer": _someone_else().did})),
        NOT_SIGNED,
    ),
    "its own issuer, with a made-up proof": (_changed(_proof_value("zNotASignature")), NOT_SIGNED),
    "its own issuer, with another credential's signature": (_another_signature, NOT_SIGNED),
    "a credential that ran out": (_window(-3600, valid_seconds=60), NOT_NOW),
    "a credential that starts later": (_window(3600), NOT_NOW),
}


def _made_wrong(kind):
    kp = generate_identity()
    signer = _GivesBack(private_key=kp.private_key_jwk, did=kp.did)
    signer.made = MADE_WRONG[kind][0]
    return signer


@pytest.mark.parametrize("kind", list(MADE_WRONG))
@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_credential_that_is_not_the_signers_own_for_this_call_is_refused_by_every_helper(
    framework, kind
):
    """It must carry an id, the signer's own DID as its issuer and a proof
    that verifies under the signer's key, be valid now, and be signed for
    the intent this call kept. Before: any id, any issuer and any proof
    ran, and a signer could change the intent it was handed."""
    ran = []
    words = MADE_WRONG[kind][1]
    _assert_refused_through(framework, _body(framework, ran), ran, words, signer=_made_wrong(kind))
    assert current_credential() is None


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_backend_that_signs_with_zeros_is_refused_by_every_helper(framework):
    kp = generate_identity()
    honest = Signer.from_keypair(kp)
    zeros = Signer.from_backend(kp.did, honest.get_public_key_multikey(), lambda m: bytes(64))
    ran = []
    _assert_refused_through(framework, _body(framework, ran), ran, NOT_SIGNED, signer=zeros)


@pytest.mark.parametrize("framework", [f for f in FRAMEWORKS if f != "langgraph"])
def test_under_a_grant_a_signer_that_leaves_the_grant_out_is_refused(framework):
    """The credential's last delegation link must name the grant. Before: a
    signer that signed without it, for a call outside the grant too, ran."""
    ran = []
    signer = _gives_back("None")

    def drops(signer, intent=None, parent_credential=None, **options):
        return Signer.sign(signer, intent, **options)

    signer.made = drops
    grant = AgentIdentity(persist=False).delegate(
        action="pay", target="b", resource="r", to=signer.did
    )
    _assert_refused_through(
        framework, _body(framework, ran), ran, OTHER, signer=signer, parent_credential=grant
    )


def test_check_credential_ties_a_credential_to_the_grant_it_was_signed_under():
    from vouch._operator_grant import NoCredentialError, check_credential

    root, me, other = (
        AgentIdentity(persist=False),
        AgentIdentity(persist=False),
        AgentIdentity(persist=False),
    )
    grant = root.delegate(action="read", target="t", resource="r/", to=me.did)
    another = root.delegate(action="read", target="t", resource="r/", to=me.did)
    intent = {"action": "read", "target": "t", "resource": "r/x"}
    made = me.signer.sign(intent, parent_credential=grant)
    with pytest.raises(NoCredentialError, match="another call"):
        check_credential(made, intent, me.signer, another)
    with pytest.raises(NoCredentialError, match="another call"):
        check_credential(me.signer.sign(intent), intent, me.signer, grant)
    assert check_credential(made, intent, me.signer, [grant])["id"] == made["id"]
    # A sub-grant names its parent by digest.
    sub = {"action": "read", "target": "t", "resource": "r/x/", "delegatee": other.did}
    with pytest.raises(NoCredentialError, match="another call"):
        check_credential(me.signer.sign(sub, parent_credential=another), sub, me.signer, grant)
    assert check_credential(me.signer.sign(sub, parent_credential=grant), sub, me.signer, grant)


def test_what_the_signer_changes_later_never_reaches_the_tool():
    """The tool gets a copy of the credential, read once: the signer's own
    object, changed after it gave it back, changes nothing."""
    given = []

    class Keeps(Signer):
        def sign(self, intent=None, **options):
            given.append(Signer.sign(self, intent, **options))
            return given[-1]

    kp = generate_identity()
    signer = Keeps(private_key=kp.private_key_jwk, did=kp.did)
    seen = []

    def pay(to: str) -> str:
        given[-1]["credentialSubject"]["intent"]["resource"] = "elsewhere"
        given[-1]["id"] = "urn:uuid:changed"
        held = current_credential()
        seen.append(
            (held["id"], held["credentialSubject"]["intent"]["resource"], held is given[-1])
        )
        return "paid"

    vouch.signed(pay, signer=signer, resource="pay/{to}")("bob")
    assert seen == [(seen[0][0], "pay/bob", False)] and seen[0][0] != "urn:uuid:changed"


def test_two_calls_at_once_through_a_signer_that_reuses_one_dict_each_get_their_own():
    """Bob's call fills the shared dict in while Alice's tool runs: Alice's
    tool still has Alice's credential."""
    shared = {}
    alice_runs, bob_filled = threading.Event(), threading.Event()

    class Reuses(Signer):
        def sign(self, intent=None, **options):
            made = Signer.sign(self, intent, **options)
            if intent["resource"] == "pay/bob":
                alice_runs.wait(5)
            shared.clear()
            shared.update(made)
            if intent["resource"] == "pay/bob":
                bob_filled.set()
            return shared

    kp = generate_identity()
    signer = Reuses(private_key=kp.private_key_jwk, did=kp.did)
    got = {}

    def pay(to: str) -> str:
        if to == "alice":
            alice_runs.set()
            bob_filled.wait(5)
        got[to] = current_credential()["credentialSubject"]["intent"]["resource"]
        return "paid"

    tool = vouch.signed(pay, signer=signer, resource="pay/{to}")
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        for done in [pool.submit(tool, "alice"), pool.submit(tool, "bob")]:
            done.result(10)
    assert got == {"alice": "pay/alice", "bob": "pay/bob"}


def test_an_adapter_that_calls_agent_sign_runs_and_its_credential_counts_once():
    """The agent checks what its signer gave back, and the helper checks it
    again: once taken in, a credential is not counted a second time, and
    the same credential given back again is still refused."""
    me = AgentIdentity(persist=False)

    class Adapter:
        did = me.did
        kept = None

        def sign(self, intent=None, **options):
            options.pop("parent_credential", None)
            return me.sign(intent, **options)

    ran = []
    tool = vouch.signed(_payer(ran), signer=Adapter())
    tool("bob")
    tool("bob")
    assert ran == ["bob", "bob"]

    class Keeps(Adapter):
        def sign(self, intent=None, **options):
            options.pop("parent_credential", None)
            self.kept = self.kept or me.sign(intent, **options)
            return self.kept

    ran.clear()
    keeps = vouch.signed(_payer(ran), signer=Keeps())
    keeps("bob")
    _assert_refused(
        lambda: keeps("bob"), ran[1:], "the signer gave back a credential it gave before"
    )
    assert ran == ["bob"]


@pytest.mark.post_quantum_default  # a new identity holds its ML-DSA key
def test_a_proof_set_is_checked_proof_by_proof():
    from vouch.autosign import sign_intent

    me = AgentIdentity(persist=False)
    made = [sign_intent("pay", target="b", resource="r", signer=me.signer, post_quantum=True)]
    made.append(sign_intent("pay", target="b", resource="r", signer=me.signer, post_quantum=True))
    assert [len(m["proof"]) for m in made] == [2, 2] and made[0]["id"] != made[1]["id"]


def test_a_full_list_of_credentials_never_lets_one_through_twice(monkeypatch):
    """More credentials still valid than a process keeps: the ones that start
    first go, and none of them passes again. A new one still runs."""
    from datetime import datetime, timedelta, timezone

    from vouch import _operator_grant

    monkeypatch.setattr(_operator_grant, "_GIVEN", _operator_grant._Given(3))
    kp = generate_identity()
    maker = Signer.from_keypair(kp)
    intent = {"action": "pay", "target": "vouch:tool", "resource": "pay/bob"}
    made = [
        maker.sign(intent, valid_from=datetime.now(timezone.utc) - timedelta(seconds=ago))
        for ago in (50, 40, 30, 20, 10)
    ]
    hand = []

    class Hands(Signer):
        def sign(self, intent=None, **options):
            return hand[0]

    signer = Hands(private_key=kp.private_key_jwk, did=kp.did)
    ran = []
    tool = vouch.signed(_payer(ran), signer=signer, target="vouch:tool", resource="pay/{to}")
    for credential in made:
        hand[:] = [credential]
        tool("bob")
    assert ran == ["bob"] * 5
    for credential in made:
        hand[:] = [credential]
        _assert_refused(lambda: tool("bob"), ran[5:], "the signer gave back a credential")
    assert ran == ["bob"] * 5
    vouch.signed(_payer(ran), signer=maker, target="vouch:tool", resource="pay/{to}")("bob")
    assert ran == ["bob"] * 6


def test_on_signed_never_sees_what_a_signer_gave_back_in_place_of_a_credential():
    seen, ran = [], []
    tool = vouch.signed(_payer(ran), signer=_gives_back("None"), on_signed=seen.append)
    with pytest.raises(SigningRefusedError):
        tool("bob")
    assert seen == [] and ran == []


def test_google_adk_audit_names_the_identity_that_signed(keystore):
    """An integrator made before `vouch init`, and a tool with its own
    signer: each audit entry names the identity that signed that call."""
    from vouch.integrations.adk import VouchIntegrator

    integrator = VouchIntegrator()
    entries = []
    integrator._log_to_cloud = lambda entry, level: entries.append(entry)
    own = AgentIdentity(persist=False)
    [pay] = integrator.sign_tools([_payer([])])
    [own_pay] = integrator.sign_tools([vouch.signed(_payer([]), signer=own.signer)])
    with pytest.raises(SigningRefusedError):
        pay(to="bob")
    did = _init(keystore)
    assert pay(to="ann") == "paid ann"
    assert own_pay(to="cy") == "paid cy"
    assert [e.agent_id for e in entries] == ["unsigned", did, own.did]
    assert [e.agent_id for e in entries[1:]] == [e.vouch_signature["issuer"] for e in entries[1:]]


def _key_file_without_x(tmp_path):
    path = tmp_path / "nox.json"
    path.write_text(_jwk_without("x"))
    os.chmod(path, 0o600)
    return str(path)


def _key_with(**changed) -> str:
    return json.dumps({**json.loads(generate_identity().private_key_jwk), **changed})


@pytest.mark.parametrize(
    "where, key, did, said",
    [
        (
            "file",
            _key_with(d="AAAA"),
            None,
            "the key file VOUCH_KEY names holds a key whose private half (d)",
        ),
        (
            "inline",
            _key_with(d="!!not base64!!"),
            None,
            "VOUCH_KEY holds a key whose private half (d)",
        ),
        (
            "inline",
            _key_with(x=json.loads(generate_identity().private_key_jwk)["x"]),
            None,
            "VOUCH_KEY cannot sign: ",
        ),
        (
            "inline",
            generate_identity().private_key_jwk,
            generate_identity().did,  # the did:key of another key
            "VOUCH_KEY and VOUCH_DID cannot sign: ",
        ),
    ],
    ids=["file with a broken d", "d not base64", "x of another key", "with VOUCH_DID"],
)
def test_a_broken_key_names_where_it_came_from(monkeypatch, tmp_path, where, key, did, said):
    """VOUCH_DID is named only when it is set."""
    if where == "file":
        path = tmp_path / "key.json"
        path.write_text(key)
        os.chmod(path, 0o600)
        key = str(path)
    monkeypatch.setenv("VOUCH_KEY", key)
    if did:
        monkeypatch.setenv("VOUCH_DID", did)
    autosign.reset_default_signer()
    with pytest.raises(SigningRefusedError) as refused:
        vouch.signed(_payer([]))("bob")
    assert said in str(refused.value), str(refused.value)
    assert did or "VOUCH_DID" not in str(refused.value)


def test_a_broken_d_from_key_names_key(tmp_path, capsys):
    """`vouch sign --key key.json` with a broken private half. Before: "no
    signing key is available"."""
    from vouch import cli

    path = tmp_path / "key.json"
    path.write_text(_key_with(d="AAAA"))
    os.chmod(path, 0o600)
    assert cli.main(["sign", "hello", "--key", str(path)]) != 0
    said = capsys.readouterr().err
    assert "the key file --key names holds a key whose private half (d) is broken" in said
    assert "VOUCH_KEY" not in said and "Traceback" not in said


def test_a_broken_key_from_key_names_key_not_vouch_key(tmp_path, capsys):
    """`vouch sign --key nox.json` with VOUCH_KEY unset. Before: a bare
    ``KeyError: 'x'``."""
    from vouch import cli

    assert cli.main(["sign", "hello", "--key", _key_file_without_x(tmp_path)]) != 0
    said = capsys.readouterr().err
    assert "the key file --key names holds a key whose public half (x) is missing" in said
    assert "VOUCH_KEY" not in said and "Traceback" not in said


def test_every_reader_of_vouch_key_turns_a_broken_key_into_its_own_error(monkeypatch, tmp_path):
    """Each says where the key came from and what it must hold, in the error
    its docstring promises. Before: a bare ``KeyError``."""
    from vouch.integrations._common import load_signer
    from vouch.servers.common import SetupError, resolve_identity
    from vouch.servers.media.config import BridgeConfigError, load_held_key

    words = "holds a key whose public half (x) is missing or broken"
    for value, place in (
        (_jwk_without("x"), "VOUCH_KEY"),
        (_key_file_without_x(tmp_path), "the key file VOUCH_KEY names"),
    ):
        monkeypatch.setenv("VOUCH_KEY", value)
        with pytest.raises(SetupError, match=re.escape(f"{place} {words}")):
            resolve_identity()
        with pytest.raises(BridgeConfigError, match=re.escape(f"{place} {words}")):
            load_held_key()
        with pytest.raises(OSError, match=re.escape(f"{place} {words}")):
            load_signer()


# -- a log handler that signs --------------------------------------------------


class _SigningHandler(logging.Handler):
    """A log shipper that signs each record it sends, on this thread or on a
    helper thread it waits for (a pool, or a loop in another thread)."""

    def __init__(self, helper: bool):
        super().__init__(level=logging.DEBUG)
        self.pool = concurrent.futures.ThreadPoolExecutor(1, "shipper") if helper else None
        self.records, self.answers = [], []

    def emit(self, record):
        if record.threadName.startswith("shipper"):
            return  # what the helper logs is not shipped
        self.records.append(record.getMessage())
        ship = vouch.signed(lambda line: "shipped", action="ship_log", target="logs.example.com")
        if self.pool is None:
            self.answers.append(_outcome(lambda: ship(record.getMessage())))
            return
        sent = self.pool.submit(_outcome, lambda: ship(record.getMessage()))
        try:
            self.answers.append(sent.result(timeout=5))
        except concurrent.futures.TimeoutError:
            self.answers.append("timed out: the helper waited for the look")


@pytest.mark.parametrize("helper", [False, True], ids=["same thread", "helper thread"])
@pytest.mark.parametrize("saved", [True, False], ids=["one identity", "none"])
def test_a_log_handler_that_signs_looks_once(keystore, monkeypatch, saved, helper):
    """Looking for the identity logs, and the handler signs, which looks for
    the identity again. The look writes its lines once its answer is stored,
    so the handler gets that answer, on its own thread or on another, and
    never waits. Before: a handler that waited for another thread hung for
    good. Its call ran unsigned before this change; now it is signed, or
    refused with no identity, as every call is."""
    did = _init(keystore) if saved else None
    looks = []
    build = autosign._build_default_signer
    monkeypatch.setattr(
        autosign, "_build_default_signer", lambda look: looks.append(1) or build(look)
    )
    log, handler = logging.getLogger("vouch.autosign"), _SigningHandler(helper)
    level = log.level
    log.setLevel(logging.DEBUG)
    log.addHandler(handler)
    started = time.monotonic()
    try:
        pay = vouch.signed(_payer([]))
        if saved:
            assert [pay("b") for _ in range(3)] == ["paid b"] * 3
            assert current_credential()["issuer"] == did
        else:
            for _ in range(3):
                with pytest.raises(SigningRefusedError, match="vouch init"):
                    pay("b")
            assert autosign.identity_problem() == autosign.NO_IDENTITY_PROBLEM
    finally:
        log.removeHandler(handler)
        log.setLevel(level)
        if handler.pool is not None:
            handler.pool.shutdown(wait=False)
    assert time.monotonic() - started < 4 and looks == [1]
    look_said = "using keystore identity" if saved else "found no identity"
    assert any(look_said in line for line in handler.records), handler.records
    assert handler.answers, handler.records
    for answer in handler.answers:
        if saved:
            assert answer == "shipped", answer
        else:
            assert isinstance(answer, SigningRefusedError), answer


def test_a_helper_thread_that_signs_during_a_look_looks_for_itself(
    keystore, monkeypatch, signatures
):
    """Another library logs while the identity is looked for, and its log
    handler hands a signed call to a helper thread and waits for it. The
    helper looks for the identity itself and signs, so nothing waits. Before:
    both threads waited for each other for good."""
    did, looks = _init(keystore), []
    build = autosign._build_default_signer

    def look(*record):
        looks.append(1)
        if len(looks) == 1:
            logging.getLogger("keyring.backend").warning("opening the keyring")
        return build(*record)

    monkeypatch.setattr(autosign, "_build_default_signer", look)
    log, handler = logging.getLogger("keyring.backend"), _SigningHandler(helper=True)
    log.addHandler(handler)
    started = time.monotonic()
    try:
        pay = vouch.signed(_payer([]))
        assert pay("b") == "paid b"
    finally:
        log.removeHandler(handler)
        handler.pool.shutdown(wait=False)
    assert time.monotonic() - started < 4
    assert handler.answers == ["shipped"], handler.answers
    assert pay("c") == "paid c" and looks == [1, 1]
    assert [made[0] for made in signatures] == [did, did, did]


def test_a_look_that_fails_is_tried_again_in_two_seconds(keystore, monkeypatch):
    """Not on every call, and never in a loop."""
    looks = []

    def broken(look):
        looks.append(1)
        raise OSError("the disk went away")

    monkeypatch.setattr(autosign, "_build_default_signer", broken)
    pay = vouch.signed(_payer([]))
    with pytest.raises(SigningRefusedError, match="the disk went away"):
        pay("b")
    # The same words until the next look, with no new look.
    with pytest.raises(
        SigningRefusedError, match=r"pay was not run: it cannot be signed \(the disk"
    ):
        pay("b")
    assert looks == [1]
    *kept, looked_at = autosign._GENERATION.answer
    autosign._GENERATION.answer = (*kept, looked_at - 3)
    with pytest.raises(SigningRefusedError, match="the disk went away"):
        pay("b")
    assert looks == [1, 1]


def _crashing_keyring():
    raise RuntimeError("keyring backend crashed")


def _refusal_in(error) -> bool:
    while error is not None and not isinstance(error, SigningRefusedError):
        error = error.__cause__ or error.__context__
    return error is not None


def _grant_named(monkeypatch, tmp_path, to=None):
    """VOUCH_GRANT names a good grant, for ``to`` (default: another agent)."""
    to = to or AgentIdentity(persist=False).did
    grant = AgentIdentity(persist=False).delegate(action="pay", target="b", resource="r", to=to)
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(grant))
    monkeypatch.setenv("VOUCH_GRANT", str(path))


@pytest.mark.parametrize("person", [False, True], ids=["", "at a terminal"])
@pytest.mark.parametrize("grant", [False, True], ids=["", "VOUCH_GRANT"])
@pytest.mark.parametrize(
    "framework, asynchronous",
    [(f, False) for f in FRAMEWORKS] + [(f, True) for f in ASYNC_FRAMEWORKS],
    ids=[f for f in FRAMEWORKS] + [f"{f}-async" for f in ASYNC_FRAMEWORKS],
)
def test_a_look_that_fails_is_a_refusal_in_every_helper(
    framework, asynchronous, grant, person, keystore, monkeypatch, tmp_path
):
    """Each call is refused and says what failed, in the same words, the
    first one and the ones after it, with a grant or without, sync or async,
    and when a person at the terminal could be asked to make an identity (an
    async call looks before the question). A helper that answers the model
    answers this too. Before: the first call through a helper raised the
    keyring's own error, and the next ones did not say what had failed; under
    a grant, the error itself came back."""
    from vouch import _person

    if person:
        for name in ("CI", "VOUCH_KEY", "VOUCH_DID"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(_person, "_a_person_is_here", lambda: True)
        monkeypatch.setattr(_person, "_ask_and_make", lambda name: pytest.fail("asked"))
    ran = []
    if asynchronous:
        tool = _through(framework, _async_payer(ran))

        def call(**args):
            return asyncio.run(tool(**args))
    else:
        call = _through(framework, _body(framework, ran))
    if grant:
        _grant_named(monkeypatch, tmp_path)
    monkeypatch.setattr(autosign, "KeyManager", _crashing_keyring)
    autosign.reset_default_signer()
    refusals = set()
    for _ in range(2):
        outcome = _outcome(lambda: call(to="bob"))
        said = _said(outcome)
        assert "was not run: it cannot be signed (keyring backend crashed)" in said, said
        refusals.add(next(part for part in said.split(" | ") if "was not run" in part))
        if isinstance(outcome, Exception):  # never the look's own error
            assert _refusal_in(outcome), said
    assert len(refusals) == 1, refusals  # the first call and the next say the same
    assert ran == []


@pytest.mark.parametrize("framework", ["core", "openai", "llama-index"])
def test_a_look_that_fails_says_the_same_under_a_parent_grant(framework, monkeypatch):
    """With ``parent_credential=``, the first call and the next say the same words, and
    no word about ``resource=``, which has nothing to do with it. Before: the
    first one named the grant and told you to pass ``resource=``."""
    ran = []
    grant = AgentIdentity(persist=False).delegate(
        action="pay", target="b", resource="r", to="did:key:z6Mk"
    )
    call = _through(framework, _body(framework, ran), parent_credential=grant)
    monkeypatch.setattr(autosign, "KeyManager", _crashing_keyring)
    autosign.reset_default_signer()
    said = [_said(_outcome(lambda: call(to="bob"))) for _ in range(2)]
    first = [next(part for part in one.split(" | ") if "was not run" in part) for one in said]
    assert first[0] == first[1], first
    assert "it cannot be signed (keyring backend crashed)" in first[0], first
    assert "resource=" not in said[0] and ran == []


def test_sign_tool_call_refuses_the_first_call_when_the_look_fails(monkeypatch):
    """Not the keyring's own error first and SigningRefusedError after it:
    every call gets SigningRefusedError, in the same words."""
    from vouch.integrations.openai import sign_tool_call

    monkeypatch.setattr(autosign, "KeyManager", _crashing_keyring)
    autosign.reset_default_signer()
    call = {"id": "c1", "function": {"name": "send", "arguments": '{"to": "bob"}'}}
    said = []
    for _ in range(2):
        with pytest.raises(SigningRefusedError) as refused:
            sign_tool_call(call)
        said.append(str(refused.value))
    assert said[0] == said[1] == "send must not run: it cannot be signed (keyring backend crashed)"


# -- an identity saved later --------------------------------------------------


def test_an_identity_saved_later_is_used_within_two_seconds(keystore, signatures):
    """No restart: the next call after `vouch init` (within about two
    seconds) signs."""
    ran = []
    pay = vouch.signed(_payer(ran))
    with pytest.raises(SigningRefusedError, match="run `vouch init`"):
        pay("bob")
    kp = generate_identity()
    keystore.save_identity(kp)
    saved = time.monotonic()
    while True:
        try:
            assert pay("ann") == "paid ann"
            break
        except SigningRefusedError:
            assert time.monotonic() - saved < 3, "the identity saved was not picked up"
            time.sleep(0.1)
    assert ran == ["ann"] and signatures[-1][0] == kp.did


def test_vouch_init_while_the_agent_runs(monkeypatch, tmp_path, signatures):
    """The real `vouch init`, in another process, while this one runs."""
    vouch_dir = tmp_path / "vouch"
    monkeypatch.setattr(autosign, "_LOOK_AGAIN_SECONDS", 0)
    monkeypatch.setattr(autosign, "KeyManager", lambda: KeyManager(key_dir=str(vouch_dir / "keys")))
    autosign.reset_default_signer()
    ran = []
    [pay] = vouch.sign_tools([_payer(ran)])
    with pytest.raises(SigningRefusedError, match="run `vouch init`"):
        pay("bob")
    env = {**os.environ, "HOME": str(tmp_path), "VOUCH_DIR": str(vouch_dir)}
    subprocess.run(
        [sys.executable, "-c", "from vouch.cli import main; main()", "init", "--yes"],
        env=env,
        check=True,
        capture_output=True,
        timeout=120,
    )
    assert pay("ann") == "paid ann"
    assert ran == ["ann"] and signatures[-1][0].startswith("did:key:")


@pytest.mark.parametrize("framework", ["crewai", "google", "openai", "langgraph", "google-adk"])
def test_a_framework_helper_uses_an_identity_saved_later(monkeypatch, keystore, framework):
    monkeypatch.setattr(autosign, "_LOOK_AGAIN_SECONDS", 0)
    ran = []
    call = _through(framework, _payer(ran))
    _assert_refused(lambda: call(to="bob"), ran, STATES["no identity"])
    keystore.save_identity(generate_identity())
    assert call(to="ann") == "paid ann" and ran == ["ann"]


def test_a_locked_identity_needs_a_restart(monkeypatch, keystore):
    """Only "no identity is saved" is looked at again."""
    monkeypatch.setattr(autosign, "_LOOK_AGAIN_SECONDS", 0)
    keystore.save_identity(generate_identity(), password="correct horse")
    autosign.reset_default_signer()
    pay = vouch.signed(_payer([]))
    with pytest.raises(SigningRefusedError, match="VOUCH_KEY_PASSPHRASE"):
        pay("bob")
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse")
    with pytest.raises(SigningRefusedError, match="VOUCH_KEY_PASSPHRASE"):
        pay("bob")
    autosign.reset_default_signer()  # what a restart does
    assert pay("ann") == "paid ann"


def _init_without_reset(keystore) -> str:
    kp = generate_identity()
    keystore.save_identity(kp)
    return kp.did


def test_two_looks_at_once_never_lose_an_identity_saved_meanwhile(monkeypatch, keystore):
    """One look finds nothing and is slow to store it; meanwhile `vouch init`
    saves an identity and a second look finds it. The slow look must not undo
    the second one."""
    monkeypatch.setattr(autosign, "_LOOK_AGAIN_SECONDS", 0)
    assert autosign.resolve_signer() is None
    original = autosign._build_default_signer
    found_nothing, go_on = threading.Event(), threading.Event()

    def slow_look(look):
        found = original(look)
        if threading.current_thread().name == "slow":
            found_nothing.set()
            go_on.wait(5)
        return found

    monkeypatch.setattr(autosign, "_build_default_signer", slow_look)
    slow = threading.Thread(target=autosign.resolve_signer, name="slow")
    slow.start()
    assert found_nothing.wait(5)
    did = _init_without_reset(keystore)
    quick = threading.Thread(target=autosign.resolve_signer, name="quick")
    quick.start()
    quick.join(0.5)
    go_on.set()
    slow.join(5)
    quick.join(5)
    signer = autosign.resolve_signer()
    assert signer is not None and signer.did == did


def test_threads_that_start_at_once_both_find_the_identity(monkeypatch, keystore):
    """Two threads look at once, and neither waits for the other. Before this
    change, a thread could take "no signer" while another was still looking
    (and run its call unsigned)."""
    did = _init(keystore)
    original, started = autosign._build_default_signer, threading.Event()

    def slow_look(look):
        started.set()
        time.sleep(0.3)
        return original(look)

    monkeypatch.setattr(autosign, "_build_default_signer", slow_look)
    first = threading.Thread(target=autosign.resolve_signer)
    first.start()
    assert started.wait(5)
    signer = autosign.resolve_signer()
    first.join(5)
    assert signer is not None and signer.did == did


def _line_of(function, text):
    """The line number of the last line of ``function`` that holds ``text``."""
    lines, start = inspect.getsourcelines(function)
    return start + max(i for i, line in enumerate(lines) if text in line)


def _look_line(where):
    """The code and line number of ``where``, a line of a look: ``(name of
    the function in autosign, text on the line)``."""
    function = getattr(autosign, where[0])
    return function.__code__, _line_of(function, where[1])


def test_a_reset_that_lands_as_a_look_stores_its_answer_never_waits(keystore, signatures):
    """A reset from another thread, just as a look stores its answer, does not
    wait, and the next call signs. Before: the reset landed in the middle, and
    every call was refused for good, with an identity saved."""
    did = _init(keystore)
    code, store = _look_line(("_look", "token.keep(answer)"))
    resets = []

    def trace(frame, event, arg):
        if frame.f_code is not code:
            return None
        if event == "line" and frame.f_lineno == store and not resets:
            resets.append(threading.Thread(target=autosign.reset_default_signer))
            resets[0].start()
            resets[0].join(0.3)
            assert not resets[0].is_alive()
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        signer = autosign.resolve_signer()
    finally:
        sys.settrace(before)
    assert resets, "the trace never reached the store"
    resets[0].join(5)
    assert signer is not None and signer.did == did
    pay = vouch.signed(_payer([]))
    assert pay("b") == "paid b" and signatures[-1][0] == did


#: Lines of a look, where a reset or a signal can land: the function in
#: autosign, and the text on the line.
_LOOK_LINES = [
    ("_answer", "kept = _GENERATION.answer"),
    ("_answer", "inside = _LOOKING.get()"),
    ("_answer", "if kept is not None and not _look_again(kept):"),
    ("_answer", "elif inside is not None and inside.running"),
    ("_answer", "answer, error = contextvars.copy_context().run(_look)"),
    ("_look", "look, error = _Look(), None"),
    ("_look", "_LOOKING.set(look)"),
    ("_look", "token = _GENERATION"),
    ("_look", "kept = token.answer"),
    ("_look", "look.seen, look.problem ="),
    ("_look", "found = _build_default_signer(look)"),
    ("_look", "answer, error = (found"),
    ("_look", "if token is _GENERATION:  # an answer a reset overtook"),
    ("_look", "token.keep(answer)"),
    ("_look", "logger.log(level, message, *args)"),
    ("_look", "look.running = False"),
    ("_look", "return answer, error"),
    ("_answer", "_USED.set((answer[1], answer[2]))"),
    ("_answer", "return answer"),
]
_LOOK_IDS = [text for _, text in _LOOK_LINES]


@pytest.mark.parametrize("line", _LOOK_LINES, ids=_LOOK_IDS)
def test_a_reset_is_never_undone_by_the_look_it_lands_in(line, keystore, signatures):
    """The saved identity is replaced, and reset, just as a look stores what
    it found. The next call signs as the new identity. Before: a reset that
    gave up waiting for a slow look could land between the look's check and
    its store, and the old identity went on signing."""
    old, new = generate_identity(), generate_identity()
    keystore.save_identity(old)
    autosign.reset_default_signer()
    code, at = _look_line(line)
    resets = []

    def trace(frame, event, arg):
        if frame.f_code is not code:
            return None
        if event == "line" and frame.f_lineno == at and not resets:
            os.remove(keystore._get_filename(old.did))
            keystore.save_identity(new)
            resets.append(threading.Thread(target=autosign.reset_default_signer))
            resets[0].start()
            resets[0].join(0.3)
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        autosign.resolve_signer()
    finally:
        sys.settrace(before)
    assert resets, "the trace never reached the line"
    resets[0].join(5)
    assert vouch.signed(_payer([]))("b") == "paid b"
    assert [made[0] for made in signatures] == [new.did]


def test_a_call_racing_a_reset_looks_again(monkeypatch):
    """A reset lands between the reads of a call that finds no signer kept.
    The call looks again and signs, never refused as "no identity is saved"
    while one is. Before: it was refused with "run `vouch init`"."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    ran = []
    pay = vouch.signed(_payer(ran))
    pay("ann")
    real = autosign._look_again

    def reset_meanwhile(answer):  # the fast path reads the answer, then a reset lands
        monkeypatch.setattr(autosign, "_look_again", real)
        autosign.reset_default_signer()
        return False

    monkeypatch.setattr(autosign, "_look_again", reset_meanwhile)
    pay("bob")
    assert ran == ["ann", "bob"]


def test_the_reason_is_what_the_calls_own_look_found(monkeypatch):
    """A reset, and a new key, land after a call looked and found no
    identity. The reason is still what that look found. Before: it said the
    identity was being reloaded."""
    assert autosign.resolve_signer() is None
    none = f"there is no identity to sign it ({autosign.NO_IDENTITY_PROBLEM})"
    assert autosign.no_signer_reason() == none
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    autosign.reset_default_signer()
    assert autosign.no_signer_reason() == none


def test_a_call_a_reset_overtakes_looks_once_more_and_signs(monkeypatch, signatures):
    """A reset lands during the call's look, and again during its second
    look. The call signs with what the second look found, as if it ran just
    before that reset, and neither is kept: the next call looks again. Before:
    the call was refused, or it looked again for as long as the resets came."""
    key = generate_identity().private_key_jwk
    monkeypatch.setenv("VOUCH_KEY", key)
    build, looks, ran = autosign._build_default_signer, [], []

    def overtaken(*look):
        looks.append(1)
        autosign.reset_default_signer()
        return build(*look)

    monkeypatch.setattr(autosign, "_build_default_signer", overtaken)
    pay = vouch.signed(_payer(ran))
    assert pay("bob") == "paid bob" and looks == [1, 1]
    assert pay("ann") == "paid ann" and looks == [1, 1, 1, 1]  # nothing was kept
    monkeypatch.setattr(autosign, "_build_default_signer", build)
    assert pay("cy") == "paid cy" and pay("di") == "paid di"
    assert ran == ["bob", "ann", "cy", "di"] and len(signatures) == 4


@pytest.mark.parametrize("second", ["finds it", "fails too"])
def test_a_look_that_finds_none_while_a_reset_lands_looks_once_more(monkeypatch, second):
    """The look fails while a reset lands, so the call looks once more and
    uses what that finds, a signer or the second failure. Never a third look."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    build, looks = autosign._build_default_signer, []

    def fails_then(*look):
        looks.append(1)
        if len(looks) == 1 or second == "fails too":
            autosign.reset_default_signer()
            raise OSError(f"the keyring went away ({len(looks)})")
        return build(*look)

    monkeypatch.setattr(autosign, "_build_default_signer", fails_then)
    pay = vouch.signed(_payer([]))
    if second == "finds it":
        assert pay("bob") == "paid bob"
    else:
        with pytest.raises(SigningRefusedError, match=re.escape("went away (2)")):
            pay("bob")
    assert looks == [1, 1]


def test_a_look_that_reads_the_old_key_with_the_new_did_looks_once_more(monkeypatch):
    """A reload changes VOUCH_KEY and VOUCH_DID, and a look reads the old key
    with the new DID. The signer refuses that pair, so the call looks once more
    and signs as the new identity."""
    (old, new), (_, new_did) = _two_keys()
    monkeypatch.setenv("VOUCH_KEY", old)
    monkeypatch.setenv("VOUCH_DID", new_did)  # the reload got this far
    build, looks = autosign._build_default_signer, []

    def halfway(*look):
        looks.append(1)
        found = build(*look)
        if len(looks) == 1:  # then the reload ends
            os.environ["VOUCH_KEY"] = new
            autosign.reset_default_signer()
        return found

    monkeypatch.setattr(autosign, "_build_default_signer", halfway)
    assert vouch.signed(_payer([]))("bob") == "paid bob"
    assert current_credential()["issuer"] == new_did and looks == [1, 1]


def test_calls_that_each_reset_first_all_sign(monkeypatch, signatures):
    """Eight threads each reset and then sign, as `vouch connect` does when it
    finds no signer, so every call lands in another's look. Every call signs.
    Before: about two calls in three were refused, told to try again."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    said, stop = [], time.monotonic() + 1.0

    def calls():
        pay = vouch.signed(_payer([]))
        while time.monotonic() < stop:
            autosign.reset_default_signer()
            said.append(_said(_outcome(lambda: pay("b"))))

    threads = [threading.Thread(target=calls) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert said and [one for one in said if one != "paid b"] == []
    assert len(signatures) == len(said)


def test_calls_finish_within_a_second_while_resets_keep_coming(monkeypatch):
    """A look takes 30 ms (a keyring read, say), and a thread resets every
    20 ms. Every call signs, within a second. Before: the call that looked
    went on looking for as long as the resets came, and every other call
    waited 30 seconds and was refused."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    build = autosign._build_default_signer

    def slow(*look):
        time.sleep(0.03)
        return build(*look)

    monkeypatch.setattr(autosign, "_build_default_signer", slow)
    stop, took, said = threading.Event(), [], []

    def resets():
        while not stop.wait(0.02):
            autosign.reset_default_signer()

    def calls():
        pay = vouch.signed(_payer([]))
        while not stop.is_set():
            started = time.monotonic()
            said.append(_said(_outcome(lambda: pay("b"))))
            took.append(time.monotonic() - started)

    threads = [threading.Thread(target=resets)] + [threading.Thread(target=calls) for _ in range(3)]
    for thread in threads:
        thread.start()
    time.sleep(2)
    stop.set()
    for thread in threads:
        thread.join(5)
    assert took and max(took) < 1, max(took)
    assert said and [one for one in said if one != "paid b"] == []


def _two_keys():
    """Two keys, and the did:key each signs as."""
    from vouch.keys.source import did_key_for

    keys = [generate_identity().private_key_jwk for _ in range(2)]
    return keys, [did_key_for(key) for key in keys]


@contextlib.contextmanager
def _on_signal(number, handler):
    before = signal.signal(number, handler)
    try:
        yield
    finally:
        signal.signal(number, before)


_SIGNALS = pytest.mark.skipif(
    not hasattr(signal, "SIGUSR1") or threading.current_thread() is not threading.main_thread(),
    reason="needs POSIX signals on the main thread",
)


@_SIGNALS
@pytest.mark.parametrize("also_sign", [False, True], ids=["reset", "reset and sign"])
@pytest.mark.parametrize("line", _LOOK_LINES, ids=_LOOK_IDS)
def test_a_signal_that_resets_in_a_look_is_never_lost(line, also_sign, monkeypatch):
    """A real signal lands on each line of a look, on the thread that looks.
    Its handler moves VOUCH_KEY to another key and resets, as a reload on
    SIGHUP does, and may sign too. The handler never waits: inside the look it
    is refused at once, and outside it signs. Every call after it signs as the
    new key. Before: the old key went on signing, or every call was refused
    for good, or the process hung."""
    (old, new), (_, new_did) = _two_keys()
    monkeypatch.setenv("VOUCH_KEY", old)
    autosign.reset_default_signer()
    (code, at), fired, handled = _look_line(line), [], []

    def on_signal(number, frame):
        os.environ["VOUCH_KEY"] = new
        autosign.reset_default_signer()
        if also_sign:
            started = time.monotonic()
            handled.append((_outcome(lambda: vouch.signed(_payer([]))("h")), started))
            handled[-1] += (time.monotonic(),)

    def trace(frame, event, arg):
        if frame.f_code is not code:
            return None
        if event == "line" and frame.f_lineno == at and not fired:
            fired.append(True)
            signal.raise_signal(signal.SIGUSR1)
        return trace

    with _on_signal(signal.SIGUSR1, on_signal):
        before = sys.gettrace()
        sys.settrace(trace)
        try:
            autosign.resolve_signer()
        finally:
            sys.settrace(before)
    assert fired, "the trace never reached the line"
    for outcome, started, ended in handled:  # at once, signed or refused
        assert ended - started < 1, ended - started
        said = _said(outcome)
        assert said == "paid h" or autosign.INSIDE in said, said
    for name in ("a", "b"):
        assert vouch.signed(_payer([]))(name) == f"paid {name}"
        assert current_credential()["issuer"] == new_did


@_SIGNALS
@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="no interval timer")
def test_signals_that_reset_all_the_time_never_leave_calls_stuck(monkeypatch):
    """A timer signal every 0.3 ms moves VOUCH_KEY between two keys and resets,
    for about a second, while this thread signs. Checked with the signal held
    back, the identity is always the key VOUCH_KEY names. Before: some checks
    found every call refused for good with "the identity was being reloaded"."""
    keys, dids = _two_keys()
    monkeypatch.setenv("VOUCH_KEY", keys[0])
    autosign.reset_default_signer()
    now, deadline = [0], time.monotonic() + 1.0

    def on_alarm(number, frame):
        if time.monotonic() > deadline:
            signal.setitimer(signal.ITIMER_REAL, 0)
            return
        now[0] = 1 - now[0]
        os.environ["VOUCH_KEY"] = keys[now[0]]
        autosign.reset_default_signer()

    stuck, checks = [], 0
    with _on_signal(signal.SIGALRM, on_alarm):
        signal.setitimer(signal.ITIMER_REAL, 0.0003, 0.0003)
        try:
            while time.monotonic() < deadline + 0.2:
                autosign.resolve_signer()
                signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
                try:
                    # A signal that came just before the block still runs its
                    # handler: a sample a reset lands in is not a check.
                    generation = autosign._GENERATION
                    signer = autosign.resolve_signer()
                    named = dids[keys.index(os.environ["VOUCH_KEY"])]
                    said = autosign.no_signer_reason() if signer is None else signer.did
                    if generation is autosign._GENERATION:
                        checks += 1
                        if signer is None or signer.did != named:
                            stuck.append(said)
                finally:
                    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    assert checks and stuck == [], (checks, stuck[:3])
    assert vouch.signed(_payer([]))("z") == "paid z"
    assert current_credential()["issuer"] == dids[keys.index(os.environ["VOUCH_KEY"])]


def test_a_call_made_inside_a_look_on_its_own_thread_is_refused_at_once(monkeypatch):
    """A log line another library writes during a look, on the thread that
    looks, reaches a handler that signs. The handler's call is refused at once,
    never looking inside the look, and the look goes on. Before: it could wait
    30 seconds for its own thread's look."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    autosign.reset_default_signer()
    build, said, took = autosign._build_default_signer, [], []

    def logs_then_builds(*look):
        started = time.monotonic()
        said.append(_said(_outcome(lambda: vouch.signed(_payer([]))("h"))))
        took.append(time.monotonic() - started)
        return build(*look)

    monkeypatch.setattr(autosign, "_build_default_signer", logs_then_builds)
    assert autosign.resolve_signer() is not None
    assert len(said) == 1 and took[0] < 1, said
    assert said[0] == f"pay was not run: it could not be signed ({autosign.INSIDE})"
    assert vouch.signed(_payer([]))("i") == "paid i"


def test_a_log_handler_that_signs_another_librarys_lines_never_recurses(keystore, monkeypatch):
    """A library logs during every look, and a log handler signs each line.
    The one line gets one refused call, the look goes on, and nothing
    recurses. Before this round: about 90 looks inside looks, until Python's
    recursion limit."""
    did, looks = _init(keystore), []
    build = autosign._build_default_signer

    def chatty(*look):
        looks.append(1)
        logging.getLogger("keyring.backend").warning("opening the keyring")
        return build(*look)

    monkeypatch.setattr(autosign, "_build_default_signer", chatty)
    log, handler = logging.getLogger("keyring.backend"), _SigningHandler(helper=False)
    log.addHandler(handler)
    try:
        pay = vouch.signed(_payer([]))
        assert pay("b") == "paid b" and pay("c") == "paid c"
    finally:
        log.removeHandler(handler)
    assert looks == [1] and len(handler.answers) == 1, handler.answers
    assert autosign.INSIDE in str(handler.answers[0])
    assert current_credential()["issuer"] == did


@pytest.mark.parametrize("ending", ["fails", "is interrupted"])
def test_the_look_flag_is_cleared_however_a_look_ends(monkeypatch, ending):
    """A look on a pool thread fails, or is interrupted (KeyboardInterrupt is
    no Exception). The next call on that same thread looks and signs, never
    refused as if it were still inside a look."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    build, looks = autosign._build_default_signer, []

    def ends_badly(*look):
        looks.append(1)
        if len(looks) == 1:
            raise OSError("the disk went away") if ending == "fails" else KeyboardInterrupt
        return build(*look)

    monkeypatch.setattr(autosign, "_build_default_signer", ends_badly)
    monkeypatch.setattr(autosign, "_LOOK_AGAIN_SECONDS", 0)
    autosign.reset_default_signer()
    pay = vouch.signed(_payer([]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(_outcome, lambda: pay("b")).exception(5)
        if ending == "is interrupted":
            assert isinstance(first, KeyboardInterrupt), first
        assert pool.submit(pay, "c").result(5) == "paid c"
    assert looks == [1, 1]


#: The Ctrl-C loop, run in a fresh Python of its own (see the test below).
_CTRL_C_LOOP = r"""
import faulthandler, os, random, signal, sys, time
import vouch
import vouch.autosign as autosign
from vouch import _person
from vouch.autosign import SigningRefusedError
from vouch.keys import KeyManager

faulthandler.dump_traceback_later(120, exit=True)  # a call that never returns says where

_person.ADMIN_FOLDER = os.environ["TEST_ADMIN_FOLDER"]  # never the real /etc/vouch
autosign.KeyManager = lambda: KeyManager(key_dir=os.environ["TEST_KEYS"])


@vouch.signed
def pay(to):
    '''Pay someone.'''
    return "paid " + to


interrupted = 0
signal.signal(signal.SIGALRM, signal.default_int_handler)
for _ in range(2000):
    autosign.reset_default_signer()
    try:
        signal.setitimer(signal.ITIMER_REAL, random.uniform(0.00001, 0.0008))
        try:
            pay("b")
        except SigningRefusedError:
            pass
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    except KeyboardInterrupt:
        interrupted += 1
signal.signal(signal.SIGALRM, signal.SIG_DFL)
print("INTERRUPTED", interrupted, flush=True)
for name in ("c", "d"):
    started = time.monotonic()
    said = pay(name)
    print(said, "%.3f" % (time.monotonic() - started), flush=True)
"""


@_SIGNALS
@pytest.mark.parametrize("line", _LOOK_LINES, ids=_LOOK_IDS)
def test_ctrl_c_on_any_line_of_a_look_leaves_the_next_call_signing(line, monkeypatch):
    """Ctrl-C lands on each line of a look, on the thread that looks. The
    next call signs at once. Before: one that landed as the look ended left
    this thread marked as looking, and every later call was refused."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    autosign.reset_default_signer()
    (code, at), fired = _look_line(line), []

    def trace(frame, event, arg):
        if frame.f_code is not code:
            return None
        if event == "line" and frame.f_lineno == at and not fired:
            fired.append(True)
            signal.raise_signal(signal.SIGUSR1)
        return trace

    with _on_signal(signal.SIGUSR1, signal.default_int_handler):
        before = sys.gettrace()
        sys.settrace(trace)
        try:
            autosign.resolve_signer()
        except KeyboardInterrupt:
            pass
        finally:
            sys.settrace(before)
    assert fired, "the trace never reached the line"
    autosign.reset_default_signer()
    for name in ("a", "b"):
        started = time.monotonic()
        assert vouch.signed(_payer([]))(name) == f"paid {name}"
        assert time.monotonic() - started < 1


@_SIGNALS
@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="no interval timer")
def test_ctrl_c_at_any_moment_leaves_the_next_call_signing_at_once(tmp_path):
    """Ctrl-C (KeyboardInterrupt) lands at a random moment of a signed call,
    hundreds of times, and the app carries on, as a REPL or an agent loop
    does. The next call signs at once. Before: once it landed just after the
    look took its lock, every call waited 30 seconds and was refused.

    The loop runs in a fresh Python with nothing watching it. A tool that
    traces this test process (a coverage tracer) holds a lock of its own, and
    a Ctrl-C that lands inside it would stop the tool, not the code tested."""
    env = {
        name: value
        for name, value in os.environ.items()
        if name not in _ENV and not name.startswith(("COV_CORE_", "COVERAGE_"))
    }
    # The loop signs with the real defaults: VOUCH_KEY names an identity saved
    # with its ML-DSA key, where the child looks for that key.
    saved = generate_identity(post_quantum=True)
    KeyManager(key_dir=str(tmp_path / "keys")).save_identity(saved)
    env.update(
        VOUCH_KEY=saved.private_key_jwk,
        TEST_ADMIN_FOLDER=str(tmp_path / "etc-vouch"),
        TEST_KEYS=str(tmp_path / "keys"),
        PYTHONPATH=os.pathsep.join(path for path in sys.path if path),
    )
    done = subprocess.run(
        [sys.executable, "-c", _CTRL_C_LOOP],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    lines = done.stdout.splitlines()
    assert lines[0].startswith("INTERRUPTED ") and int(lines[0].split()[1]) > 0, lines
    for line, name in zip(lines[1:], ("c", "d")):
        said, took = line.rsplit(" ", 1)
        assert said == f"paid {name}" and float(took) < 1, lines
    assert len(lines) == 3, lines


#: Ctrl-C while a warning is noted, run in a fresh Python of its own.
_WARN_LOOP = r"""
import faulthandler, logging, random, signal, sys
from vouch import _person

faulthandler.dump_traceback_later(120, exit=True)  # a call that never returns says where
_person.ADMIN_FOLDER = sys.argv[1]  # never the real /etc/vouch
logging.disable(logging.CRITICAL)
signal.signal(signal.SIGALRM, signal.default_int_handler)
for _ in range(300000):
    try:
        signal.setitimer(signal.ITIMER_REAL, random.uniform(0.000001, 0.00003))
        try:
            _person._warn_once("a reason", "a kind")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    except KeyboardInterrupt:
        pass
signal.signal(signal.SIGALRM, signal.SIG_DFL)
_person._warn_once("another reason", "another kind")
print("DONE", flush=True)
"""


@_SIGNALS
@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="no interval timer")
def test_a_ctrl_c_while_a_warning_is_noted_never_leaves_the_next_one_waiting(tmp_path):
    """Ctrl-C lands at random moments while a warning is noted, three hundred
    thousand times over. The next warning is noted at once: nothing is left held
    for it to wait on. Before, on Python 3.9, a Ctrl-C as the noting ended
    could leave its lock held, and the next signed call that warned waited
    for ever. In a fresh Python, as the test above."""
    env = {
        name: value
        for name, value in os.environ.items()
        if name not in _ENV and not name.startswith(("COV_CORE_", "COVERAGE_"))
    }
    env["PYTHONPATH"] = os.pathsep.join(path for path in sys.path if path)
    done = subprocess.run(
        [sys.executable, "-c", _WARN_LOOP, str(tmp_path / "etc-vouch")],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0 and done.stdout == "DONE\n", done.stdout + done.stderr


def test_a_reset_during_a_look_on_its_own_thread_is_not_kept(keystore, monkeypatch):
    """What the look found is not kept: the call looks once more, signs with
    what that finds, and keeps that, so the reset counts from then on."""
    did, looks = _init(keystore), []
    build = autosign._build_default_signer

    def look(record):
        looks.append(1)
        found = build(record)
        if len(looks) == 1:
            autosign.reset_default_signer()
        return found

    monkeypatch.setattr(autosign, "_build_default_signer", look)
    signer = autosign.resolve_signer()
    assert signer is not None and signer.did == did and looks == [1, 1]
    assert autosign.resolve_signer() is signer and looks == [1, 1]


@_SIGNALS
@pytest.mark.skipif(
    not hasattr(os, "fork") or not hasattr(signal, "setitimer"), reason="no fork here"
)
def test_a_fork_from_a_signal_handler_during_a_look_signs_in_the_child(monkeypatch):
    """A signal handler forks while this thread is in a look. The child goes
    on with that look, and its first call after it signs; so does the
    parent's. Before: the child's first call was refused with "release
    unlocked lock"."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    build, children, child = autosign._build_default_signer, [], []

    def slow(*look):
        time.sleep(0.3)
        return build(*look)

    def on_alarm(number, frame):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
            pid = os.fork()
        (child if pid == 0 else children).append(pid)

    monkeypatch.setattr(autosign, "_build_default_signer", slow)
    autosign.reset_default_signer()
    with _on_signal(signal.SIGALRM, on_alarm):
        signal.setitimer(signal.ITIMER_REAL, 0.05)
        try:
            found = autosign.resolve_signer()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    if child:  # pragma: no cover - the child
        code = 1
        try:
            code = 0 if found and vouch.signed(_payer([]))("child") == "paid child" else 1
        finally:
            os._exit(code)
    assert children, "the signal never came"
    deadline = time.monotonic() + 20
    while True:
        finished, status = os.waitpid(children[0], os.WNOHANG)
        if finished:
            break
        if time.monotonic() > deadline:  # pragma: no cover - the child is stuck
            os.kill(children[0], 9)
            os.waitpid(children[0], 0)
            pytest.fail("the child's call never finished")
        time.sleep(0.05)
    assert os.waitstatus_to_exitcode(status) == 0
    assert found is not None
    assert vouch.signed(_payer([]))("parent") == "paid parent"


def _keyring_that_opens_later(monkeypatch, identity):
    """The real keyring library, with a backend that holds ``identity`` and is
    locked until its ``locked`` is set to False, as a desktop keyring is
    until the person logs in."""
    keyring_core = pytest.importorskip("keyring.core")
    from keyring.backend import KeyringBackend
    from keyring.errors import KeyringLocked

    from vouch.keys.store import KeyringKeyStore

    class LockedFirst(KeyringBackend):
        priority = 1
        locked = False
        entries: dict = {}

        def get_password(self, service, username):
            if LockedFirst.locked:
                raise KeyringLocked("the keyring is locked")
            return LockedFirst.entries.get((service, username))

        def set_password(self, service, username, password):
            LockedFirst.entries[(service, username)] = password

        def delete_password(self, service, username):
            LockedFirst.entries.pop((service, username), None)

    monkeypatch.setattr(keyring_core, "_keyring_backend", LockedFirst())
    KeyringKeyStore().save(identity)
    LockedFirst.locked = True
    return LockedFirst


def test_a_keyring_that_opens_later_is_used_without_a_restart(monkeypatch):
    """VOUCH_KEY names an entry in the OS keyring, still locked when the agent
    starts. Calls are refused and say why; once the keyring opens, the next
    look, two seconds later, finds the key and the call signs. Before: every
    call was refused until the agent restarted."""
    identity = generate_identity()
    backend = _keyring_that_opens_later(monkeypatch, identity)
    monkeypatch.setenv("VOUCH_KEY", "keyring:" + identity.did)
    autosign.reset_default_signer()
    pay = vouch.signed(_payer([]))
    locked = (
        "pay was not run: it cannot be signed "
        "(VOUCH_KEY: the OS keyring entry cannot be read (KeyringLocked))"
    )
    for _ in range(2):
        with pytest.raises(SigningRefusedError) as refused:
            pay("b")
        assert str(refused.value) == locked
    backend.locked = False
    with pytest.raises(SigningRefusedError, match="KeyringLocked"):  # until the next look
        pay("b")
    *kept, looked_at = autosign._GENERATION.answer
    autosign._GENERATION.answer = (*kept, looked_at - 3)  # two seconds pass
    assert pay("c") == "paid c" and current_credential()["issuer"] == identity.did


def test_a_keyring_that_cannot_be_read_never_stops_the_mcp_signer(monkeypatch, tmp_path):
    """VOUCH_KEY names a keyring entry that cannot be read. The MCP signer
    still starts, and its verify tool checks someone else's credential,
    which needs no key of its own. resolve_signer() gives None and
    identity_problem() says why; neither raises."""
    pytest.importorskip("mcp")
    from vouch.servers import mcp_signer as notary

    identity, partner = generate_identity(), generate_identity(domain="partner.example")
    _keyring_that_opens_later(monkeypatch, identity)
    monkeypatch.setenv("VOUCH_KEY", "keyring:" + identity.did)
    monkeypatch.delenv("VOUCH_DID", raising=False)
    signer = Signer(private_key=partner.private_key_jwk, did=partner.did)
    policy = tmp_path / "vouch-policy.json"
    policy.write_text(
        json.dumps(
            {
                "version": 1,
                "trust": {"keys": {partner.did: signer.get_public_key_multikey()}},
                "network": {"didResolution": False},
            }
        )
    )
    monkeypatch.setattr(notary, "_POLICY_PATH", str(policy))
    monkeypatch.setattr(notary, "_AAT_CHAIN", None)
    monkeypatch.setattr(notary, "_AAT_ROOT_KEY", None)
    autosign.reset_default_signer()
    try:
        notary._check_config_at_startup()
        assert autosign.resolve_signer() is None
        assert autosign.identity_problem() == (
            "looking for the identity failed "
            "(VOUCH_KEY: the OS keyring entry cannot be read (KeyringLocked))"
        )
        assert notary._own_key_resolver() is None
        assert partner.did in notary._tool_trusted_issuers()
        intent = {"action": "read", "target": "t", "resource": "r"}
        said = notary.verify(json.dumps(signer.sign(intent)))
        assert said.startswith("VERIFIED"), said
    finally:
        notary._policy_cache.clear()
        autosign.reset_default_signer()


def test_a_reload_between_reading_the_key_and_the_did_never_signs_the_mix(monkeypatch):
    """A reload moves VOUCH_KEY and VOUCH_DID to another did:web (which the
    signer cannot check against the key) just after a look read the key and
    before it read the DID. That look is done once more, so the call signs
    with the new key as the new DID. Before: it signed with the old key as the
    new DID, a credential no verifier accepts."""
    from vouch.keys import source

    old, new = generate_identity(domain="a.example"), generate_identity(domain="b.example")
    monkeypatch.setenv("VOUCH_KEY", old.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", old.did)
    read, reads, keys = source.load_private_key, [], []

    def reload_after_the_first_read(*args, **kwargs):
        key = read(*args, **kwargs)
        reads.append(1)
        if len(reads) == 1:
            os.environ["VOUCH_KEY"], os.environ["VOUCH_DID"] = new.private_key_jwk, new.did
            autosign.reset_default_signer()
        return key

    sign = Signer.sign

    def recording(self, *args, **kwargs):
        keys.append(autosign._public_x(self.get_public_key_jwk()))
        return sign(self, *args, **kwargs)

    monkeypatch.setattr(source, "load_private_key", reload_after_the_first_read)
    monkeypatch.setattr(Signer, "sign", recording)
    autosign.reset_default_signer()
    assert vouch.signed(_payer([]))("bob") == "paid bob"
    assert current_credential()["issuer"] == new.did and reads == [1, 1]
    assert keys == [autosign._public_x(new.public_key_jwk)]


def test_a_task_started_during_a_look_signs_once_the_look_ends(monkeypatch):
    """A log handler starts an asyncio task during a look, so the task copies
    the context the look runs in. The task runs once the look is over, and its
    call looks for itself and signs, never refused as if inside the look."""
    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    build, tasks = autosign._build_default_signer, []

    async def call():
        autosign.reset_default_signer()  # nothing kept: this call looks
        return vouch.signed(_payer([]))("t")

    def starts_a_task(*look):
        if not tasks:
            tasks.append(asyncio.get_running_loop().create_task(call()))
        return build(*look)

    async def main():
        assert autosign.resolve_signer() is not None
        return await tasks[0]

    monkeypatch.setattr(autosign, "_build_default_signer", starts_a_task)
    autosign.reset_default_signer()
    assert asyncio.run(main()) == "paid t"
    copied = []
    monkeypatch.setattr(
        autosign, "_build_default_signer", lambda look: copied.append(contextvars.copy_context())
    )
    autosign.reset_default_signer()
    autosign.resolve_signer()
    monkeypatch.setattr(autosign, "_build_default_signer", build)
    autosign.reset_default_signer()
    assert copied[0].run(lambda: vouch.signed(_payer([]))("u")) == "paid u"


def test_another_greenlet_signs_while_one_waits_in_its_look(monkeypatch):
    """Two greenlets on one thread. The first one's look waits on I/O (a key
    read that yields, as a patched socket does), so the second runs and signs:
    it is not inside the first one's look. Then the first one signs. Before:
    the second was refused as if it were inside the look."""
    greenlet = pytest.importorskip("greenlet").greenlet
    from vouch.keys import source

    monkeypatch.setenv("VOUCH_KEY", generate_identity().private_key_jwk)
    read, waited, said = source.load_private_key, [], []

    def waits_on_io(*args, **kwargs):
        if not waited:
            waited.append(1)
            hub.switch()  # waiting on I/O: the hub runs another greenlet
        return read(*args, **kwargs)

    monkeypatch.setattr(source, "load_private_key", waits_on_io)
    autosign.reset_default_signer()
    pay = vouch.signed(_payer([]))
    hub = greenlet.getcurrent()
    first = greenlet(lambda: said.append(_said(_outcome(lambda: pay("one")))))
    second = greenlet(lambda: said.append(_said(_outcome(lambda: pay("two")))))
    first.switch()  # looks, and waits on its key read
    second.switch()
    first.switch()
    assert waited and said == ["paid two", "paid one"], said


def test_a_log_handler_that_signs_vouch_protocols_own_lines_never_looks_again(
    keystore, monkeypatch
):
    """A reset lands in every look, so no answer is kept, and a log handler
    signs each line a look writes. The handler's calls never start a look:
    they are refused at once, so nothing nests deeper than one level. Before:
    about 99 looks inside looks, until Python's recursion limit."""
    _init(keystore)
    build, looks = autosign._build_default_signer, []

    def overtaken(*look):
        looks.append(1)
        found = build(*look)
        autosign.reset_default_signer()
        return found

    monkeypatch.setattr(autosign, "_build_default_signer", overtaken)
    log, handler = logging.getLogger("vouch.autosign"), _SigningHandler(helper=False)
    level = log.level
    log.setLevel(logging.DEBUG)
    log.addHandler(handler)
    try:
        assert vouch.signed(_payer([]))("b") == "paid b"
    finally:
        log.removeHandler(handler)
        log.setLevel(level)
    assert looks == [1, 1]  # the call's own two, and none from the handler
    assert handler.answers and len(handler.answers) == len(handler.records)
    assert all(autosign.INSIDE in str(answer) for answer in handler.answers), handler.answers


def test_a_slow_look_from_before_vouch_init_never_hides_the_identity(keystore, monkeypatch):
    """A slow look starts while no identity is saved. `vouch init` saves one,
    a quick call finds it and signs, and then the slow look ends with "no
    identity". Every later call signs. Before: calls were refused again for
    about two seconds."""
    build = autosign._build_default_signer
    looking, finish = threading.Event(), threading.Event()

    def slow_on_its_thread(look):
        found = build(look)
        if threading.current_thread().name == "slow":
            looking.set()
            finish.wait(5)
        return found

    monkeypatch.setattr(autosign, "_build_default_signer", slow_on_its_thread)
    autosign.reset_default_signer()
    pay, slow_said = vouch.signed(_payer([])), []
    slow = threading.Thread(
        target=lambda: slow_said.append(_said(_outcome(lambda: pay("slow")))), name="slow"
    )
    slow.start()
    assert looking.wait(5)
    did = _init_without_reset(keystore)
    assert pay("quick") == "paid quick"
    finish.set()
    slow.join(5)
    assert "there is no identity" in slow_said[0], slow_said
    for name in ("c", "d"):
        assert pay(name) == f"paid {name}" and current_credential()["issuer"] == did


def test_a_refusal_gives_the_reason_its_own_look_found(monkeypatch):
    """Both looks of a call find a broken VOUCH_KEY while resets land, and then
    VOUCH_KEY is removed. The refusal still names the broken key, and the call
    looked twice, never again for its reason. Before: four looks, and a
    message that said to run `vouch init`."""
    monkeypatch.setenv("VOUCH_KEY", "not a key")
    build, looks = autosign._build_default_signer, []

    def overtaken(*look):
        looks.append(1)
        found = build(*look)
        autosign.reset_default_signer()
        if len(looks) == 2:
            os.environ.pop("VOUCH_KEY")
        return found

    monkeypatch.setattr(autosign, "_build_default_signer", overtaken)
    with pytest.raises(SigningRefusedError) as refused:
        vouch.signed(_payer([]))("b")
    said = str(refused.value)
    assert said.startswith("pay was not run: it could not be signed (VOUCH_KEY"), said
    assert "vouch init" not in said and looks == [1, 1]


@pytest.mark.parametrize(
    "module", [None, "vouch", "vouch.integrations.langchain", "vouch.integrations.google"]
)
def test_a_call_that_does_not_fit_the_function_leaves_no_credential(keystore, signatures, module):
    """``pay(to)`` called as ``pay("b", "extra")``, through ``@signed`` or a
    ``sign_tools``: Python's TypeError, before anything is signed, so no
    credential is current and the body never ran. Before: the call was
    signed, then failed, and its credential stayed current."""
    _init(keystore)
    ran = []
    fn = vouch.signed(_payer(ran))
    assert fn("a") == "paid a" and current_credential() is not None
    if module is not None:
        [fn] = importlib.import_module(module).sign_tools([_payer(ran)])
    with pytest.raises(TypeError, match=r"pay\(\): too many positional arguments"):
        fn("b", "extra")
    assert current_credential() is None and ran == ["a"] and len(signatures) == 1


@pytest.mark.parametrize("asynchronous", [False, True], ids=["", "async"])
@pytest.mark.parametrize("make", ["openai", "google-adk"])
def test_a_call_that_does_not_fit_is_never_signed_by_signed_tool_or_google_adk(make, asynchronous):
    """One argument too many through OpenAI's ``signed_tool`` or the Google
    ADK integrator fails with Python's TypeError before anything is signed:
    ``on_signed`` never hears of it, and no credential is left current.
    Before: the call was signed, ``on_signed`` got it, and it stayed
    current."""
    me, seen, ran = AgentIdentity(persist=False), [], []
    body = (_async_payer if asynchronous else _payer)(ran)
    if make == "openai":
        from vouch.integrations.openai import signed_tool

        tool = signed_tool(body, signer=me.signer, on_signed=seen.append)
    else:
        from vouch.integrations.adk import VouchIntegrator

        signed_fn = vouch.signed(body, signer=me.signer, on_signed=seen.append)
        [tool] = VouchIntegrator(signer=me.signer).sign_tools([signed_fn])

    def call(*args):
        return asyncio.run(tool(*args)) if asynchronous else tool(*args)

    assert call("a") == "paid a" and len(seen) == 1
    assert current_credential() is (None if asynchronous else seen[0])
    with pytest.raises(TypeError, match="pay"):
        call("b", "extra")
    assert len(seen) == 1 and ran == ["a"] and current_credential() is None


def _with_session(f):
    """A decorator that supplies the first argument itself, a common way to
    hand a function its session or client."""

    @functools.wraps(f)
    def inner(*args, **kwargs):
        return f("SESSION", *args, **kwargs)

    return inner


def test_signed_over_a_decorator_that_supplies_an_argument_signs_calls_by_keyword():
    """``@signed`` on the outside of a decorator that takes ``*args`` and
    passes a session first. Nobody can see where ``*args`` puts a positional
    argument: "select 1" would be named the session. So a call by position
    is refused, with what to do, and never runs; a call by keyword signs
    what the function gets. A decorator that names its own arguments is
    named as the caller passes them."""
    me, seen = AgentIdentity(persist=False), []

    def query(session, sql):
        return f"{session} ran {sql}"

    wrapped = _with_session(query)
    assert autosign.call_arguments(wrapped, ("select 1",), {}) == {"session": "select 1"}
    assert autosign.call_arguments(wrapped, (), {"sql": "select 2"}) == {"sql": "select 2"}
    plain = vouch.signed(action="query", signer=me.signer, on_signed=seen.append)(wrapped)
    for call in (lambda: plain("select 1"), lambda: plain("select 1", "extra", "more")):
        said = _said(_outcome(call))
        assert "was not run" in said and "must come by keyword" in said, said
        assert seen == [] and current_credential() is None
    assert plain(sql="select 1") == "SESSION ran select 1" and len(seen) == 1
    by_sql = vouch.signed(action="query", signer=me.signer, resource="db/{sql}")(wrapped)
    assert "must come by keyword" in _said(_outcome(lambda: by_sql("select 1")))
    assert by_sql(sql="select 2") == "SESSION ran select 2"
    assert current_credential()["credentialSubject"]["intent"]["resource"] == "db/select 2"

    def own_names(f):
        @functools.wraps(f)
        def inner(sql, **kwargs):
            return f("SESSION", sql, **kwargs)

        return inner

    named = own_names(query)
    assert autosign.call_arguments(named, ("select 3",), {}) == {"sql": "select 3"}
    tool = vouch.signed(action="query", signer=me.signer, resource="db/{sql}")(named)
    assert tool("select 3") == "SESSION ran select 3"
    assert current_credential()["credentialSubject"]["intent"]["resource"] == "db/select 3"
    with pytest.raises(ValueError, match="does not take by name: put @signed directly"):
        vouch.signed(action="query", signer=me.signer, resource="db/{session}")(named)


def _transfer(ran):
    def transfer(session, account, amount=0):
        ran.append((account, amount))
        return f"moved {amount} on {account}"

    return transfer


@pytest.mark.parametrize("granted", [True, False], ids=["under a grant", "no grant"])
def test_a_decorator_that_moves_the_arguments_by_position_is_refused(granted):
    """The case of reviews 11 and 16, pinned: ``@signed`` outside a
    decorator that takes ``*args`` and passes a session first, around
    ``transfer(session, account, amount=0)``, with a grant for accounts/100
    only and with no grant.

    ``transfer("acct-victim", 100)`` passes its arguments by position into
    ``*args``, where nobody can see where they go, so it is refused and
    never runs, with a grant or without. By keyword, the call signs what
    the function gets, inside the grant or not at all. Put directly on the
    function, @signed signs what the body gets."""
    boss, worker, ran, seen = AgentIdentity(persist=False), AgentIdentity(persist=False), [], []
    options = {"signer": worker.signer, "action": "transfer", "target": "bank"}
    if granted:
        options["parent_credential"] = vouch.delegate(
            action="transfer",
            target="bank",
            resource="accounts/100",
            to=worker.did,
            signer=boss.signer,
            valid_seconds=600,
        )
    for named in ({"resource": "accounts/{account}"}, {"amount": "amount"}):
        tool = vouch.signed(**options, **named, on_signed=seen.append)(
            _with_session(_transfer(ran))
        )
        outcome = _outcome(functools.partial(tool, "acct-victim", 100))
        assert ran == [] and seen == [], _said(outcome)
        assert isinstance(outcome, SigningRefusedError), _said(outcome)
        assert "its arguments must come by keyword: call transfer with each" in _said(outcome)
        assert "put @signed directly on the function" in _said(outcome)
        assert current_credential() is None
        ran.clear()
        seen.clear()
    by_name = vouch.signed(**options, resource="accounts/{account}", on_signed=seen.append)(
        _with_session(_transfer(ran))
    )
    outcome = _outcome(lambda: by_name(account="acct-victim", amount=100))
    if granted:
        assert ran == [] and "was not run" in _said(outcome), _said(outcome)
    else:
        assert seen[-1]["credentialSubject"]["intent"]["resource"] == "accounts/acct-victim"
    assert by_name(account="100", amount=5) == "moved 5 on 100"
    assert seen[-1]["credentialSubject"]["intent"]["resource"] == "accounts/100"
    as_text = vouch.signed(**options, resource="accounts/100")(_with_session(_transfer(ran)))
    assert as_text("100", 5) == "moved 5 on 100"  # nothing signed comes from the arguments
    seen.clear()
    ran.clear()
    direct = _with_session(
        vouch.signed(**options, resource="accounts/{account}", on_signed=seen.append)(
            _transfer(ran)
        )
    )
    outcome = _outcome(lambda: direct("acct-victim", 100))
    if granted:
        assert ran == [] and "was not run" in _said(outcome), _said(outcome)
        assert direct("100", 5) == "moved 5 on 100" and ran == [("100", 5)]
    else:
        assert outcome == "moved 100 on acct-victim", _said(outcome)
        resource = seen[0]["credentialSubject"]["intent"]["resource"]
        assert resource == "accounts/acct-victim"


def _invoice_charger(ran):
    def charge(session, invoice_id="inv-default", amount=0):
        ran.append((session, invoice_id, amount))
        return f"charged {amount} on {invoice_id}"

    return charge


@pytest.mark.parametrize("make", ["@signed", "sign_tools", "openai", "google-adk"])
def test_no_helper_signs_a_call_by_position_through_a_session_decorator_without_a_grant(make):
    """With no grant, ``charge("inv-9", 500)`` through a decorator that takes
    ``*args`` and puts a session first: every helper refuses the call by
    position, with what to do, and the body never runs, since nobody can see
    where ``*args`` puts the arguments. By keyword, it signs what the body
    gets: invoices/inv-9 and the amount 500."""
    me, ran = AgentIdentity(persist=False), []
    sign = _maker(make, me)
    tool = sign(
        _with_session(_invoice_charger(ran)), resource="invoices/{invoice_id}", amount="amount"
    )
    refused = _outcome(lambda: tool("inv-9", 500))
    assert isinstance(refused, SigningRefusedError), _said(refused)
    assert "must come by keyword: call" in str(refused) and "put @signed directly" in str(refused)
    assert ran == [] and current_credential() is None
    done = tool(invoice_id="inv-9", amount=500)
    assert ran == [("SESSION", "inv-9", 500)], done
    intent = current_credential()["credentialSubject"]["intent"]
    assert (intent["resource"], intent["amount"]) == ("invoices/inv-9", 500)


def _passes_on(f):
    """A decorator that takes ``*args`` and hands on what it gets."""

    @functools.wraps(f)
    def passing(*args, **kwargs):
        return f(*args, **kwargs)

    return passing


@pytest.mark.parametrize("make", ["@signed", "sign_tools", "openai", "google-adk"])
def test_a_method_signed_outside_a_decorator_that_takes_args_is_told_to_sign_the_method(make):
    """A method signed outside a decorator that takes ``*args`` gets its
    ``self`` (or ``cls``) by position, even when the caller names every
    argument. When what it signs comes from the arguments, the call is
    refused, by keyword or by position, and told only what helps: put the
    signing directly on the method. Signed that way, the same call runs and
    signs the path. With ``@signed`` and ``sign_tools``, a method that signs
    plain text runs; OpenAI's helper and Google ADK sign every call from its
    arguments. Before: it was told to call the method with each argument by
    name, which it already did, or could never do for ``self``."""
    me, ran = AgentIdentity(persist=False), []
    sign = _maker(make, me)

    def read(self, path):
        ran.append(path)
        return f"read {path}"

    def listing(cls, path):
        ran.append(path)
        return f"listed {path}"

    class Reports:
        outside = sign(_passes_on(read), resource="reports/{path}")
        listed = classmethod(sign(_passes_on(listing), resource="reports/{path}"))
        inside = _passes_on(sign(read, resource="reports/{path}"))
        fixed = sign(_passes_on(read), target="reports-api", resource="reports")

    for call in (
        lambda: Reports().outside(path="q3"),
        lambda: Reports().outside("q3"),
        lambda: Reports.listed(path="q3"),
        lambda: Reports.listed("q3"),
    ):
        refused = _outcome(call)
        assert isinstance(refused, SigningRefusedError), _said(refused)
        said = str(refused)
        assert "put the signing directly on the method, under the other decorators" in said, said
        assert "with each argument by name" not in said, said
    assert ran == []
    fixed = _outcome(lambda: Reports().fixed("q2"))
    if make in ("openai", "google-adk"):  # they sign every call from its arguments
        assert isinstance(fixed, SigningRefusedError), _said(fixed)
        assert "put the signing directly on the method" in str(fixed)
    else:
        assert fixed == "read q2" and ran == ["q2"], _said(fixed)
    ran.clear()
    assert Reports().inside(path="q3") == "read q3" and ran == ["q3"]
    if make == "@signed":
        intent = current_credential()["credentialSubject"]["intent"]
        assert intent["resource"] == "reports/q3"
    plain = sign(_passes_on(lambda path: path), resource="reports/{path}")
    assert "with each argument by name" in str(_outcome(lambda: plain("q3")))


class _KeepsWhatItGave:
    """A signer that gives back the very credential it made for an intent
    every time that intent comes again, as a buggy caching adapter might.
    The call on the thread named ``first`` waits inside ``sign`` until the
    other call has run."""

    def __init__(self, inner, keys):
        self.inner = inner
        self.keys = keys
        self.kept = {}
        self.lock = threading.Lock()
        self.other_done = threading.Event()

    def get_did(self):
        return self.keys.get_did()

    def get_public_key_multikey(self):
        return self.keys.get_public_key_multikey()

    def sign(self, intent, parent_credential=None, valid_seconds=None, **options):
        if threading.current_thread().name == "first":
            assert self.other_done.wait(10)
        key = json.dumps(intent, sort_keys=True)
        with self.lock:
            if key not in self.kept:
                self.kept[key] = self.inner.sign(
                    intent, parent_credential=parent_credential, valid_seconds=valid_seconds
                )
            return self.kept[key]


@pytest.mark.parametrize("inner", ["Signer", "AgentIdentity"])
def test_one_credential_never_runs_two_overlapping_calls(inner):
    """Two calls with the same intent overlap, and the signer hands the same
    credential to both. The one extra use a helper above an ``AgentIdentity`` gets
    is only for the very copy the inner check gave back, so one call runs
    and the other is refused as given before. A repeat after both is
    refused too."""
    me = AgentIdentity(persist=False)
    signer = _KeepsWhatItGave(me.signer if inner == "Signer" else me, me.signer)
    ran, refused = [], []

    @vouch.signed(action="charge", resource="invoices/{invoice_id}", amount="amount", signer=signer)
    def charge(invoice_id, amount, vouch_credential=None):
        ran.append((threading.current_thread().name, vouch_credential["id"]))
        return "ok"

    def call():
        try:
            charge("inv-1", 10)
        except SigningRefusedError as e:
            refused.append((threading.current_thread().name, str(e)))
        finally:
            if threading.current_thread().name == "second":
                signer.other_done.set()

    first = threading.Thread(target=call, name="first")
    second = threading.Thread(target=call, name="second")
    first.start()
    time.sleep(0.2)  # the first call has asked its signer and waits there
    second.start()
    second.join(10)
    first.join(10)
    assert [name for name, _ in ran] == ["second"], (ran, refused)
    assert [name for name, _ in refused] == ["first"], (ran, refused)
    assert "gave back a credential it gave before" in refused[0][1]
    with pytest.raises(SigningRefusedError, match="gave back a credential it gave before"):
        charge("inv-1", 10)


def test_an_adapter_around_an_agent_uses_its_credential_once_and_only_as_given():
    """The one extra use of a credential is for the very copy the inner
    check (``AgentIdentity.sign``) gave back: an adapter that hands that copy on
    signs once; one that hands on another copy of it is refused, and told
    to hand back the very object; a second use of the same copy is refused
    as given before."""
    me = AgentIdentity(persist=False)
    given = []

    class Adapter:
        def __init__(self, change):
            self.change = change

        def get_did(self):
            return me.did

        def sign(self, intent, parent_credential=None, valid_seconds=None, **options):
            made = me.sign(intent, parent_credential=parent_credential)
            given.append(made)
            return self.change(made)

    def read(path, vouch_credential=None):
        return vouch_credential["credentialSubject"]["intent"]["resource"]

    same = vouch.signed(action="read", resource="r/{path}", signer=Adapter(lambda c: c))(read)
    assert same("a") == "r/a"
    copied = json.loads
    other = vouch.signed(
        action="read", resource="r/{path}", signer=Adapter(lambda c: copied(json.dumps(c)))
    )(read)
    with pytest.raises(SigningRefusedError) as copy_given:
        other("b")
    assert _operator_grant.COPY_GIVEN in str(copy_given.value)
    assert "hand back the very object AgentIdentity.sign returned" in str(copy_given.value)
    again = vouch.signed(action="read", resource="r/{path}", signer=Adapter(lambda c: given[0]))(
        read
    )
    with pytest.raises(SigningRefusedError, match="gave back a credential it gave before"):
        again("a")


class _GivesWhatTheAuditKept:
    """A signer that signs as it should, except on the thread named
    ``first``: there it waits until the other call was signed, then gives
    back the credential ``on_signed`` put in the audit list."""

    def __init__(self, keys):
        self.keys = keys
        self.audit = []
        self.signed = threading.Event()

    def get_did(self):
        return self.keys.get_did()

    def get_public_key_multikey(self):
        return self.keys.get_public_key_multikey()

    def on_signed(self, credential):
        self.audit.append(credential)
        self.signed.set()

    def sign(self, intent, parent_credential=None, valid_seconds=None, **options):
        if threading.current_thread().name == "first":
            assert self.signed.wait(10)
            return self.audit[0]
        return self.keys.sign(
            intent, parent_credential=parent_credential, valid_seconds=valid_seconds
        )


@pytest.mark.parametrize("make", ["@signed", "sign_tools", "openai"])
def test_a_credential_a_helper_took_in_never_runs_a_second_call(make):
    """Two calls to one tool overlap. The second is signed as it should be,
    and its ``on_signed`` keeps the credential in an audit list. The signer
    of the first, still at work, gives back that very credential from the
    list. Only an AgentIdentity's own check lets the helper above it use a
    credential once more, so the first call is refused as given before.
    Before: both calls ran on one credential."""
    me = AgentIdentity(persist=False)
    signer, ran, refused = _GivesWhatTheAuditKept(me.signer), [], []

    def pay(invoice_id):
        ran.append((threading.current_thread().name, current_credential()["id"]))
        return "paid"

    def tool_of(sign):
        return sign(pay, resource="invoices/{invoice_id}", on_signed=signer.on_signed)

    tool = _signed_with(make, signer, tool_of)

    def call():
        try:
            tool(invoice_id="inv-1")
        except SigningRefusedError as e:
            refused.append((threading.current_thread().name, str(e)))

    first = threading.Thread(target=call, name="first")
    second = threading.Thread(target=call, name="second")
    first.start()
    time.sleep(0.2)  # the first call has asked its signer and waits there
    second.start()
    second.join(10)
    first.join(10)
    assert [name for name, _ in ran] == ["second"], (ran, refused)
    assert [name for name, _ in refused] == ["first"], (ran, refused)
    assert _operator_grant.GIVEN_BEFORE in refused[0][1]


def test_signed_over_a_partial_names_the_arguments_the_caller_passes():
    """A ``functools.partial`` (also one that shows the function's own
    signature through ``functools.update_wrapper``) is signed by the
    arguments the caller passes."""
    me = AgentIdentity(persist=False)

    def run(session, sql):
        return f"{session} ran {sql}"

    for fn in (
        functools.partial(run, "S1"),
        functools.update_wrapper(functools.partial(run, "S2"), run),
    ):
        assert autosign.call_arguments(fn, ("select 1",), {}) == {"sql": "select 1"}
        tool = vouch.signed(action="query", signer=me.signer, resource="db/{sql}")(fn)
        assert tool("select 1").endswith("ran select 1")
        assert current_credential()["credentialSubject"]["intent"]["resource"] == "db/select 1"


def test_signed_over_a_decorator_that_passes_its_arguments_on_names_them_as_the_function():
    """A decorator that takes ``*args, **kwargs`` and passes them on, as
    logging, tracing, retry, cache and validation decorators do: the
    arguments are named by the function inside, and a template on the
    outside signs what the function gets when they come by keyword. By
    position they are refused: nobody can see where ``*args`` puts them. A
    decorator that shows its real arguments in ``__signature__`` signs
    either way."""
    me = AgentIdentity(persist=False)

    def logged(f):
        @functools.wraps(f)
        def inner(*args, **kwargs):
            return f(*args, **kwargs)

        return inner

    ran = []
    assert autosign.call_arguments(logged(_payer(ran)), ("bob",), {}) == {"to": "bob"}
    assert autosign.call_arguments(logged(_payer(ran)), (), {"to": "bob"}) == {"to": "bob"}
    tool = vouch.signed(action="pay", signer=me.signer, resource="to/{to}")(logged(_payer(ran)))
    assert tool(to="bob") == "paid bob"
    assert current_credential()["credentialSubject"]["intent"]["resource"] == "to/bob"
    with pytest.raises(SigningRefusedError, match="must come by keyword"):
        tool("bob")
    assert ran == ["bob"] and current_credential() is None
    with pytest.raises(ValueError, match="is not one of the arguments"):
        vouch.signed(action="pay", signer=me.signer, resource="to/{who}")(logged(_payer(ran)))
    shown = logged(_payer(ran))
    shown.__signature__ = inspect.signature(_payer(ran))
    tool = vouch.signed(action="pay", signer=me.signer, resource="to/{to}")(shown)
    assert tool("ann") == "paid ann"
    assert current_credential()["credentialSubject"]["intent"]["resource"] == "to/ann"


def _logged(f):
    """A decorator that passes every argument on, as logging, retry and cache
    decorators do."""

    @functools.wraps(f)
    def inner(*args, **kwargs):
        return f(*args, **kwargs)

    return inner


def _charge(invoice_id, amount=1):
    return current_credential()["credentialSubject"]["intent"]


def _maker(make, me):
    """How ``make`` signs one function, giving back what to call."""
    if make == "@signed":
        return lambda f, **o: vouch.signed(f, signer=me.signer, **o)
    if make == "sign_tools":
        return lambda f, **o: vouch.sign_tools([f], signer=me.signer, **o)[0]
    if make == "openai":
        from vouch.integrations.openai import signed_tool

        return lambda f, **o: signed_tool(f, signer=me.signer, **o)
    if make == "llama-index":
        pytest.importorskip("llama_index.core")
        from llama_index.core.tools import FunctionTool

        from vouch.integrations.llama_index import sign_tools as llama

        def sign(f, **o):
            [tool] = llama([FunctionTool.from_defaults(fn=f)], signer=me.signer, **o)
            return tool.real_fn

        return sign
    from vouch.integrations.adk import VouchIntegrator

    return lambda f, **o: VouchIntegrator(signer=me.signer, **o).sign_tools([f])[0]


@pytest.mark.parametrize("make", ["@signed", "sign_tools", "openai", "llama-index", "google-adk"])
def test_one_call_signs_the_same_resource_by_position_or_by_keyword(make):
    """``charge("inv-1")`` and ``charge(invoice_id="inv-1")`` sign the same
    when the signing sits on the function itself, also inside a decorator
    that takes ``*args``. Signed on the outside of such a decorator, the
    call by keyword signs what the function gets, and the call by position
    is refused with what to do, since nobody can see where ``*args`` puts
    it. Before this branch the call by position signed the action's name."""
    me = AgentIdentity(persist=False)
    sign = _maker(make, me)
    outside = sign(_logged(_charge))
    refused = _outcome(lambda: outside("inv-1"))
    assert "was not run" in _said(refused) and "must come by keyword" in _said(refused)
    tools = [sign(_charge)]
    if make in ("@signed", "sign_tools"):
        tools.append(_logged(sign(_charge)))
    for tool in tools:
        by_position, by_name = tool("inv-1"), tool(invoice_id="inv-1")
        if make == "openai":
            assert by_position["arguments"] == by_name["arguments"] == {"invoice_id": "inv-1"}
        else:
            assert by_position["resource"] == by_name["resource"]
            assert "inv-1" in by_position["resource"]
    assert "inv-1" in json.dumps(outside(invoice_id="inv-1"))


def _charge_by_position(invoice_id, /):
    return current_credential()["credentialSubject"]["intent"]


@pytest.mark.parametrize("make", ["@signed", "sign_tools", "openai", "google-adk"])
def test_an_argument_that_comes_only_by_position_signs_its_value(make):
    """``def charge(invoice_id, /)`` signs inv-2 for ``charge("inv-2")``
    with the signing directly on the function. Under a decorator that takes
    ``*args``, the call passes it by position into ``*args``, where it
    cannot be named, so it is refused, with a grant or without: it cannot
    come by keyword either."""
    me, boss = AgentIdentity(persist=False), AgentIdentity(persist=False)
    sign = _maker(make, me)
    refused = _outcome(lambda: sign(_logged(_charge_by_position))("inv-2"))
    assert "was not run" in _said(refused) and "must come by keyword" in _said(refused)
    intent = sign(_charge_by_position)("inv-2")
    if make == "openai":
        assert intent["arguments"] == {"invoice_id": "inv-2"}
    else:
        assert "inv-2" in intent["resource"]
    if make in ("@signed", "sign_tools"):
        assert sign(_charge_by_position)("inv-2")["resource"] == "inv-2"
        assert _logged(sign(_charge_by_position))("inv-2")["resource"] == "inv-2"
        grant = vouch.delegate(
            action="_charge_by_position",
            target="agent:tool-call",
            resource="inv-2",
            to=me.did,
            signer=boss.signer,
            valid_seconds=600,
        )
        with pytest.raises(SigningRefusedError, match="must come by keyword"):
            sign(_logged(_charge_by_position), parent_credential=grant)("inv-2")
        assert sign(_charge_by_position, parent_credential=grant)("inv-2")["resource"] == "inv-2"


def _retry_like(f):
    """A retry decorator, written the way tenacity writes one."""

    @functools.wraps(f)
    def wrapped_f(*args, **kw):
        for _ in range(3):
            try:
                return f(*args, **kw)
            except ConnectionError:
                continue
        raise ConnectionError("gave up")

    wrapped_f.statistics = {}  # tenacity hangs its state on the function
    return wrapped_f


def _traced(f):
    """A tracing decorator with a keyword argument of its own, as LangSmith's
    ``traceable`` has."""

    @functools.wraps(f)
    def wrapper(*args, trace_extra=None, **kwargs):
        return f(*args, **kwargs)

    return wrapper


#: Decorators people put on agent tools, which pass every argument on.
EVERYDAY = ["lru_cache", "validate_call", "tenacity", "retry", "tracer", "tracer with a keyword"]


def _everyday(kind):
    if kind == "lru_cache":
        return functools.lru_cache(maxsize=None)
    if kind == "validate_call":
        return pytest.importorskip("pydantic").validate_call
    if kind == "tenacity":
        tenacity = pytest.importorskip("tenacity")
        return tenacity.retry(stop=tenacity.stop_after_attempt(2))
    return {"retry": _retry_like, "tracer": _logged, "tracer with a keyword": _traced}[kind]


def _signs_through(make, me, monkeypatch):
    if make != "langchain-autosign":
        return _maker(make, me)
    pytest.importorskip("langchain_core")
    import langchain_core.tools

    import vouch.integrations.langchain as vl

    _keep_decorator(monkeypatch, langchain_core.tools, "tool")
    vl.autosign(signer=me.signer)

    def sign(f):
        tool = langchain_core.tools.tool(f)
        return lambda *a, **k: tool.invoke(k or {"invoice_id": a[0]})

    return sign


def _invoice_signed(make, intent):
    if make == "openai":
        return intent["arguments"]["invoice_id"]
    if make == "google-adk":
        return json.loads(intent["resource"])["invoice_id"]
    return intent["resource"]


@pytest.mark.parametrize(
    "make", ["@signed", "sign_tools", "langchain-autosign", "openai", "google-adk"]
)
@pytest.mark.parametrize("kind", EVERYDAY)
def test_a_tool_under_an_everyday_decorator_signs_the_value_the_function_gets(
    kind, make, monkeypatch
):
    """``lru_cache``, pydantic's ``validate_call``, tenacity's ``retry`` and
    tracing decorators pass every argument on. A tool made from a function
    under one is made, and signs the invoice the function gets when it
    comes by keyword, through every helper. The case of review 15: making
    these tools failed, so an app with one no longer started. By position,
    only ``lru_cache``, which hands on exactly what it gets, signs; through
    the others the call is refused and says to pass it by name: nobody can
    see where ``*args`` puts it."""
    me, seen = AgentIdentity(persist=False), []

    def lookup(invoice_id: str) -> str:
        """Look up an invoice."""
        seen.append(current_credential()["credentialSubject"]["intent"])
        return f"invoice {invoice_id}"

    tool = _signs_through(make, me, monkeypatch)(_everyday(kind)(lookup))
    assert tool(invoice_id="inv-2") == "invoice inv-2"
    by_position = _outcome(lambda: tool("inv-1"))
    if kind == "lru_cache" or make == "langchain-autosign":  # LangChain passes it by name
        assert by_position == "invoice inv-1", _said(by_position)
        assert [_invoice_signed(make, intent) for intent in seen] == ["inv-2", "inv-1"]
    else:
        assert "must come by keyword" in _said(by_position), _said(by_position)
        assert [_invoice_signed(make, intent) for intent in seen] == ["inv-2"]


@pytest.mark.parametrize("kind", EVERYDAY)
def test_under_a_grant_a_call_through_an_everyday_decorator_passes_its_arguments_by_name(kind):
    """Under a grant, a call through a decorator that takes ``*args`` signs
    when its arguments come by name, and is refused, with what to do, when
    they come by position. ``lru_cache``, which hands on exactly what it
    gets, signs both ways."""
    me, boss, seen = AgentIdentity(persist=False), AgentIdentity(persist=False), []
    grant = vouch.delegate(
        action="lookup",
        target="agent:tool-call",
        resource="invoices",
        to=me.did,
        signer=boss.signer,
        valid_seconds=600,
    )

    def lookup(invoice_id: str) -> str:
        """Look up an invoice."""
        seen.append(current_credential()["credentialSubject"]["intent"]["resource"])
        return f"invoice {invoice_id}"

    for sign in (vouch.signed, lambda f, **o: vouch.sign_tools([f], **o)[0]):
        tool = sign(
            _everyday(kind)(lookup),
            signer=me.signer,
            parent_credential=grant,
            resource="invoices/{invoice_id}",
        )
        assert tool(invoice_id="inv-1") == "invoice inv-1"
        if kind == "lru_cache":
            assert tool("inv-2") == "invoice inv-2"
        else:
            with pytest.raises(SigningRefusedError, match="must come by keyword"):
                tool("inv-2")
    by_position = ["invoices/inv-2"] if kind == "lru_cache" else []
    assert seen == ["invoices/inv-1", *by_position] * 2


def test_a_function_whose_arguments_python_cannot_read_fails_when_signed_from_them():
    """No signature at all (a callable Python cannot read): what is signed
    cannot come from its arguments, so making it sign fails at once and
    says what to do. With resource= and target= as text, it signs."""
    me = AgentIdentity(persist=False)

    class Opaque:
        __name__ = "opaque"

        def __call__(self, *args, **kwargs):
            return "ran"

        @property
        def __signature__(self):
            raise ValueError("no signature")

    with pytest.raises(ValueError, match="Python cannot read the arguments opaque takes"):
        vouch.signed(Opaque(), signer=me.signer)
    tool = vouch.signed(Opaque(), signer=me.signer, resource="r", target="t")
    assert tool("x") == "ran"


def test_a_decorator_that_names_its_arguments_signs_alike_by_position_or_keyword():
    """A decorator whose own arguments have names binds a positional call
    to them, so both ways of calling sign the same, and nothing fails."""
    me = AgentIdentity(persist=False)

    def named(f):
        @functools.wraps(f)
        def inner(invoice_id, amount=1):
            return f(invoice_id, amount)

        return inner

    tool = vouch.signed(named(_charge), signer=me.signer)
    assert tool("inv-1")["resource"] == tool(invoice_id="inv-1")["resource"] == "inv-1"


def test_a_credential_is_injected_only_where_the_decorator_passes_it_on():
    """A decorator that takes only some arguments cannot pass
    ``vouch_credential`` on, so it is not passed: the call fits and runs.
    Before: it was signed, then failed with TypeError, and its credential
    stayed current. A decorator that passes ``**kwargs`` on still hands it
    over, and a forged one passed by position is replaced."""
    me = AgentIdentity(persist=False)

    def one_arg(f):
        @functools.wraps(f)
        def w(x):
            return f(x)

        return w

    def inj(x, vouch_credential=None):
        return vouch_credential

    assert vouch.signed(one_arg(inj), signer=me.signer, resource="r", target="t")("a") is None
    passed_on = vouch.signed(_logged(inj), signer=me.signer, resource="r", target="t")
    assert passed_on("a") is current_credential() is not None
    assert passed_on("a", {"forged": True}) is current_credential()


def test_google_adk_signs_as_vouch_did(monkeypatch):
    """With VOUCH_KEY and VOUCH_DID set, the ADK integrator signs as
    VOUCH_DID, as every other helper does. Before: it signed as the did:key
    of the key."""
    from vouch.integrations.adk import VouchIntegrator

    identity = generate_identity(domain="agent.example")
    monkeypatch.setenv("VOUCH_KEY", identity.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", identity.did)
    [tool] = VouchIntegrator().sign_tools([_payer([])])
    assert tool(to="b") == "paid b"
    assert current_credential()["issuer"] == identity.did


def test_google_adk_signs_with_the_identity_switched_since_it_was_made(monkeypatch, tmp_path):
    """An integrator made with no key of its own signs as the process's
    identity, looked up on each call: after VOUCH_KEY moves to another key
    file and the identity is looked for again, it signs as the new one, as
    ``@signed`` does. Before: it kept the key it read when it was made."""
    from vouch.integrations.adk import VouchIntegrator
    from vouch.keys import keyfile

    paths = {}
    for name in ("a", "b"):
        identity = generate_identity(domain=f"{name}.example")
        paths[name] = str(tmp_path / f"{name}.json")
        keyfile.save(paths[name], keyfile.from_key_pair(identity))
    monkeypatch.delenv("VOUCH_DID", raising=False)
    monkeypatch.setenv("VOUCH_KEY", paths["a"])
    autosign.reset_default_signer()
    [tool] = VouchIntegrator().sign_tools([_payer([])])
    assert tool(to="b") == "paid b" and current_credential()["issuer"] == "did:web:a.example"
    monkeypatch.setenv("VOUCH_KEY", paths["b"])
    autosign.reset_default_signer()
    assert tool(to="c") == "paid c" and current_credential()["issuer"] == "did:web:b.example"


# =============================================================================
# The admin account can let calls that cannot be signed run unsigned
# =============================================================================


_ADMIN_FILE = pytest.mark.skipif(os.name != "posix", reason="the admin file is POSIX")


def _admin_file(root, content: str = "run\n") -> str:
    """The admin-only file that lets this user's calls run unsigned, under
    ``root`` in place of /etc/vouch, as the line ``vouch unsigned run``
    prints makes it: folders 0755, the file 0644."""
    from vouch import _person

    folder = os.path.join(str(root), _person.UNSIGNED_FOLDER)
    os.makedirs(folder, exist_ok=True)
    for made in (str(root), folder):
        os.chmod(made, 0o755)
    path = os.path.join(folder, _person.USER_NAME)
    with open(path, "w") as f:
        f.write(content)
    os.chmod(path, 0o644)
    return path


def _first_namespace(
    folder,
    uid: Optional[int] = None,
    uid_map: Optional[str] = "0 0 4294967295\n",
    user_ns: bool = True,
    pid: Optional[int] = None,
) -> str:
    """A folder that stands in for ``/proc/self``, with ``uid_map``,
    ``status`` and ``ns/user``: by default that of this test's program,
    running as its own user in the computer's own user namespace.
    ``uid_map=None`` or ``user_ns=False`` leaves that one out."""
    folder.mkdir(parents=True, exist_ok=True)
    real = os.getuid() if uid is None else uid
    if uid_map is not None:
        (folder / "uid_map").write_text(uid_map)
    if user_ns:
        (folder / "ns").mkdir(exist_ok=True)
        os.symlink("user:[4026531837]", folder / "ns" / "user")
    (folder / "status").write_text(
        f"Name:\tpython\nPid:\t{os.getpid() if pid is None else pid}\n"
        f"Uid:\t{real}\t{real}\t{real}\t{real}\n"
    )
    return str(folder)


def _taken_as_proc(monkeypatch, path):
    """Let the /proc check take the filesystem ``path`` is on as the
    kernel's /proc, so files there stand in for /proc's own."""
    from vouch import _person

    if _person._LINUX:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            monkeypatch.setattr(_person, "PROC_SUPER_MAGIC", _person._fs_type(fd))
        finally:
            os.close(fd)


@pytest.fixture
def admin_folder(monkeypatch, tmp_path):
    """This test's stand-in for /etc/vouch, not made yet, with the test's own
    user as the admin account, in the computer's own user namespace."""
    from vouch import _person

    if os.name != "posix" or _person.USER_NAME is None:
        pytest.skip("the admin file is POSIX")
    root = tmp_path / "etc-vouch"
    monkeypatch.setattr(_person, "ADMIN_FOLDER", str(root))
    monkeypatch.setattr(_person, "ADMIN_UID", os.getuid())
    proc_self = _first_namespace(tmp_path / "proc")
    monkeypatch.setattr(_person, "PROC_SELF", proc_self)
    _taken_as_proc(monkeypatch, proc_self)
    return root


@pytest.fixture
def let_run(admin_folder):
    """The admin account let this user's calls that cannot be signed run
    unsigned."""
    return _admin_file(admin_folder)


class _Raises(Signer):
    """A signer whose every call fails, with the text ``said`` makes."""

    error: type = RuntimeError
    calls = 0

    def sign(self, *args, **kwargs):
        self.calls += 1
        raise self.error(f"token busy (request {self.calls})")

    sign_post_quantum = sign


def _raises(error):
    kp = generate_identity()
    signer = _Raises(private_key=kp.private_key_jwk, did=kp.did)
    signer.error = error
    return signer


def _reader(ran):
    def read(path: str, limit=None, vouch_credential=None) -> str:
        ran.append((path, vouch_credential))
        return f"read {path}"

    return read


def _spender(ran):
    def spend(amount: float, vouch_credential=None) -> str:
        ran.append((amount, vouch_credential))
        return f"spent {amount}"

    return spend


def _nested(levels):
    value = 1
    for _ in range(levels):
        value = [value]
    return value


class _OwnInt(int):
    """A whole number that says it is another one when asked for its int."""

    def __int__(self):
        return 5


class _TwoWayDict(dict):
    """A dict whose keys and values disagree with its items."""

    def __iter__(self):
        return iter(["z"])

    def __getitem__(self, key):
        return 1


_EVERY_HELPER = ("@signed", "sign_tools", "openai", "google-adk")

# Each case: its name, what the tool signs (a path in a template, an amount,
# or a resource it takes from the path), the arguments that are refused, and
# the helpers that sign them. OpenAI's helper also signs every argument.
_REFUSED_FOR_ARGUMENTS = [
    ("..", "template", {"path": "../../etc/passwd"}, _EVERY_HELPER),
    ("absolute path", "template", {"path": "/etc/shadow"}, _EVERY_HELPER),
    ("negative amount", "amount", {"amount": -5}, _EVERY_HELPER),
    ("NaN amount", "amount", {"amount": float("nan")}, _EVERY_HELPER),
    ("infinite amount", "amount", {"amount": float("inf")}, _EVERY_HELPER),
    ("lone surrogate in a path", "template", {"path": "q\ud800x"}, _EVERY_HELPER),
    ("lone surrogate as the resource", "taken", {"path": "\ud800"}, ("@signed", "sign_tools")),
    ("empty resource", "taken", {"path": ""}, ("@signed", "sign_tools")),
    ("NaN argument", "template", {"path": "q3", "limit": float("nan")}, ("openai",)),
    ("argument past 64 bits", "template", {"path": "q3", "limit": 2**64}, ("openai",)),
    ("argument nested too deep", "template", {"path": "q3", "limit": _nested(130)}, ("openai",)),
    ("amount with its own int", "amount", {"amount": _OwnInt(3)}, _EVERY_HELPER),
    ("argument read two ways", "template", {"path": "q3", "limit": _TwoWayDict(a=2)}, ("openai",)),
]


@pytest.mark.parametrize(
    "make, signs, refused_with",
    [
        pytest.param(make, signs, arguments, id=f"{name}-{make}")
        for name, signs, arguments, makes in _REFUSED_FOR_ARGUMENTS
        for make in makes
    ],
)
def test_the_admin_file_never_runs_a_call_refused_for_its_own_arguments(
    let_run, caplog, make, signs, refused_with
):
    """The admin file lets a call run unsigned only when no identity or no
    working signer can sign it. A call refused for its own arguments raises
    ``SigningRefusedError`` and never runs, with an identity at hand or with
    none: a path with a '..' part or an absolute one, an amount below zero,
    NaN or infinite, and anything the signer itself would refuse in what the
    call signs (text that is not valid Unicode, an empty resource, NaN, a
    whole number past 64 bits, nesting deeper than the core reads, a value
    the signer reads otherwise than JSON writes it). Before: those last
    ones reached the signer, or the check of what it gave back, which
    failed, so the admin file ran them unsigned."""
    from vouch import _person

    me, ran = AgentIdentity(persist=False), []

    def tool_of(sign):
        if signs == "template":
            return sign(_reader(ran), resource="reports/{path}")
        if signs == "taken":
            return sign(_reader(ran))
        return sign(_spender(ran), amount="amount")

    assert _person.unsigned_calls() == _person.RUN
    for signer in (me.signer, None, _raises(RuntimeError)):  # None: no identity is saved
        tool = _signed_with(make, signer, tool_of)
        refused = _outcome(functools.partial(tool, **refused_with))
        assert isinstance(refused, SigningRefusedError), _said(refused)
        assert "was not run" in str(refused) and ran == [], _said(refused)
    assert "runs unsigned" not in caplog.text
    good, said = ({"amount": 5}, "spent 5") if signs == "amount" else ({"path": "q3"}, "read q3")
    for signer in (None, _raises(RuntimeError)):  # still runs unsigned, as the admin let it
        assert _signed_with(make, signer, tool_of)(**good) == said
    first = next(iter(good.values()))
    assert ran == [(first, None), (first, None)] and "runs unsigned" in caplog.text


def test_the_signer_refuses_what_a_call_is_refused_for_and_signs_the_rest():
    """The check a call's intent passes before any signer is asked refuses
    what the signer itself refuses, and nothing it signs: the deepest
    nesting the signer takes passes, one level more is refused by both."""
    from vouch.autosign import SIGNABLE_DEPTH, check_signable, intent_of

    signer = AgentIdentity(persist=False).signer
    deepest = intent_of("read", "api", "r", extra={"arguments": _nested(SIGNABLE_DEPTH - 1)})
    check_signable(deepest)
    signer.sign(dict(deepest))
    for refused in (
        intent_of("read", "api", "r", extra={"arguments": _nested(SIGNABLE_DEPTH)}),
        intent_of("read", "api", "r", extra={"limit": 2**64}),
        intent_of("read", "api", "r\ud800"),
        intent_of("read", "api", "r", extra={"limit": float("nan")}),
        intent_of("read", "api", "r", extra={"limit": {1}}),
        intent_of("read", "api", "r", extra={"limit": {1: 2}}),
        intent_of("read", "api", ""),
        intent_of("read", "", "r"),
        intent_of("read", [], "r"),
        intent_of("", "api", "r"),
    ):
        with pytest.raises(ValueError):
            check_signable(refused)
        with pytest.raises((ValueError, TypeError)):
            signer.sign(dict(refused))


@pytest.mark.parametrize(
    "value",
    [
        _OwnInt(3),
        _TwoWayDict(a=2),
        range(3),
        collections.deque([1, 2]),
        types.MappingProxyType({"a": 1}),
    ],
    ids=["int with its own int", "dict read two ways", "range", "deque", "mapping proxy"],
)
def test_a_value_that_reads_two_ways_is_refused_and_signed_only_as_the_signer_reads_it(value):
    """A value the signer reads otherwise than JSON writes it is refused by
    the check a helper's call passes, so no helper signs it. Signed
    directly, the signer gets the one copy the credential is checked
    against, so the credential holds exactly that. Before: the check let
    these through, and the credential was refused as one for another call."""
    from vouch import _corecall
    from vouch.autosign import check_signable, intent_of

    with pytest.raises(ValueError, match="is not plain JSON"):
        check_signable(intent_of("read", "api", "r", extra={"limit": value}))
    me = AgentIdentity(persist=False)
    made = vouch.sign_intent("read", target="api", resource="r", extra={"limit": value}, signer=me)
    assert made["credentialSubject"]["intent"]["limit"] == json.loads(_corecall.json_text(value))


def _signed_with(make, signer, tool_of):
    """``tool_of``'s tool, signed by ``signer`` through the helper ``make``."""
    if make == "@signed":
        return tool_of(lambda f, **o: vouch.signed(f, signer=signer, **o))
    if make == "sign_tools":
        return tool_of(lambda f, **o: vouch.sign_tools([f], signer=signer, **o)[0])
    if make == "openai":
        from vouch.integrations.openai import signed_tool

        return tool_of(lambda f, **o: signed_tool(f, signer=signer, **o))
    from vouch.integrations.adk import VouchIntegrator

    return tool_of(lambda f, **o: VouchIntegrator(signer=signer, **o).sign_tools([f])[0])


def test_one_warning_for_each_kind_of_reason_however_its_text_changes(let_run, caplog, monkeypatch):
    """A signer whose errors differ on every call (a request id, say) is one
    kind of reason: one warning, however many calls. Once the most kinds are
    kept, a new kind still gets a line, at most once a minute. Before: one
    warning for each call, then none at all, for any reason, after 100."""
    from vouch import _person

    ran = []
    busy = vouch.signed(_payer(ran), signer=_raises(RuntimeError))
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        for n in range(150):
            busy(f"p{n}")
    assert len(ran) == 150
    said = [r.getMessage() for r in caplog.records if "runs unsigned" in r.getMessage()]
    assert len(said) == 1 and "token busy (request 1)" in said[0], said
    caplog.clear()
    monkeypatch.setattr(_person, "_MOST_WARNED", len(_person._WARNED))
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        for error in (KeyError, TypeError, KeyError):
            vouch.signed(_payer(ran), signer=_raises(error))("q")
        more = [r.getMessage() for r in caplog.records if "more reasons" in r.getMessage()]
        assert len(more) == 1, more  # KeyError, said; TypeError, within the minute
        monkeypatch.setattr(_person, "_MORE_SAID", time.monotonic() - 61)
        vouch.signed(_payer(ran), signer=_raises(LookupError))("q")
    more = [r.getMessage() for r in caplog.records if "more reasons" in r.getMessage()]
    assert len(more) == 2, more


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_signer_given_in_code_that_holds_no_key_is_told_so(framework, keystore):
    """``signer=`` an object that holds no signer: the refusal says so, even
    with an identity saved, and never asks for ``vouch init``. Before: it
    said "no identity is saved: run `vouch init`"."""
    from types import SimpleNamespace

    _init(keystore)
    ran = []
    holder = SimpleNamespace(signer=None)
    words = "the signer it was given holds no key"
    call = _outcome(lambda: _through(framework, _body(framework, ran), signer=holder))
    said = _said(call) if isinstance(call, Exception) else _said(_outcome(lambda: call(to="bob")))
    assert ran == [] and words in said and "vouch init" not in said, said


def test_a_signer_that_holds_no_key_runs_unsigned_only_when_the_admin_allowed_it(let_run):
    from types import SimpleNamespace

    ran = []
    assert vouch.signed(_payer(ran), signer=SimpleNamespace(signer=None))("bob") == "paid bob"
    grant = AgentIdentity(persist=False).delegate(
        action="pay", target="b", resource="r", to=AgentIdentity(persist=False).did
    )
    held = vouch.signed(_payer(ran), signer=SimpleNamespace(signer=None), parent_credential=grant)
    _assert_refused(lambda: held("ann"), ran[1:], "the signer it was given holds no key")


@pytest.mark.skipif(not hasattr(os, "tcgetpgrp"), reason="POSIX terminals")
def test_nobody_is_asked_without_input_at_file_0_or_in_a_container(
    a_person_is_here, monkeypatch, tmp_path
):
    """A person is asked only when file 0, the program's own standard input,
    is a terminal too, and the program is not in a container: ``docker run
    -t`` with no ``-i`` gives a terminal nobody types at. Before: it waited
    60 seconds for an answer on every start."""
    import termios

    from vouch import _person

    class _Terminal:
        def __init__(self, fd):
            self.fd = fd

        def fileno(self):
            return self.fd

        def isatty(self):
            return True

    terminals = {0: True, 2: True}
    monkeypatch.setattr(sys, "stdin", _Terminal(0))
    monkeypatch.setattr(sys, "stderr", _Terminal(2))
    monkeypatch.setattr(os, "isatty", lambda fd: terminals.get(fd, False))
    monkeypatch.setattr(os, "tcgetpgrp", lambda fd: 7)
    monkeypatch.setattr(os, "getpgrp", lambda: 7)
    monkeypatch.setattr(termios, "tcgetattr", lambda fd: [0, 0, 0, termios.ICANON, 0, 0, []])
    marker = tmp_path / ".dockerenv"
    monkeypatch.setattr(_person, "CONTAINER_FILES", (str(marker),))
    for name in _person.CONTAINER_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    assert a_person_is_here()  # the control: a person at a terminal
    terminals[0] = False
    assert not a_person_is_here()
    terminals[0] = True
    monkeypatch.setattr(sys, "stdin", _Terminal(5))  # another file put in its place
    assert not a_person_is_here()
    monkeypatch.setattr(sys, "stdin", _Terminal(0))
    monkeypatch.setenv("container", "podman")
    assert not a_person_is_here()
    monkeypatch.delenv("container")
    marker.write_text("")
    assert not a_person_is_here()


def test_the_admin_can_let_a_call_that_cannot_be_signed_run_unsigned(let_run, caplog):
    """With no identity, the body runs with no credential, ``on_signed`` is not
    called, and one warning is logged for the cause, however many calls."""
    ran, audited = [], []

    @vouch.signed(on_signed=audited.append)
    def pay(to: str, vouch_credential=None) -> str:
        ran.append((to, vouch_credential))
        return f"paid {to}"

    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        assert pay("bob") == "paid bob" and pay("ann") == "paid ann"
    assert ran == [("bob", None), ("ann", None)] and audited == []
    assert current_credential() is None
    said = [r.getMessage() for r in caplog.records if "runs unsigned" in r.getMessage()]
    assert len(said) == 1 and "The admin account let" in said[0], said
    assert "there is no identity to sign it" in said[0]


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_every_helper_runs_a_call_it_cannot_sign_once_the_admin_allowed_it(
    framework, broken, let_run
):
    """Every state a call cannot be signed in, through every helper: the tool
    runs, as ``@signed`` does."""
    signer, _, state = broken
    if framework == "google-adk" and state == "broken VOUCH_KEY":
        pytest.skip("the integrator cannot be made with a broken VOUCH_KEY")
    ran = []
    options = {} if signer is None else {"signer": signer}
    said = _said(_outcome(lambda: _through(framework, _body(framework, ran), **options)(to="bob")))
    assert ran == ["bob"], said
    assert current_credential() is None


@pytest.mark.parametrize("grant", ["parent", "VOUCH_GRANT"])
@pytest.mark.parametrize("framework", ["core", "openai", "llama-index", "langgraph", "google-adk"])
def test_a_call_under_a_grant_is_refused_whatever_the_setting(
    framework, grant, let_run, monkeypatch, tmp_path
):
    """A grant always needs a signature: under ``parent_credential=`` or ``VOUCH_GRANT``
    a call that cannot be signed is refused, though the admin account let
    other calls run unsigned."""
    ran = []
    options = {}
    if grant == "parent":
        if framework == "langgraph":
            pytest.skip("a LangGraph node is signed under no grant")
        options["parent_credential"] = AgentIdentity(persist=False).delegate(
            action="pay", target="b", resource="r", to=AgentIdentity(persist=False).did
        )
    else:
        _grant_named(monkeypatch, tmp_path)
    outcome = _outcome(lambda: _through(framework, _body(framework, ran), **options)(to="bob"))
    assert ran == [] and "was not run" in _said(outcome), _said(outcome)


def _refused_with(caplog, problem: Optional[str]) -> None:
    """A call that cannot be signed is refused (reading the file never
    hangs), and a warning says why the file is not used, once, or none is
    given when ``problem`` is None."""
    from vouch import _person

    ran, done = [], []
    worker = threading.Thread(
        target=lambda: done.append(_outcome(lambda: vouch.signed(_payer(ran))("bob"))),
        daemon=True,
    )
    with caplog.at_level(logging.WARNING, logger="vouch.autosign"):
        worker.start()
        worker.join(10)
        assert not worker.is_alive(), "reading the admin file hung"
        assert _person.unsigned_calls() == "refuse"
    assert ran == [] and "was not run" in _said(done[0]), _said(done[0])
    warned = [
        r.getMessage() for r in caplog.records if "so calls that cannot be signed" in r.getMessage()
    ]
    if problem is None:
        assert warned == [], warned
    else:
        assert len(warned) == 1 and problem in warned[0], warned


@pytest.mark.parametrize(
    "content, problem",
    [
        ("", "does not hold the one word run"),
        ("yes\n", "does not hold the one word run"),
        ("run run\n", "does not hold the one word run"),
        ("runs", "does not hold the one word run"),
        ("RUN\n", "does not hold the one word run"),
        ("run" + " " * 62 + "x", "does not hold the one word run"),
        ("  run \n\n", None),
    ],
    ids=[
        "empty",
        "another word",
        "two words",
        "runs",
        "capitals",
        "more after",
        "spaces around run",
    ],
)
def test_the_admin_file_must_hold_the_one_word_run(admin_folder, caplog, content, problem):
    """Only the word run, with nothing but spaces and line ends around it,
    lets calls run unsigned. Anything else refuses, with a warning."""
    from vouch import _person

    _admin_file(admin_folder, content)
    if problem is None:
        assert _person.unsigned_calls() == "run"
    else:
        _refused_with(caplog, problem)


def test_a_missing_admin_file_refuses_with_no_warning(admin_folder, caplog):
    _refused_with(caplog, None)
    (admin_folder / "unsigned-calls").mkdir(parents=True)
    _refused_with(caplog, None)


@pytest.mark.parametrize(
    "where, mode",
    [
        ("file", 0o664),
        ("file", 0o646),
        ("unsigned-calls", 0o775),
        ("unsigned-calls", 0o757),
        ("top", 0o775),
        ("top", 0o757),
    ],
    ids=[
        "group can change the file",
        "others can change the file",
        "group can change unsigned-calls",
        "others can change unsigned-calls",
        "group can change /etc/vouch",
        "others can change /etc/vouch",
    ],
)
def test_an_admin_file_others_can_change_is_not_used(admin_folder, caplog, where, mode):
    path = _admin_file(admin_folder)
    target = {"file": path, "unsigned-calls": os.path.dirname(path), "top": str(admin_folder)}
    os.chmod(target[where], mode)
    _refused_with(caplog, f"its mode is {mode:o}")


def _owned_by_another_user(monkeypatch, path: str) -> None:
    """``path`` reads as owned by another user than the admin account (the
    test cannot give a file away)."""
    real_lstat, real_fstat = os.lstat, os.fstat
    other = os.getuid() + 1

    def changed(seen):
        values = list(seen)
        values[4] = other  # st_uid
        return os.stat_result(values)

    def lstat(at, *args, **kwargs):
        seen = real_lstat(at, *args, **kwargs)
        return changed(seen) if os.fspath(at) == path else seen

    def fstat(fd):
        seen = real_fstat(fd)
        return changed(seen) if os.path.samestat(seen, real_lstat(path)) else seen

    monkeypatch.setattr(os, "lstat", lstat)
    monkeypatch.setattr(os, "fstat", fstat)


@pytest.mark.parametrize("where", ["file", "unsigned-calls", "top"])
def test_an_admin_file_the_admin_account_does_not_own_is_not_used(
    admin_folder, caplog, monkeypatch, where
):
    """The file, or either folder, owned by this user rather than the admin
    account (as when a program running as the user made it): refused."""
    path = _admin_file(admin_folder)
    target = {"file": path, "unsigned-calls": os.path.dirname(path), "top": str(admin_folder)}
    _owned_by_another_user(monkeypatch, target[where])
    _refused_with(caplog, "the admin account does not own it")


def test_an_admin_file_of_this_users_own_is_not_used(admin_folder, caplog, monkeypatch):
    """Files and folders the user owns, where the admin account is another
    one: refused, as a file planted by code running as the user would be."""
    from vouch import _person

    _admin_file(admin_folder)
    monkeypatch.setattr(_person, "ADMIN_UID", os.getuid() + 1)
    _refused_with(caplog, "the admin account does not own it")


@pytest.mark.parametrize(
    "kind", ["link at the file", "link at unsigned-calls", "link at /etc/vouch", "fifo", "folder"]
)
def test_an_admin_file_that_is_not_a_plain_file_in_plain_folders_is_not_used(
    admin_folder, caplog, tmp_path, kind
):
    """A link at the file or at either folder (to a file that says run), a
    named pipe (nothing hangs), or a folder in its place: refused."""
    from vouch import _person

    real = _admin_file(tmp_path / "elsewhere")
    path = _person.unsigned_calls_path()
    if kind == "link at /etc/vouch":
        os.symlink(tmp_path / "elsewhere", admin_folder)
        problem = "is a link"
    else:
        os.makedirs(os.path.dirname(path))
        for made in (str(admin_folder), os.path.dirname(path)):
            os.chmod(made, 0o755)
        if kind == "link at the file":
            os.symlink(real, path)
            problem = "it is a link"
        elif kind == "link at unsigned-calls":
            os.rmdir(os.path.dirname(path))
            os.symlink(os.path.dirname(real), os.path.dirname(path))
            problem = "is a link"
        elif kind == "fifo":
            os.mkfifo(path, 0o644)
            problem = "it is not a plain file"
        else:
            os.mkdir(path, 0o755)
            problem = "it is not a plain file"
    _refused_with(caplog, problem)


def test_with_no_user_list_calls_are_always_refused(let_run, monkeypatch):
    """Windows, or a user the user list does not name: there is no admin
    file for them, so such calls are refused."""
    from vouch import _person

    monkeypatch.setattr(_person, "USER_NAME", None)
    ran = []
    _assert_refused(lambda: vouch.signed(_payer(ran))("bob"), ran, "run `vouch init`")
    assert _person.unsigned_calls_path() is None and _person.unsigned_calls() == "refuse"


_LINUX_ONLY = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="user namespaces are Linux's"
)


@_LINUX_ONLY
@pytest.mark.parametrize(
    "case, problem",
    [
        ("unshare -Ur", "runs in a user namespace of its own"),
        ("a rootless container", "runs in a user namespace of its own"),
        ("two lines", "runs in a user namespace of its own"),
        ("fakeroot", "is not told its real user id"),
        ("no uid_map", "is not as the kernel makes it"),
        ("no ns/user", "is not as the kernel makes it"),
        ("no status", "this program's user cannot be read"),
        ("no Uid line", "this program's user cannot be read"),
        ("another program's folder", "is another program's"),
        ("a user that changed", "this program's user changed after it started"),
        ("a folder mounted over /proc", "is not the kernel's /proc"),
        ("no uid_map or ns/user, mounted over /proc", "is not the kernel's /proc"),
        ("no fstatfs", "no kernel check of this program's user is available"),
    ],
)
def test_the_admin_file_counts_only_for_the_real_user_in_the_computers_own_namespace(
    let_run, monkeypatch, tmp_path, caplog, case, problem
):
    """In a user namespace of its own (``unshare -Ur``, a rootless
    container) a program sees its own files as the admin account's, and it
    can put a folder of its own over /etc. Under fakeroot it is told it is
    the admin account. On Linux, a program whose user cannot be read is
    refused too, and so is one whose /proc/self is not the kernel's, or not
    its own: in a mount namespace of its own, a program can mount a folder
    that says anything over it. A kernel has both ``uid_map`` and
    ``ns/user``, or neither, so one alone is refused. The refusal names the
    program, and never asks the admin account to fix the file. Before: the
    file was used in all of these."""
    from vouch import _person

    maps = {
        "unshare -Ur": "         0       1000          1\n",
        "a rootless container": "0 1000 1\n1 100000 65536\n",
        "two lines": "0 0 4294967295\n0 0 4294967295\n",
    }
    no_user_ns = case.startswith("no uid_map or ns/user")
    proc = _first_namespace(
        tmp_path / "proc-now",
        uid=os.getuid() + 1 if case == "fakeroot" else None,
        uid_map=None if case == "no uid_map" or no_user_ns else maps.get(case, "0 0 4294967295\n"),
        user_ns=case != "no ns/user" and not no_user_ns,
        pid=os.getpid() + 1 if case == "another program's folder" else None,
    )
    if case == "no status":
        os.remove(os.path.join(proc, "status"))
    elif case == "no Uid line":
        with open(os.path.join(proc, "status"), "w") as f:
            f.write(f"Name:\tpython\nPid:\t{os.getpid()}\nGid:\t0\t0\t0\t0\n")
    elif case == "a user that changed":  # found as another user when the module loaded
        monkeypatch.setattr(_person, "USER_UID", os.getuid() + 1)
    elif case == "no fstatfs":
        monkeypatch.setattr(_person, "_FSTATFS", None)
    if "mounted over /proc" in case:  # what fstatfs says of the kernel's own /proc
        monkeypatch.setattr(_person, "PROC_SUPER_MAGIC", 0x9FA0)
    monkeypatch.setattr(_person, "PROC_SELF", proc)
    _refused_with(caplog, problem)
    said = _person.places_problem() or ""
    assert problem in said and "cannot use" in said, said
    assert said == _person.program_problem()


@_LINUX_ONLY
def test_a_kernel_without_user_namespaces_uses_the_admin_file(let_run, monkeypatch, tmp_path):
    """A kernel built without user namespaces has neither ``uid_map`` nor
    ``ns/user`` in a program's /proc folder: every program there runs in the
    computer's own, so the admin file is used. Before: such a kernel always
    refused."""
    from vouch import _person

    proc = _first_namespace(tmp_path / "no-userns", uid_map=None, user_ns=False)
    monkeypatch.setattr(_person, "PROC_SELF", proc)
    assert _person.places_problem() is None
    assert _person.unsigned_calls() == "run"
    ran = []
    assert vouch.signed(_payer(ran))("bob") == "paid bob" and ran == ["bob"]


@_LINUX_ONLY
@pytest.mark.parametrize("problem", ["user namespace", "no kernel check"])
def test_vouch_unsigned_names_the_program_never_the_file_when_the_program_is_the_cause(
    admin_folder, monkeypatch, tmp_path, capsys, problem
):
    """``vouch unsigned run`` says the program cannot use the file here, and
    what to do, and prints no line to run with sudo. It never says the admin
    account must fix the file. Where the kernel cannot be asked at all, it
    says that, never that the computer has no such place."""
    from vouch import _person
    from vouch.cli import main

    if problem == "user namespace":
        proc = _first_namespace(tmp_path / "userns", uid_map="0 1000 1\n")
        monkeypatch.setattr(_person, "PROC_SELF", proc)
        why = "runs in a user namespace of its own"
    else:
        monkeypatch.setattr(_person, "USER_NAME", None)
        monkeypatch.setattr(
            _person, "USER_PROBLEM", "no kernel check of this program's user is available (x)"
        )
        why = "no kernel check of this program's user is available"
    assert main(["unsigned", "run"]) == 1
    said = capsys.readouterr()
    assert "sudo" not in said.out + said.err, said
    assert why in said.err and "cannot use" in said.err, said.err
    assert "Nothing about the file needs fixing" in said.err, said.err
    assert "needs to fix or remove it" not in said.err and "has no place" not in said.err


def test_vouch_unsigned_asks_the_admin_to_fix_only_a_file_that_is_wrong(admin_folder, capsys):
    from vouch import _person
    from vouch.cli import main

    path = _admin_file(admin_folder)
    os.chmod(path, 0o666)
    assert main(["unsigned", "run"]) == 1
    said = capsys.readouterr()
    assert "needs to fix or remove it" in said.err and "sudo" not in said.out, said
    assert _person.places_problem() == f"{path} is not used (others can change it: its mode is 666)"


#: A program that loads Vouch Protocol, every framework helper and the
#: command line, makes a signed call with no identity saved, and says what
#: happened. With ``windows``, it runs as on Windows first: no ``pwd``,
#: ``termios`` or ``fcntl``, no ``os.getuid``, and ``sys.platform`` is win32.
_WINDOWS = r"""
import contextlib, importlib, io, os, pkgutil, sys, traceback
# The standard library, loaded first: as Windows has it, it needs no POSIX module.
import argparse, asyncio, ctypes, getpass, json, logging, mimetypes, pathlib, platform
import select, shutil, signal, socket, ssl, stat, subprocess, tempfile, threading
import urllib.request, uuid, webbrowser, zipfile
# Packages of others that the helpers use, loaded as installed: on Windows they
# load their own Windows parts, which this computer does not have.
import ast, importlib.util, pathlib
helpers = pathlib.Path(importlib.util.find_spec("vouch").origin).parent / "integrations"
standard = set(getattr(sys, "stdlib_module_names", ())) | {"vouch", "__future__"}
others = {"c2pa", "uvicorn.protocols.http.auto"}
for path in helpers.rglob("*.py"):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            others.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            others.add(node.module)
for name in sorted(others):
    if name.split(".")[0] not in standard:
        with contextlib.suppress(Exception):
            importlib.import_module(name)
BLOCKED = ("pwd", "termios", "fcntl", "grp", "tty", "pty", "resource")
if sys.argv[1] == "windows":
    for name in BLOCKED:
        sys.modules[name] = None  # an import of it fails, as on Windows
    sys.platform = "win32"
    for name in ("getuid", "geteuid", "getgid", "getegid", "getpgrp", "tcgetpgrp", "uname"):
        if hasattr(os, name):
            delattr(os, name)
import vouch
from vouch import signed, sign_tools
from vouch import _person
_person.ADMIN_FOLDER = sys.argv[2]  # never the real /etc/vouch
print("USER", _person.USER_NAME, _person.USER_PROBLEM, _person._FSTATFS is None)
import vouch.integrations as helpers
loaded = []
for found in pkgutil.walk_packages(helpers.__path__, "vouch.integrations."):
    try:
        importlib.import_module(found.name)
        loaded.append(found.name)
    except ImportError:
        pass
    except Exception:
        print("BROKEN", found.name, traceback.format_exc())
print("HELPERS", " ".join(loaded))
from vouch.autosign import SigningRefusedError
from vouch.cli import main
for args in (["unsigned"], ["unsigned", "run"]):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        code = main(args)
    print("CLI", " ".join(args), code, err.getvalue().strip().replace("\n", " "))
def pay(to):
    return "paid " + to
for made in (signed(pay), sign_tools([pay])[0]):
    try:
        print("RAN", made("bob"))
    except SigningRefusedError as e:
        print("REFUSED", e)
"""


@_LINUX_ONLY
def test_on_windows_vouch_protocol_loads_and_a_call_with_no_signer_is_refused(tmp_path):
    """With the Windows stand-in, ``from vouch import signed, sign_tools``,
    every framework helper that loads here, and ``vouch unsigned`` all load
    and run, and a signed call with no identity is refused. Nothing asks the
    user list, the terminal or the kernel. Before: loading failed on
    ``os.getuid``."""
    script = tmp_path / "windows.py"
    script.write_text(_WINDOWS)
    said = {}
    for mode in ("linux", "windows"):
        home = tmp_path / mode
        home.mkdir()
        env = {
            **{k: v for k, v in os.environ.items() if not k.startswith("VOUCH_") and k != "CI"},
            "HOME": str(home),
            "VOUCH_DIR": str(home / "vouch"),
            "PYTHONPATH": os.pathsep.join(sys.path),
        }
        done = subprocess.run(
            [sys.executable, str(script), mode, str(home / "etc-vouch")],
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
        )
        said[mode] = done.stdout + done.stderr
        assert done.returncode == 0 and "Traceback" not in said[mode], said[mode]
        assert "BROKEN" not in said[mode], said[mode]
    lines = {mode: {} for mode in said}  # what each mode said, by the line's first word
    for mode, out in said.items():
        for line in out.splitlines():
            lines[mode].setdefault(line.split(" ", 1)[0], []).append(line)
    windows = said["windows"]
    assert "USER None None True" in windows, windows
    assert lines["windows"]["HELPERS"] == lines["linux"]["HELPERS"], windows
    assert (
        "CLI unsigned 0 On this computer, a signed call that cannot be signed is always" in windows
    )
    assert "CLI unsigned run 1 " in windows and "sudo" not in windows, windows
    refused = lines["windows"].get("REFUSED", [])
    assert len(refused) == 2 and "RAN" not in lines["windows"], windows
    assert all("was not run: there is no identity to sign it" in r for r in refused), refused


@_LINUX_ONLY
def test_the_user_name_comes_from_the_kernel_never_from_getuid(monkeypatch, tmp_path):
    """Under fakeroot, ``os.getuid()`` says 0: the name is still the real
    user's, so the file of the admin account's own jobs is never this user's."""
    import pwd

    from vouch import _person

    real = os.getuid()
    proc = _first_namespace(tmp_path / "proc")
    monkeypatch.setattr(_person, "PROC_SELF", proc)
    _taken_as_proc(monkeypatch, proc)
    monkeypatch.setattr(os, "getuid", lambda: 0)
    assert _person._user_name() == pwd.getpwuid(real).pw_name


@_LINUX_ONLY
def test_the_proc_check_knows_the_kernels_own_proc(tmp_path):
    """The kernel's /proc/self passes the check. A folder that is not on
    the kernel's procfs never does, and nor does a file under the kernel's
    folder that is on another filesystem, such as one mounted over it."""
    from vouch import _person

    if _person._FSTATFS is None:
        pytest.skip("no C library fstatfs here")
    folder = _person._open_proc_self()
    try:
        assert _person._read_in(folder, "uid_map").strip()
        assert _person._read_in(folder, "no-such-file") is None
        plain = tmp_path / "uid_map"
        plain.write_text("0 0 4294967295\n")
        pipe = tmp_path / "pipe"
        os.mkfifo(pipe)  # opened without waiting for a writer
        for other in (plain, pipe):
            with pytest.raises(OSError, match="is not a file of the kernel's /proc"):
                _person._read_in(folder, str(other))  # a full name: not under the folder
    finally:
        os.close(folder)
    _first_namespace(tmp_path / "planted")
    with pytest.raises(OSError, match="is not the kernel's /proc"):
        with _patched(_person, "PROC_SELF", str(tmp_path / "planted")):
            _person._open_proc_self()


@contextlib.contextmanager
def _patched(module, name, value):
    old = getattr(module, name)
    setattr(module, name, value)
    try:
        yield
    finally:
        setattr(module, name, old)


def _in_a_namespace(command, tmp_path, mode="as is"):
    """Run a check of the admin file under ``command`` (``unshare -Ur``,
    ``fakeroot``, or ``unshare -Urm`` with files of the test's own mounted
    over /proc or over /proc/self/uid_map), with a stand-in for /etc/vouch
    that the test's user made and that says ``run``. ``mode``: "as is";
    "whole map", a control where the check reads a folder of the test's own
    that says the program runs as itself in the computer's own namespace,
    and takes it as the kernel's; or "trust what is mounted", a control
    where the /proc check takes the folder mounted over /proc as the
    kernel's. The controls show the file would pass without the check."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    script = tmp_path / "inside.py"
    script.write_text(
        "import os, sys\n"
        "from vouch import _person\n"
        "_person.ADMIN_FOLDER, mode = sys.argv[1], sys.argv[2]\n"
        "if mode == 'whole map':\n"
        "    proc = sys.argv[3]\n"
        "    os.makedirs(os.path.join(proc, 'ns'))\n"
        "    os.symlink('user:[4026531837]', os.path.join(proc, 'ns', 'user'))\n"
        "    with open(os.path.join(proc, 'uid_map'), 'w') as f:\n"
        "        f.write('0 0 4294967295\\n')\n"
        "    with open(os.path.join(proc, 'status'), 'w') as f:\n"
        "        f.write('Pid:\\t%d\\nUid:\\t%d\\n' % (os.getpid(), os.getuid()))\n"
        "    _person.PROC_SELF = proc\n"
        "if mode != 'as is':\n"
        "    fd = os.open(_person.PROC_SELF, os.O_RDONLY)\n"
        "    _person.PROC_SUPER_MAGIC = _person._fs_type(fd)\n"
        "    os.close(fd)\n"
        "    _person._USER = _person._find_user()\n"
        "    _person.USER_NAME, _person.USER_UID = _person._USER.name, _person._USER.uid\n"
        "folder = os.path.join(sys.argv[1], 'unsigned-calls')\n"
        "os.makedirs(folder)\n"
        "for made in (sys.argv[1], folder):\n"
        "    os.chmod(made, 0o755)\n"
        "path = os.path.join(folder, _person.USER_NAME or 'root')\n"
        "with open(path, 'w') as f:\n"
        "    f.write('run\\n')\n"
        "print('OWNER', os.lstat(path).st_uid, _person.USER_NAME)\n"
        "try:\n"
        "    _person._check_user()\n"
        "    print('CHECK passed')\n"
        "except Exception as e:\n"
        "    print('CHECK', e)\n"
        "print('CHOICE', _person.unsigned_calls())\n"
    )
    args = [sys.executable, str(script), str(tmp_path / "etc-vouch"), mode]
    if mode == "whole map":
        args.append(str(tmp_path / "whole_map"))
    if command[:2] == ["unshare", "-Urm"]:  # mount the planted files over /proc first
        planted = _planted_proc(tmp_path)
        if command[2:] == ["uid_map"]:  # only over this program's own uid_map
            mount = 'mount --bind "$0/self/uid_map" /proc/$$/uid_map'
        else:  # its status names the program, as the kernel's would
            mount = 'printf "Pid:\\t%s\\n" $$ >> "$0/self/status" && mount --bind "$0" /proc'
        command = command[:2] + ["sh", "-c", mount + ' && exec "$@"', str(planted)]
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    return subprocess.run(command + args, capture_output=True, text=True, timeout=120, env=env)


def _planted_proc(tmp_path):
    """A folder that looks like /proc to a program that runs as the admin
    account in the computer's own user namespace."""
    planted = tmp_path / "planted-proc"
    (planted / "self" / "ns").mkdir(parents=True, exist_ok=True)
    (planted / "self" / "uid_map").write_text("         0          0 4294967295\n")
    (planted / "self" / "status").write_text("Name:\tpython\nUid:\t0\t0\t0\t0\n")
    if not os.path.lexists(planted / "self" / "ns" / "user"):
        os.symlink("user:[4026531837]", planted / "self" / "ns" / "user")
    return planted


def _works(command) -> bool:
    try:
        return subprocess.run(command, capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@_LINUX_ONLY
@pytest.mark.parametrize(
    "command",
    [["unshare", "-Ur"], ["fakeroot"], ["unshare", "-Urm"], ["unshare", "-Urm", "uid_map"]],
    ids=[
        "unshare",
        "fakeroot",
        "unshare with a folder mounted over /proc",
        "unshare with a file mounted over uid_map",
    ],
)
def test_a_real_user_namespace_or_fakeroot_never_uses_the_admin_file(command, tmp_path):
    """The same, in a real ``unshare -Ur``, under a real fakeroot, and in a
    real ``unshare -Urm`` that mounts a folder of its own over /proc, or a
    file over its own uid_map, that says it runs as the admin account in the
    computer's own namespace. There the test's own folder shows as the admin
    account's (each is skipped where it cannot run without root). Before:
    with a folder mounted over /proc, the file was used."""
    probe = command[:2] + (["true"] if command[0] == "unshare" else ["true"])
    if command[:2] == ["unshare", "-Urm"]:
        planted = _planted_proc(tmp_path / "probe")
        probe = command[:2] + ["sh", "-c", 'mount --bind "$0" /proc', str(planted)]
    if command[0] == "fakeroot":
        probe = ["fakeroot", "true"]
    if not _works(probe):
        pytest.skip(f"{' '.join(command[:2])} cannot run here without root")
    done = _in_a_namespace(command, tmp_path / "check")
    said = done.stdout + done.stderr
    assert "OWNER 0 " in done.stdout, said  # as it looks from inside
    assert "CHOICE refuse" in done.stdout and "CHECK passed" not in done.stdout, said
    if command == ["unshare", "-Urm"]:
        assert "is not the kernel's /proc" in said, said
        control = _in_a_namespace(command, tmp_path / "control", "trust what is mounted")
    elif command == ["unshare", "-Urm", "uid_map"]:
        assert "is not a file of the kernel's /proc" in said, said
        return
    else:
        assert "cannot use" in done.stderr, said
        control = _in_a_namespace(command, tmp_path / "control", "whole map")
    if command[0] == "unshare":  # without the check, it would have passed
        assert "CHOICE run" in control.stdout, control.stdout + control.stderr


@pytest.mark.skipif(os.name != "posix", reason="the user list is POSIX")
def test_the_user_name_comes_from_the_user_list_never_the_environment(monkeypatch):
    import pwd

    from vouch import _person

    for name in ("USER", "LOGNAME", "USERNAME"):
        monkeypatch.setenv(name, "root")
    assert _person._user_name() == pwd.getpwuid(os.getuid()).pw_name


def test_no_test_reads_the_real_etc_vouch(tmp_path_factory):
    """Every test runs with a stand-in for /etc/vouch (see conftest.py), so
    none reads the real one."""
    from vouch import _person

    assert _person.ADMIN_FOLDER != "/etc/vouch"
    assert _person.ADMIN_FOLDER.startswith(str(tmp_path_factory.getbasetemp()))
    done = subprocess.run(
        [sys.executable, "-c", "from vouch import _person; print(_person.ADMIN_FOLDER)"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.stdout.strip() == "/etc/vouch", done.stdout + done.stderr  # read by nothing


def test_no_environment_variable_or_argument_lets_a_call_run_unsigned(monkeypatch, tmp_path):
    """Code cannot loosen it, and neither can the environment."""
    from vouch import _person

    for name in ("VOUCH_UNSIGNED_CALLS", "VOUCH_UNSIGNED", "UNSIGNED_CALLS"):
        monkeypatch.setenv(name, "run")
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "elsewhere"))
    ran = []
    _assert_refused(lambda: vouch.signed(_payer(ran))("bob"), ran, "run `vouch init`")
    for name in ("unsigned", "unsigned_calls", "allow_unsigned"):
        with pytest.raises(TypeError, match="unexpected keyword"):
            vouch.signed(**{name: "run"})(_payer(ran))
    assert _person.unsigned_calls() == "refuse"


def test_removing_the_admin_file_refuses_the_next_call_at_once(let_run):
    ran = []
    pay = vouch.signed(_payer(ran))
    assert pay("bob") == "paid bob"
    os.remove(let_run)
    _assert_refused(lambda: pay("ann"), ran[:0], "run `vouch init`")
    assert ran == ["bob"]


def test_sign_tool_call_returns_none_once_the_admin_allowed_it(let_run):
    """The loop that signs each call and then runs it runs it unsigned."""
    from vouch.integrations.openai import sign_tool_call

    call = {"function": {"name": "pay", "arguments": json.dumps({"to": "bob"})}}
    assert sign_tool_call(call) is None


# =============================================================================
# With no identity saved, the person at the terminal is asked once
# =============================================================================


@pytest.fixture
def a_person_answers(monkeypatch, keystore):
    """A person at the terminal (the question itself is tested on a real
    terminal in test_a_person_decides.py). Calling it with yes or no sets the
    answer; it returns the list of questions asked: (the name asked about,
    the thread asked on, whether an event loop ran on that thread)."""
    from vouch import _person

    for name in ("CI", "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(_person, "_a_person_is_here", lambda: True)
    asked = []

    def answer(yes):
        def ask(name):
            asked.append((name, threading.current_thread().name, _person._loop_running()))
            return _person.make_identity_now(io.StringIO()) if yes else None

        monkeypatch.setattr(_person, "_ask_and_make", ask)
        return asked

    return answer


@pytest.mark.parametrize("yes", [True, False], ids=["yes", "no"])
@pytest.mark.parametrize(
    "framework, asynchronous",
    [(f, False) for f in FRAMEWORKS] + [(f, True) for f in ASYNC_FRAMEWORKS],
    ids=[f for f in FRAMEWORKS] + [f"{f}-async" for f in ASYNC_FRAMEWORKS],
)
def test_every_helper_asks_once_and_signs_on_yes(framework, asynchronous, yes, a_person_answers):
    """Through every helper: one question, never on a thread running an event
    loop. On yes the call signs and runs, and so does the next one; on no
    both are refused and the second asks nothing. The question is never in
    the refusal."""
    asked = a_person_answers(yes)
    ran, seen = [], []
    options = {} if framework in ("google-adk", "langchain") else {"on_signed": seen.append}
    if asynchronous:
        tool = _through(framework, _async_payer(ran), **options)

        def call(**args):
            return asyncio.run(tool(**args))
    else:
        call = _through(framework, _body(framework, ran), **options)
    first = _said(_outcome(lambda: call(to="bob")))
    second = _said(_outcome(lambda: call(to="ann")))
    assert [a[0] for a in asked] == ["pay"], asked
    assert not asked[0][2], "the question held up an event loop"
    if asynchronous or framework in ("strands", "claude-agent-sdk"):
        assert asked[0][1] == "vouch-question", asked  # the loop's own thread went on
    if yes:
        assert ran == ["bob", "ann"], (first, second)
        if options:
            assert len(seen) == 2
    else:
        assert ran == [], (first, second)
        for said in (first, second):
            assert "was not run" in said and "Create one" not in said, said


@pytest.mark.parametrize("grant", ["parent", "VOUCH_GRANT"])
@pytest.mark.parametrize("asynchronous", [False, True], ids=["", "async"])
def test_nobody_is_asked_under_a_grant(
    grant, asynchronous, a_person_answers, monkeypatch, tmp_path
):
    """A grant was given to an identity that exists: a new one could never
    sign under it, so the call is refused and nothing is asked."""
    asked = a_person_answers(True)
    options = {}
    if grant == "parent":
        options["parent_credential"] = AgentIdentity(persist=False).delegate(
            action="pay", target="b", resource="r", to=AgentIdentity(persist=False).did
        )
    else:
        _grant_named(monkeypatch, tmp_path)
    ran = []
    if asynchronous:
        tool = vouch.signed(_async_payer(ran), **options)
        outcome = _outcome(lambda: asyncio.run(tool("bob")))
    else:
        outcome = _outcome(lambda: vouch.signed(_payer(ran), **options)("bob"))
    assert asked == [] and ran == [] and "was not run" in _said(outcome), _said(outcome)


def test_google_adk_asks_nobody_about_a_call_its_policy_blocks(a_person_answers):
    """An async tool whose call the risk policy blocks: nobody is asked
    whether to make an identity, and none is made. The case of review 15:
    the person was asked, said yes, an identity was saved, and then the
    call was blocked anyway."""
    from vouch.integrations.adk import RiskLevel, RiskPolicy, VouchIntegrator

    asked, ran = a_person_answers(True), []
    policy = RiskPolicy(custom_rules={"pay": RiskLevel.BLOCKED})
    [tool] = VouchIntegrator(risk_policy=policy).sign_tools([_async_payer(ran)])
    with pytest.raises(PermissionError, match="blocked by policy"):
        asyncio.run(tool(to="bob"))
    assert asked == [] and ran == [] and autosign.resolve_signer() is None
    [allowed] = VouchIntegrator().sign_tools([_async_payer(ran)])
    assert asyncio.run(allowed(to="ann")) == "paid ann" and len(asked) == 1


def _run_like_trio(coroutine):
    """Run a coroutine the way trio and curio do: no asyncio event loop."""
    try:
        while True:
            coroutine.send(None)
    except StopIteration as done:
        return done.value


def test_under_an_event_loop_that_is_not_asyncios_nobody_is_asked(a_person_answers):
    """Under trio (or any loop that is not asyncio's), an async call and a
    sync call made from a coroutine are refused with the usual words, nobody
    is asked, and the question is never taken. Before: the first async call
    raised RuntimeError and took the question for good."""
    from vouch import _person

    asked, ran = a_person_answers(True), []
    tool, pay = vouch.signed(_async_payer(ran)), vouch.signed(_payer(ran))

    async def sync_inside():
        return pay("cid")

    for coroutine in (tool("bob"), tool("ann"), sync_inside()):
        said = _said(_outcome(functools.partial(_run_like_trio, coroutine)))
        assert said.startswith("pay was not run: there is no identity to sign it"), said
    assert asked == [] and ran == [] and not _person._ASKED.locked()


def test_a_sync_call_from_a_tk_callback_asks_nobody(a_person_answers):
    """A Tk program's callback makes a signed call: a question would stop
    its event loop, so nobody is asked and the call is refused as usual."""
    tkinter = pytest.importorskip("tkinter")
    asked, ran = a_person_answers(True), []
    pay = vouch.signed(_payer(ran))
    outcome = tkinter.CallWrapper(lambda: _outcome(lambda: pay("bob")), None, None)()
    assert asked == [] and ran == [] and "was not run" in _said(outcome), _said(outcome)


@pytest.mark.parametrize(
    "module", ["PySide6.QtCore", "PyQt6.QtCore", "PySide2.QtCore", "PyQt5.QtCore"]
)
def test_a_sync_call_while_a_qt_event_loop_runs_asks_nobody(a_person_answers, monkeypatch, module):
    """A Qt program's event loop runs on this thread: nobody is asked."""

    class QThread:
        @staticmethod
        def currentThread():
            return QThread()

        def loopLevel(self):
            return 1

    monkeypatch.setitem(sys.modules, module, types.SimpleNamespace(QThread=QThread))
    asked, ran = a_person_answers(True), []
    outcome = _outcome(lambda: vouch.signed(_payer(ran))("bob"))
    assert asked == [] and ran == [] and "was not run" in _said(outcome), _said(outcome)


def test_a_call_the_tool_outside_signed_already_asks_nobody(a_person_answers):
    """A signed async function inside a tool that signs the call itself and
    hands it over: with no identity saved, nobody is asked, and the call
    runs. Before: it asked whether to make an identity first, and a yes
    saved one the call never used."""
    from vouch import _wrapped
    from vouch.integrations._toolsign import CallSigner, wrap_callable

    asked, ran = a_person_answers(True), []
    for wrapper in (
        vouch.signed(_async_payer(ran)),
        wrap_callable(_async_payer(ran), "pay", CallSigner("test")),
    ):
        with _wrapped.handing_over(wrapper, None):
            assert asyncio.run(wrapper("bob")) == "paid bob"
    assert asked == [] and ran == ["bob", "bob"]


def test_an_openai_function_tool_signed_by_its_own_signer_asks_nobody(a_person_answers):
    """The case of review 11: ``sign_tools(..., signer=boss)`` over a tool
    made from a signed async function, with no identity saved. Nobody is
    asked, and boss signs the call."""
    pytest.importorskip("agents")
    from agents import function_tool

    from vouch.integrations.openai import sign_tools

    asked, issuers, boss = a_person_answers(True), [], AgentIdentity(persist=False)

    @vouch.signed
    async def pay(to: str) -> str:
        issuers.append(current_credential()["issuer"])
        return f"paid {to}"

    [tool] = sign_tools([function_tool(pay, failure_error_function=None)], signer=boss.signer)
    assert asyncio.run(_invoke_function_tool(tool, {"to": "bob"})) == "paid bob"
    assert asked == [] and issuers == [boss.did]


@pytest.mark.parametrize("yes", [True, False], ids=["yes", "no"])
def test_langchain_mcp_asks_once_and_sends_signed_on_yes(monkeypatch, a_person_answers, yes):
    pytest.importorskip("langchain_mcp_adapters")
    from types import SimpleNamespace

    from vouch.integrations.langchain import mcp as module

    asked = a_person_answers(yes)
    sent, session = [], object()
    client = module.SignEachCall(session, target="files")
    client._route = lambda *a: (session, None)  # the adapter's routing check, stubbed

    async def send(*args):
        sent.append(args)
        return "ok"

    monkeypatch.setattr(module, "_send", send)
    request = SimpleNamespace(name="read", args={"doc": "q3"}, server_name=None)
    for _ in range(2):
        outcome = _outcome(lambda: asyncio.run(client(request, None)))
    assert [(a[0], a[1], a[2]) for a in asked] == [("read", "vouch-question", False)]
    if yes:
        assert outcome == "ok" and len(sent) == 2
        assert all(module.CREDENTIAL_META_KEY in each[-1] for each in sent)
    else:
        assert sent == [] and "read was not sent" in _said(outcome)


# =============================================================================
# Unchanged: the same result before and after this change
# =============================================================================

# A spawn child imports this module again and signs with the real defaults,
# so the module's signer holds its ML-DSA key.
_MODULE_AGENT = generate_identity(post_quantum=True)
_MODULE_SIGNER = Signer.from_keypair(_MODULE_AGENT)


@vouch.signed(signer=_MODULE_SIGNER)
def module_pay(to: str) -> str:
    """A tool at the top of a module, which pickle finds by its name."""
    return f"paid {to}"


class Lookup:
    """A class with a signed method, at the top of the module."""

    def __init__(self, name: str) -> None:
        self.name = name

    @vouch.signed(signer=_MODULE_SIGNER)
    def lookup(self, q: str = "default") -> str:
        return f"{self.name}:{q}"


def _run_in_child(tool, *args):
    """What a ``spawn`` child gets when it runs ``tool``: its answer and the
    action it signed."""
    return tool(*args), current_credential()["credentialSubject"]["intent"]["action"]


SIGN_TOOLS_MODULES = [
    "vouch",
    "vouch.integrations.langchain",
    "vouch.integrations.langgraph",
    "vouch.integrations.crewai",
    "vouch.integrations.autogen",
    "vouch.integrations.autogpt",
    "vouch.integrations.google",
    "vouch.integrations.vertex_ai",
]


@pytest.mark.parametrize("module", SIGN_TOOLS_MODULES + ["vouch.integrations.openai"])
def test_sign_tools_keeps_a_signed_function_and_its_keywords(module):
    sign_tools = importlib.import_module(module).sign_tools
    assert sign_tools([module_pay])[0] is module_pay
    parameters = inspect.signature(sign_tools).parameters
    assert "signer" in parameters
    if module != "vouch.integrations.openai":
        assert "parent_credential" in parameters


@pytest.mark.parametrize(
    "module", ["langchain", "crewai", "autogen", "autogpt", "google", "vertex_ai"]
)
def test_the_signed_of_a_framework_module_is_vouch_signed(module):
    assert importlib.import_module(f"vouch.integrations.{module}").signed is vouch.signed


@pytest.mark.parametrize("module", ["vouch", "vouch.integrations.google"])
def test_a_tool_made_from_a_module_function_pickles(module):
    [tool] = importlib.import_module(module).sign_tools([module_pay])
    assert pickle.loads(pickle.dumps(tool)) is tool
    bound = Lookup("a").lookup
    [method] = importlib.import_module(module).sign_tools([bound])
    again = pickle.loads(pickle.dumps(method))
    assert again("x") == "a:x"


def test_a_tool_runs_in_a_spawn_process():
    """Pickled to a fresh process, which imports this module again."""
    [tool] = vouch.sign_tools([module_pay])
    [method] = vouch.sign_tools([Lookup("a").lookup])
    context = multiprocessing.get_context("spawn")
    with concurrent.futures.ProcessPoolExecutor(1, mp_context=context) as pool:
        assert pool.submit(_run_in_child, tool, "bob").result(120) == ("paid bob", "module_pay")
        assert pool.submit(_run_in_child, method, "y").result(120) == ("a:y", "lookup")


def test_a_signed_method_works_off_the_class_and_bound():
    from vouch.integrations.google import sign_tools

    [unbound] = sign_tools([Lookup.lookup])
    [bound] = sign_tools([Lookup("b").lookup])
    assert unbound(Lookup("a"), "x") == "a:x"
    assert bound("y") == "b:y"
    assert bound() == "b:default"


def test_a_langchain_tool_with_a_signed_run_keeps_its_class():
    pytest.importorskip("langchain_core")
    from langchain_core.tools import BaseTool

    from vouch.integrations.langchain import sign_tools

    class Search(BaseTool):
        name: str = "search"
        description: str = "Search."

        @vouch.signed(signer=_MODULE_SIGNER)
        def _run(self, q: str) -> str:
            return f"found {q}"

    tool = Search()
    [same] = sign_tools([tool])
    assert same is tool and type(same) is Search
    assert same.invoke({"q": "x"}) == "found x"


def _layers(fn):
    count = 0
    while fn is not None:
        count, fn = count + 1, getattr(fn, "__wrapped__", None)
    return count


def test_signing_again_a_thousand_times_adds_no_layer():
    plain = _logged(vouch.signed(_payer([]), signer=_MODULE_SIGNER))
    depth = _layers(plain)
    kept = plain
    for _ in range(1000):
        [kept] = vouch.sign_tools([kept])
    assert kept is plain and _layers(kept) == depth
    again = vouch.signed(_payer([]), signer=_MODULE_SIGNER)
    depth = _layers(again)
    for _ in range(1000):
        again = vouch.signed(again, action="pay")
    assert _layers(again) == depth and again("ann") == "paid ann"


def test_signing_framework_tools_again_a_thousand_times_adds_no_layer():
    pytest.importorskip("langchain_core")
    from langchain_core.tools import StructuredTool

    from vouch.integrations.langchain import sign_tools

    tool = StructuredTool.from_function(
        _logged(vouch.signed(_payer([]), signer=_MODULE_SIGNER)), name="pay"
    )
    [tool] = sign_tools([tool])
    func, depth = tool.func, _layers(tool.func)
    for _ in range(1000):
        [tool] = sign_tools([tool])
    assert tool.func is func and _layers(tool.func) == depth
    assert type(tool) is StructuredTool and tool.invoke({"to": "ann"}) == "paid ann"


def test_signing_an_autogen_tool_again_a_thousand_times_adds_no_layer():
    pytest.importorskip("autogen_core")
    from autogen_core.tools import FunctionTool

    from vouch.integrations.autogen import sign_tools

    tool = FunctionTool(
        _logged(vouch.signed(_payer([]), signer=_MODULE_SIGNER)), description="Pay.", name="pay"
    )
    [tool] = sign_tools([tool])
    inner = tool._func
    for _ in range(1000):
        [tool] = sign_tools([tool])
    assert tool._func is inner and type(tool) is FunctionTool


def test_nested_signed_calls_each_sign_once(keystore, signatures):
    did = _init(keystore)

    @vouch.signed
    def helper(to: str) -> str:
        return f"helped {to}"

    @vouch.signed
    def pay(to: str) -> str:
        return helper(to)

    assert pay("bob") == "helped bob"
    assert [entry[:2] for entry in signatures] == [(did, "pay"), (did, "helper")]


def test_a_grant_refuses_a_call_outside_it_in_the_same_words(keystore):
    owner, me = AgentIdentity(persist=False), AgentIdentity(persist=False)
    grant = owner.delegate(action="pay", target="bank", resource="accounts", to=me.did)
    ran = []
    pay = vouch.signed(_payer(ran), signer=me.signer, parent_credential=grant, action="refund")
    with pytest.raises(SigningRefusedError, match="refund was not run: it cannot be signed under"):
        pay("bob")
    assert ran == []


def test_under_a_grant_file_the_refusal_names_it(monkeypatch, tmp_path):
    owner, me = AgentIdentity(persist=False), AgentIdentity(persist=False)
    grant = owner.delegate(action="pay", target="bank", resource="accounts", to=me.did)
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(grant))
    monkeypatch.setenv("VOUCH_GRANT", str(path))
    ran = []
    _assert_refused(
        lambda: vouch.signed(_payer(ran))("bob"), ran, "under the grant VOUCH_GRANT names"
    )


def test_the_body_still_gets_its_own_credential(keystore):
    did = _init(keystore)

    @vouch.signed
    def pay(to: str, vouch_credential=None) -> str:
        return vouch_credential["issuer"]

    assert pay("bob", vouch_credential={"issuer": "someone else"}) == did


def test_calls_in_many_threads_each_sign_their_own(keystore, signatures):
    did = _init(keystore)
    autosign.resolve_signer()  # found before the threads start (see the test above)

    @vouch.signed
    def pay(to: str) -> str:
        return current_credential()["credentialSubject"]["intent"]["target"]

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(pay, [f"p{i}" for i in range(40)]))
    assert answers == [f"p{i}" for i in range(40)]
    assert len(signatures) == 40 and {entry[0] for entry in signatures} == {did}
