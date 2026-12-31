"""Guarding or signing a function never removes what a developer put on it.

A function can carry a guard, a signature and other decorators at once, put on
in any order, by hand or by a framework. Whatever the order, either every one
of them still runs, or the step that could not keep that promise is refused
with ``ValueError``. Nothing is dropped without a word.
"""

import asyncio
import contextvars
import functools
import itertools
import json
import time

import pytest

from vouch import (
    AgentIdentity,
    Guard,
    Policy,
    RevocationRegistry,
    current_credential,
    sign_tools,
    signed,
)
from vouch.autosign import SigningRefusedError
from vouch.exceptions import Refused
from vouch.guard import call_resource, require, require_all

COMPANY = AgentIdentity(persist=False)
AGENT = AgentIdentity(persist=False)
CALLER = AgentIdentity(persist=False)
GRANT = COMPANY.signer.sign(
    {"action": "pay", "target": "bank", "resource": "accounts", "delegatee": AGENT.did},
    valid_seconds=86400,  # made once, when the file is loaded
)
UNDER_GRANT = {
    "signer": AGENT.signer,
    "parent_credential": GRANT,
    "action": "pay",
    "target": "bank",
    "resource": "accounts/{to}",
}


def _guard(registry=None, **policy):
    document = {
        "version": 1,
        "target": "desk",
        "trust": {"issuers": [CALLER.did]},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    }
    document.update(policy)
    return Guard(Policy.from_dict(document), revocation_registry=registry)


def _credential(action, target="desk", **arguments):
    return json.dumps(CALLER.sign(action=action, target=target, resource=call_resource(arguments)))


def _server(**options):
    pytest.importorskip("mcp")
    from vouch.guard.mcp import FastMCP

    return FastMCP("desk", guard=_guard(**options))


def _text(answer):
    """The text a tool answered, on mcp 1.x and 2.x."""
    content = getattr(answer, "content", None)
    if content is None:
        content = answer[0] if isinstance(answer, tuple) else answer
    return content[0].text


def _served(server, name, **arguments):
    return _text(asyncio.run(server.call_tool(name, arguments)))


def _through_the_guard(server, name, **arguments):
    """The tool's answer, or None when the guard refused the call."""
    try:
        return _served(server, name, **arguments)
    except Exception as e:  # noqa: BLE001 - the SDK's ToolError, renamed between versions
        assert '"error":"refused"' in str(e), e
        return None


# -- every order of the four wrappers ----------------------------------------


class Trace:
    def __init__(self):
        self.body, self.audits, self.signatures = [], 0, []

    def clear(self):
        self.audits = 0
        self.body.clear()
        self.signatures.clear()


def _build(steps):
    """The function with these wrappers on, its trace, and how to call it."""
    trace, guard = Trace(), _guard(trust={"issuers": [CALLER.did]})
    server = _server()

    def pay(to: str) -> str:
        """Pay someone."""
        trace.body.append(current_credential())
        return f"paid {to}"

    def audit(fn):
        @functools.wraps(fn)
        def audited(*args, **kwargs):
            trace.audits += 1
            return fn(*args, **kwargs)

        return audited

    put_on = {
        "audit": audit,
        "sign": lambda fn: signed(fn, on_signed=trace.signatures.append, **UNDER_GRANT),
        "require": require(guard),
        "register": server.tool(),
    }
    fn = pay
    for step in steps:
        fn = put_on[step](fn)
    return trace, fn, server


ORDERS = [
    order
    for length in (1, 2, 3, 4)
    for order in itertools.product(("audit", "sign", "require", "register"), repeat=length)
]
#: Orders a developer would write. They must work, not be refused.
SENSIBLE = {
    ("audit", "register"),
    ("sign", "register"),
    ("sign", "audit", "register"),
    ("audit", "require"),
    ("sign", "require"),
    ("sign", "audit", "require"),
    ("sign", "sign"),
    ("require", "require"),
    ("register", "register"),
    ("register", "audit"),
    ("sign", "register", "register"),
}


def test_no_order_of_wrappers_loses_one():
    refused = set()
    for order in ORDERS:
        try:
            trace, fn, server = _build(order)
        except ValueError:
            refused.add(order)
            continue
        guarded = bool({"require", "register"} & set(order))
        if guarded:
            # Without a credential the body does not run.
            with pytest.raises(Exception, match="no credential"):
                fn(to="bob")
            assert trace.body == [], order
            trace.clear()
            answer = fn(to="bob", credential=_credential("pay", to="bob"))
        else:
            answer = fn(to="bob")
        assert answer == "paid bob", order
        assert len(trace.body) == 1, order
        assert trace.audits == order.count("audit"), order
        if "sign" in order:
            # Signed once, and what the body passes on is under the grant.
            assert len(trace.signatures) == 1, order
            assert trace.body[0] == trace.signatures[0], order
            assert trace.body[0]["credentialSubject"]["delegationChain"], order
        if order[-1] == "register":
            # What the SDK runs is guarded and whole too.
            trace.clear()
            assert _through_the_guard(server, "pay", to="bob") is None, order
            assert trace.body == [], order
            credential = _credential("pay", to="eve")
            assert _through_the_guard(server, "pay", to="eve", credential=credential) == "paid eve"
            assert (len(trace.body), trace.audits) == (1, order.count("audit")), order
            assert len(trace.signatures) == ("sign" in order), order
    assert not (refused & SENSIBLE), refused & SENSIBLE
    # Signing over a decorator that passes every argument on (as this audit
    # one does, through ``*args, **kwargs``) names them by the function inside,
    # so those orders work, under the grant too, called by keyword.
    assert (
        not {
            ("audit", "sign"),
            ("audit", "sign", "register"),
            ("audit", "sign", "require"),
        }
        & refused
    )
    # One check per call: a second guard would find the credential used.
    for order in itertools.permutations(("require", "register")):
        assert order in refused
        assert (order[0], "audit", order[1]) in refused


# -- wrappers that hide or pass on attributes in other ways ------------------


class Proxy:
    """A callable that passes every attribute on, as wrapt's proxies do."""

    def __init__(self, inner):
        self.__dict__["inner"] = inner

    def __call__(self, *args, **kwargs):
        return self.inner(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self.__dict__["inner"], name)


class Desk:
    def __init__(self, guard=None):
        self.paid = []

    @signed(signer=AGENT.signer)
    def signed_pay(self, to: str) -> str:
        self.paid.append(to)
        return f"paid {to}"

    @require(_guard())
    def guarded_pay(self, to: str) -> str:
        self.paid.append(to)
        return f"paid {to}"


def _copying_decorator(fn):
    """Copies attributes but leaves no __wrapped__ behind."""

    def copied(*args, **kwargs):
        return fn(*args, **kwargs)

    copied.__dict__.update({k: v for k, v in vars(fn).items() if k != "__wrapped__"})
    return copied


AROUND = [
    lambda fn: functools.wraps(fn)(lambda *a, **k: fn(*a, **k)),
    functools.partial,
    Proxy,
    _copying_decorator,
]


@pytest.mark.parametrize("around", AROUND)
def test_a_guard_inside_anything_else_is_found(around):
    def pay(to: str) -> str:
        return f"paid {to}"

    inner = around(require(_guard())(pay))
    with pytest.raises(ValueError, match="guarded already"):
        require(_guard())(inner)
    server = _server()
    with pytest.raises(ValueError, match="guarded already"):
        server.add_tool(inner, name="pay")
    with pytest.raises(ValueError, match="guarded already"):
        server.add_tool(around(server.tool()(pay)), name="pay2")


@pytest.mark.parametrize("around", AROUND)
def test_a_signature_inside_anything_else_is_found(around):
    @signed(signer=AGENT.signer)
    def pay(to: str) -> str:
        return f"paid {to}"

    inner = around(pay)
    for again in (
        lambda: signed(inner, **UNDER_GRANT),
        lambda: sign_tools([inner], **UNDER_GRANT),
    ):
        with pytest.raises(ValueError, match="signed already"):
            again()
    # With nothing new to sign it with, it stays as it is, signed once.
    assert sign_tools([inner])[0] is inner
    assert signed(inner) is inner


def test_bound_methods_keep_their_object():
    desk = Desk()
    again = signed(desk.signed_pay, **UNDER_GRANT)
    assert again("bob") == "paid bob"
    assert desk.paid == ["bob"]
    assert current_credential()["credentialSubject"]["delegationChain"]
    with pytest.raises(ValueError, match="guarded already"):
        _server().add_tool(desk.guarded_pay)
    with pytest.raises(ValueError, match="guarded already"):
        require(_guard())(desk.guarded_pay)


# -- the guards --------------------------------------------------------------


def test_the_same_guard_twice_is_one_check():
    guard = _guard()

    def pay(to: str) -> str:
        return f"paid {to}"

    once = require(guard)(pay)
    assert require(guard)(once) is once
    assert require_all(guard, [once]) == [once]
    assert once("bob", credential=_credential("pay", to="bob")) == "paid bob"
    for other in (require(_guard()), require(guard, action="other")):
        with pytest.raises(ValueError, match="guarded already"):
            other(once)
    with pytest.raises(ValueError, match="guarded already"):
        require_all(_guard(), [once])


def test_signing_a_guarded_function_keeps_the_guard():
    guard = _guard()

    @require(guard)
    @signed(signer=AGENT.signer)
    def pay(to: str) -> str:
        return f"paid {to}"

    with pytest.raises(ValueError, match="signed already"):
        sign_tools([pay], **UNDER_GRANT)
    with pytest.raises(Refused, match="no credential"):
        pay("bob")

    @require(guard)
    def transfer(to: str) -> str:
        return f"sent {to}"

    (outside,) = sign_tools([transfer], signer=AGENT.signer)
    with pytest.raises(Refused, match="no credential"):
        outside("bob")


def test_a_registered_function_still_signs_under_its_grant():
    server, ran = _server(), []

    @server.tool()
    @signed(**UNDER_GRANT)
    def pay(to: str) -> str:
        return current_credential()["credentialSubject"]["intent"]["resource"]

    good = _credential("pay", to="bob")
    assert _through_the_guard(server, "pay", to="bob", credential=good) == "accounts/bob"
    outside = signed(lambda to: ran.append(to), **dict(UNDER_GRANT, resource="other/{to}"))
    server.add_tool(outside, name="outside")
    with pytest.raises(Exception, match="outside"):  # mcp 2.x does not say why
        _served(server, "outside", to="bob", credential=_credential("outside", to="bob"))
    assert ran == []


# -- the MCP server ----------------------------------------------------------


def test_the_function_in_your_code_stays_plain_and_guarded():
    server = _server()

    @server.tool()
    def pay(to: str) -> str:
        return f"paid {to}"

    assert pay("bob", credential=_credential("pay", to="bob")) == "paid bob"
    with pytest.raises(Exception, match="no credential"):
        pay("bob")


def test_a_held_function_can_be_registered_again():
    server, ran = _server(), []

    @server.tool(resource=lambda a: f"accounts/{a['to']}")
    def pay(to: str) -> str:
        ran.append(to)
        return f"paid {to}"

    server.add_tool(pay, name="pay_again")
    credential = json.dumps(CALLER.sign(action="pay_again", target="desk", resource="accounts/bob"))
    assert _through_the_guard(server, "pay_again", to="bob", credential=credential) == "paid bob"
    old_name = json.dumps(CALLER.sign(action="pay", target="desk", resource="accounts/bob"))
    assert _through_the_guard(server, "pay_again", to="bob", credential=old_name) is None
    server.add_tool(pay, name="pay_third", resource=lambda a: "fixed")
    fixed = json.dumps(CALLER.sign(action="pay_third", target="desk", resource="fixed"))
    assert _through_the_guard(server, "pay_third", to="x", credential=fixed) == "paid x"
    assert ran == ["bob", "x"]
    assert server.vouch_unprotected_tools() == []


def test_an_unprotected_function_is_guarded_unless_it_is_said_again():
    server = _server()

    @server.tool(unprotected=True)
    def health() -> str:
        return "ok"

    server.add_tool(health, name="guarded")
    server.add_tool(health, name="open", unprotected=True)
    assert _through_the_guard(server, "health") == "ok"
    assert _through_the_guard(server, "open") == "ok"
    assert _through_the_guard(server, "guarded") is None
    assert _through_the_guard(server, "guarded", credential=_credential("guarded")) == "ok"


def test_an_unprotected_tool_keeps_a_guard_of_its_own():
    server, paid = _server(), []

    @server.tool(unprotected=True)
    @require(_guard())
    def pay(to: str) -> str:
        paid.append(to)
        return f"paid {to}"

    with pytest.raises(Exception, match="pay"):  # mcp 2.x does not say why
        _served(server, "pay", to="bob")
    assert paid == []
    assert _served(server, "pay", to="bob", credential=_credential("pay", to="bob")) == "paid bob"


def test_another_servers_tool_gets_this_servers_guard():
    first, second = _server(), _server(target="second")

    @first.tool()
    def pay(to: str) -> str:
        return f"paid {to}"

    second.add_tool(pay)
    here = _credential("pay", "second", to="bob")
    assert _through_the_guard(second, "pay", to="bob", credential=here) == "paid bob"
    there = _credential("pay", "desk", to="bob")
    assert _through_the_guard(second, "pay", to="bob", credential=there) is None


def test_slow_checks_of_plain_tools_run_side_by_side():
    class Slow:
        def is_revoked(self, did):
            time.sleep(0.3)
            return False

    server = _server(registry=RevocationRegistry(Slow(), check_remote=False))
    ran = []

    @server.tool()
    def pay(to: str) -> str:
        ran.append(to)
        return to

    async def main():
        people = ["ann", "bob", "cat", "dan"]
        calls = [
            server.call_tool("pay", {"to": p, "credential": _credential("pay", to=p)})
            for p in people
        ]
        start = time.monotonic()
        await asyncio.gather(*calls)
        return time.monotonic() - start

    assert asyncio.run(main()) < 0.9
    assert sorted(ran) == ["ann", "bob", "cat", "dan"]


@pytest.mark.parametrize("plain", [True, False])
def test_a_tools_check_and_body_see_the_callers_context_variables(plain):
    tenant = contextvars.ContextVar("tenant", default="none")

    class Tenants:
        async def is_revoked(self, did):
            return tenant.get() == "cancelled here"

    server = _server(registry=RevocationRegistry(Tenants(), check_remote=False))

    if plain:

        @server.tool()
        def whose() -> str:
            return tenant.get()

    else:

        @server.tool()
        async def whose() -> str:
            return tenant.get()

    for name, answer in (("acme", "acme"), ("cancelled here", None)):
        token = tenant.set(name)
        try:
            credential = _credential("whose")
            assert _through_the_guard(server, "whose", credential=credential) == answer
        finally:
            tenant.reset(token)


# -- the framework signers ---------------------------------------------------


def _seen_under_grant(seen):
    return [bool((c or {}).get("credentialSubject", {}).get("delegationChain")) for c in seen]


def _function(seen):
    def pay(to: str) -> str:
        """Pay someone."""
        seen.append(current_credential())
        return f"paid {to}"

    return pay


def _langchain():
    tools = pytest.importorskip("langchain_core.tools")
    from vouch.integrations.langchain import sign_tools as sign

    return tools.tool, lambda t, **o: sign([t], **o)[0], lambda t: t.invoke({"to": "bob"})


def _crewai():
    tools = pytest.importorskip("crewai.tools")
    from vouch.integrations.crewai import sign_tools as sign

    return tools.tool("pay"), lambda t, **o: sign([t], **o)[0], lambda t: t.run(to="bob")


def _openai_agents():
    agents = pytest.importorskip("agents")
    from agents.tool_context import ToolContext
    from vouch.integrations.openai import sign_tools as sign

    def call(t):
        arguments = json.dumps({"to": "bob"})
        context = ToolContext(
            context=None, tool_name="pay", tool_call_id="1", tool_arguments=arguments
        )
        return asyncio.run(t.on_invoke_tool(context, arguments))

    return agents.function_tool, lambda t, **o: sign([t], **o)[0], call


def _strands():
    strands = pytest.importorskip("strands")
    from vouch.integrations.strands import sign_tools as sign

    def call(t):
        async def main():
            use = {"toolUseId": "1", "name": "pay", "input": {"to": "bob"}}
            async for _ in t.stream(use, {}):
                pass

        asyncio.run(main())

    return strands.tool, lambda t, **o: sign([t], **o)[0], call


def _pydantic_ai():
    pydantic_ai = pytest.importorskip("pydantic_ai")
    from pydantic_ai.models.test import TestModel
    from vouch.integrations.pydantic_ai import VouchToolset, sign_tools, sign_toolset

    def sign(t, **options):
        if isinstance(t, VouchToolset):
            return sign_toolset(t, **options)
        return sign_tools([t], **options)

    def call(toolset):
        pydantic_ai.Agent(TestModel(), toolsets=[toolset]).run_sync("pay bob")

    return pydantic_ai.Tool, sign, call


def _llama_index():
    tools = pytest.importorskip("llama_index.core.tools")
    from vouch.integrations.llama_index import sign_tools as sign

    def call(t):
        t.call(to="bob")
        asyncio.run(t.acall(to="bob"))

    return tools.FunctionTool.from_defaults, lambda t, **o: sign([t], **o)[0], call


def _autogen():
    tools = pytest.importorskip("autogen_core.tools")
    from autogen_core import CancellationToken
    from vouch.integrations.autogen import sign_tools as sign

    return (
        lambda fn: tools.FunctionTool(fn, description="pay"),
        lambda t, **o: sign([t], **o)[0],
        lambda t: asyncio.run(t.run_json({"to": "bob"}, CancellationToken())),
    )


def _agent_framework():
    af = pytest.importorskip("agent_framework")
    from vouch.integrations.agent_framework import sign_tools as sign

    return af.tool, lambda t, **o: sign([t], **o)[0], lambda t: t.func(to="bob")


def _claude_agent_sdk():
    sdk = pytest.importorskip("claude_agent_sdk")
    from vouch.integrations.claude_agent_sdk import sign_tools as sign

    def make(fn):
        @functools.wraps(fn)
        async def handler(args):
            return {"content": [{"type": "text", "text": fn(args["to"])}]}

        return make.sdk_tool(handler)

    make.sdk_tool = sdk.tool("pay", "Pay someone.", {"to": str})
    return make, lambda t, **o: sign([t], **o)[0], lambda t: asyncio.run(t.handler({"to": "bob"}))


def _adk():
    from vouch.integrations.adk import VouchIntegrator

    def sign(t, **options):
        options.pop("action", None)
        options.pop("on_signed", None)
        return VouchIntegrator(**options).sign_tools([t])[0]

    return (lambda fn: fn), sign, lambda t: t(to="bob")


FRAMEWORKS = [
    _langchain,
    _crewai,
    _openai_agents,
    _strands,
    _pydantic_ai,
    _llama_index,
    _autogen,
    _agent_framework,
    _claude_agent_sdk,
    _adk,
]


@pytest.mark.parametrize("framework", FRAMEWORKS, ids=lambda f: f.__name__.strip("_"))
def test_a_grant_binds_on_a_tool_however_it_was_signed_before(framework):
    make, sign, call = framework()
    old, new = [], []
    under_grant = dict(UNDER_GRANT, on_signed=new.append)

    def check(tool):
        seen.clear()
        new.clear()
        call(tool)
        assert seen and all(_seen_under_grant(seen))
        if framework is _adk:  # it takes no on_signed, so the tool's own stays
            assert old in ([], seen)
            old.clear()
        else:
            assert new == seen  # one signature a call, and the body passes it on
        assert old == []

    seen = []
    check(sign(make(_function(seen)), **under_grant))
    # Signed before, without the grant: the new settings take over by themselves.
    before = signed(_function(seen), signer=AGENT.signer, on_signed=old.append)
    if framework is _claude_agent_sdk:  # its handlers take one dict of arguments

        async def handler(args):
            seen.append(current_credential())
            return {"content": [{"type": "text", "text": "paid"}]}

        before_handler = signed(handler, signer=AGENT.signer, on_signed=old.append)
        tool = sign(make.sdk_tool(before_handler), **under_grant)
    else:
        tool = sign(make(before), **under_grant)
    check(tool)
    # The function in the developer's code is not changed by that.
    before("bob")
    assert (len(old), _seen_under_grant(seen)[-1]) == (1, False)
    old.clear()
    check(tool)
    # Inside another decorator: it works as well, or it is refused.
    around = functools.wraps(before)(lambda *a, **k: before(*a, **k))
    try:
        tool = sign(make(around), **under_grant)
    except ValueError as e:
        assert "leave that signing decorator out" in str(e)
    else:
        check(tool)


def test_a_credential_is_handed_to_one_call_only():
    """The credential handed over is the one the call runs with, whatever
    was signed in between, and it is good for one call."""
    from vouch import sign_intent
    from vouch._wrapped import handing_over

    seen = []
    pay = signed(_function(seen), signer=AGENT.signer)
    other = signed(_function(seen), signer=AGENT.signer)
    handed = sign_intent("pay", target="t", resource="r", signer=AGENT.signer)
    with handing_over(pay, handed, {"to": "bob"}):
        other("bob")
        assert seen.pop() not in (None, handed)  # another function signs its own call
        pay("bob")
        assert seen.pop() is handed is current_credential()
        pay("bob")
        assert seen.pop()["id"] != handed["id"]
    contexts = []
    with handing_over(pay, handed, {"to": "bob"}):  # the tool never ran its function
        contexts.append(contextvars.copy_context())
    current = current_credential()
    for run in (lambda: pay("bob"), lambda: contexts[0].run(pay, "bob")):
        run()
        assert seen[-1]["id"] != current["id"]


@pytest.mark.parametrize(
    "framework", [f for f in FRAMEWORKS if f is not _adk], ids=lambda f: f.__name__.strip("_")
)
def test_a_signed_tool_with_nothing_new_stays_as_it_is(framework):
    make, sign, call = framework()
    seen = []
    tool = sign(make(signed(_function(seen), **UNDER_GRANT)))
    call(tool)
    assert seen and all(_seen_under_grant(seen))
    if framework is not _pydantic_ai:  # it gives back a toolset, not the tool
        seen.clear()
        call(sign(sign(make(_function(seen)), **UNDER_GRANT)))
        assert seen and all(_seen_under_grant(seen))


@pytest.mark.parametrize(
    "new",
    ["on_signed", "valid_seconds", "target", "signer", "another signer"],
)
@pytest.mark.parametrize("signed_by", ["@signed", "the framework", "both"])
@pytest.mark.parametrize("framework", FRAMEWORKS, ids=lambda f: f.__name__.strip("_"))
def test_one_new_setting_keeps_the_others(framework, signed_by, new):
    """A tool under a grant is given one more setting: the grant, the signer,
    the resource and the rest still bind."""
    make, sign, call = framework()
    if framework is _adk and new == "on_signed":
        pytest.skip("the ADK integrator takes no on_signed")
    if framework is _openai_agents and new == "valid_seconds":
        pytest.skip("the OpenAI wrapper takes no valid_seconds")
    if framework is _adk and signed_by != "@signed":
        pytest.skip("another integrator never takes over a tool: see the ADK test below")
    if framework is _claude_agent_sdk and signed_by != "the framework":
        pytest.skip("its handlers take one dict of arguments, not the call's")
    news = []
    setting = {
        "on_signed": {"on_signed": news.append},
        "valid_seconds": {"valid_seconds": 77},
        "target": {"target": "bank"},
        "signer": {"signer": AGENT.signer},
        "another signer": {"signer": CALLER.signer},
    }[new]

    def build(seen, **under):
        if signed_by == "the framework":
            return sign(make(_function(seen)), **under)
        tool = make(signed(_function(seen), **under))
        return sign(tool, **setting) if signed_by == "both" else tool

    seen = []
    tool = sign(build(seen, **UNDER_GRANT), **setting)
    try:
        call(tool)
    except Exception as e:  # noqa: BLE001 - some frameworks raise the refusal
        assert "was not run" in str(e), e
    if new == "another signer":  # the grant names the agent, so it cannot sign
        assert seen == []
        return
    assert seen and all(_seen_under_grant(seen))
    assert {c["issuer"] for c in seen} == {AGENT.did}
    assert {c["credentialSubject"]["intent"]["resource"] for c in seen} == {
        "accounts/a" if framework is _pydantic_ai else "accounts/bob"  # its test model says "a"
    }
    if new == "on_signed":
        assert news == seen
    # A call outside the grant is refused, as it was before the new setting.
    seen.clear()
    outside = sign(build(seen, **dict(UNDER_GRANT, resource="other/{to}")), **setting)
    try:
        call(outside)
    except Exception as e:  # noqa: BLE001
        assert "was not run" in str(e), e
    assert seen == []


def test_one_new_setting_keeps_the_grant_on_an_autogen_tool():
    from vouch.integrations.autogen import sign_tools as sign

    class FunctionTool:  # the parts of autogen_core's FunctionTool the adapter uses
        name = "pay"

        def __init__(self, func):
            self._func = func

        def run_json(self, arguments):
            return self._func(**arguments)

    seen, news = [], []
    (tool,) = sign([FunctionTool(_function(seen))], **UNDER_GRANT)
    (tool,) = sign([tool], on_signed=news.append)
    tool.run_json({"to": "bob"})
    assert news == seen
    assert _seen_under_grant(seen) == [True]
    (tool,) = sign([tool], resource="other/{to}")
    with pytest.raises(SigningRefusedError, match="pay was not run"):
        tool.run_json({"to": "bob"})
    assert len(seen) == 1


def test_one_new_setting_keeps_the_spending_cap():
    grant = COMPANY.signer.sign(
        {
            "action": "pay",
            "target": "bank",
            "resource": "accounts",
            "delegatee": AGENT.did,
            "policy": {"maxSpend": 100},
        },
        valid_seconds=3600,
    )
    ran = []

    @signed(
        signer=AGENT.signer,
        parent_credential=grant,
        target="bank",
        resource="accounts/{to}",
        amount="amount",
    )
    def pay(to: str, amount: int) -> None:
        ran.append((to, amount))

    for again in (
        signed(pay, on_signed=lambda c: None),
        signed(pay, valid_seconds=60),
        sign_tools([pay], on_signed=lambda c: None)[0],
        signed(signed(pay, valid_seconds=60), on_signed=lambda c: None),
    ):
        again("bob", 100)
        with pytest.raises(SigningRefusedError, match="pay was not run"):
            again("bob", 5000)
    assert ran == [("bob", 100)] * 4


def test_a_misspelled_setting_is_refused():
    for wrong in (
        lambda: sign_tools([_function([])], tagret="bank"),
        lambda: signed(_function([]), tagret="bank"),
    ):
        with pytest.raises(TypeError, match="tagret"):
            wrong()


def test_autosign_leaves_a_tool_with_its_own_signer_alone():
    import types

    from vouch.autosign import install_decorator_autosign

    framework = types.SimpleNamespace(tool=lambda fn: fn)
    install_decorator_autosign(framework, "tool", signer=CALLER.signer)
    seen = []
    framework.tool(signed(_function(seen), **UNDER_GRANT))("bob")
    framework.tool(_function(seen))("bob")
    assert [c["issuer"] for c in seen] == [AGENT.did, CALLER.did]
    assert _seen_under_grant(seen) == [True, False]


def test_the_adk_integrator_keeps_a_tools_grant_and_its_own_policy():
    from vouch.integrations.adk import VouchIntegrator, protect_tools

    seen = []
    (pay,) = protect_tools([signed(_function(seen), **UNDER_GRANT)])
    assert pay(to="bob") == "paid bob"
    assert _seen_under_grant(seen) == [True]
    integrator = VouchIntegrator(signer=AGENT.signer)
    (once,) = integrator.sign_tools([_function([])])
    assert integrator.sign_tools([once]) == [once]
    # Its risk policy and audit log are never taken off by another signer.
    with pytest.raises(ValueError, match="signed"):
        VouchIntegrator(signer=AGENT.signer).sign_tools([once])
    with pytest.raises(ValueError, match="signed"):
        sign_tools([once], **UNDER_GRANT)
    assert sign_tools([once]) == [once]


# -- copies of a signed tool -------------------------------------------------


def _class_based(framework, seen):
    if framework == "langchain":
        base = pytest.importorskip("langchain_core.tools").BaseTool
    else:
        base = pytest.importorskip("crewai.tools").BaseTool

    class Pay(base):
        name: str = "pay"
        description: str = "Pay someone."
        bank: str = "first"

        def _run(self, to: str) -> str:
            seen.append(current_credential())
            return f"{self.bank} paid {to}"

    return Pay


def _call(framework, tool, to):
    return tool.invoke({"to": to}) if framework == "langchain" else tool.run(to=to)


@pytest.mark.parametrize("framework", ["langchain", "crewai"])
@pytest.mark.parametrize("kind", ["class", "function"])
def test_a_copy_of_a_signed_tool_is_its_own_tool(framework, kind):
    if framework == "langchain":
        from_function = lambda fn: pytest.importorskip("langchain_core.tools").tool(fn)  # noqa: E731
        sign = pytest.importorskip("vouch.integrations.langchain").sign_tools
    else:
        from_function = lambda fn: pytest.importorskip("crewai.tools").tool("pay")(fn)  # noqa: E731
        sign = pytest.importorskip("vouch.integrations.crewai").sign_tools
    seen = []
    cls = _class_based(framework, seen)
    tool = cls() if kind == "class" else from_function(_function(seen))
    (first,) = sign([tool], signer=AGENT.signer, target="bank")
    assert first is not tool  # yours stays yours: each agent gets its own copy
    assert isinstance(first, cls if kind == "class" else type(from_function(_function([]))))

    copy = first.model_copy(update={"bank": "second"} if kind == "class" else {})
    says = "second paid bob" if kind == "class" else "paid bob"
    assert _call(framework, copy, "bob") == says
    assert seen.pop()["issuer"] == AGENT.did

    # Signed again under a narrower grant: it binds on the copy only.
    narrow = dict(
        UNDER_GRANT, resource=lambda a: f"accounts/{a['to']}" if a["to"] == "bob" else "x"
    )
    (copy,) = sign([copy], **narrow)
    assert _call(framework, copy, "bob") == says
    assert _seen_under_grant([seen.pop()]) == [True]
    with pytest.raises(Exception, match="was not run"):
        _call(framework, copy, "eve")
    assert seen == []
    assert _call(framework, first, "eve").endswith("paid eve")
    assert _seen_under_grant([seen.pop()]) == [False]


def test_a_langchain_copy_hands_its_credential_back():
    pytest.importorskip("langchain_core.tools")
    from vouch.integrations.langchain import sign_tools as sign

    (tool,) = sign([_class_based("langchain", [])()], signer=AGENT.signer, target="bank")
    copy = tool.model_copy(update={"bank": "second"})
    copy.invoke({"to": "bob"})
    first = current_credential()
    assert first["credentialSubject"]["intent"]["action"] == "pay"
    asyncio.run(copy.ainvoke({"to": "bob"}))
    tool.invoke({"to": "bob"})
    assert current_credential()["id"] != first["id"]


def test_one_name_with_two_values_is_not_signed():
    ran = []

    @signed(**dict(UNDER_GRANT, resource="accounts/{to}"))
    def pay(to, /, **rest):
        ran.append((to, rest))

    with pytest.raises(SigningRefusedError, match="by position and by keyword"):
        pay("eve", to="bob")
    assert ran == []
    pay("bob", note="x")
    assert [(to, rest["note"]) for to, rest in ran] == [("bob", "x")]
