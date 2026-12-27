"""Framework wrappers and guard answers after the 4.0 demo run.

- A2A: a helper whose valid grant chain starts at a trusted root is accepted
  (trust.acceptDelegates); an a2a-sdk 1.x card (no top-level url) binds to its
  first supportedInterfaces url; an edited card says the card changed.
- Guard: an expired delegating grant has its own refusal wording.
- vouch.delegate carries maxSpend, and wrappers carry each call's amount.
- OpenAI: target/resource templates under a grant; a refused FunctionTool call
  answers the model instead of raising.
- ADK: a grant, no cloud logging by default, never runs a tool unsigned.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest

import vouch
from vouch import Signer, generate_identity
from vouch.autosign import SigningRefusedError, signed
from vouch.crypto import data_integrity
from vouch.guard import Guard
from vouch.policy import Policy
from vouch.replay import MemoryReplayStore


def _party(domain=None):
    keys = generate_identity(domain) if domain else generate_identity()
    return keys, Signer.from_keypair(keys)


CARD_RULE = {
    "did": "*",
    "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}],
}


def _card_guard(trust):
    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "trust": trust,
                "network": {"didResolution": False},
                "checks": {"revocation": False},
                "rules": [CARD_RULE],
            },
            env={},
        ),
        replay_store=MemoryReplayStore(),
    )


HELPER_URL = "https://helper.example.com/a2a"


def _helper_card(one_x=False):
    if one_x:
        return {
            "name": "helper",
            "description": "d",
            "version": "1",
            "supportedInterfaces": [{"url": HELPER_URL, "protocolBinding": "JSONRPC"}],
        }
    return {"name": "helper", "url": HELPER_URL, "version": "1"}


def _card_grant(root, helper_did, target=HELPER_URL):
    return root.sign(
        intent={
            "action": "operate",
            "target": target,
            "resource": "a2a:agent-card",
            "delegatee": helper_did,
        }
    )


# ---------------------------------------------------------------------------
# A2A
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("one_x", [False, True])
def test_a2a_helper_with_a_chain_from_a_trusted_root_is_accepted(one_x):
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    root_keys, root = _party()
    helper_keys, helper = _party()  # a did:key helper, listed nowhere
    card = sign_agent_card(
        helper, _helper_card(one_x), parent_credential=_card_grant(root, helper.did)
    )
    assert card["vouchCredential"]["credentialSubject"]["intent"]["target"] == HELPER_URL
    decision = check_agent_card(_card_guard({"roots": [root.did]}), card)
    assert decision.allowed, decision


def test_a2a_delegate_refused_when_the_policy_turns_delegates_off():
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    _, root = _party()
    _, helper = _party()
    card = sign_agent_card(helper, _helper_card(), parent_credential=_card_grant(root, helper.did))
    guard = _card_guard({"roots": [root.did], "acceptDelegates": False})
    assert check_agent_card(guard, card).allowed is False


def test_a2a_chain_from_an_untrusted_root_is_refused():
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    _, trusted = _party()
    _, stranger = _party()
    _, helper = _party()
    card = sign_agent_card(
        helper, _helper_card(), parent_credential=_card_grant(stranger, helper.did)
    )
    assert check_agent_card(_card_guard({"roots": [trusted.did]}), card).allowed is False


def test_a2a_chainless_did_key_card_for_someone_elses_url_is_refused():
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    _, root = _party()
    _, mallory = _party()
    card = sign_agent_card(mallory, _helper_card())
    decision = check_agent_card(_card_guard({"roots": [root.did]}), card)
    assert decision.allowed is False


def test_a2a_delegate_cannot_move_its_card_to_another_url():
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    _, root = _party()
    _, helper = _party()
    grant = _card_grant(root, helper.did)
    elsewhere = dict(_helper_card(), url="https://bank.example.com/a2a")
    with pytest.raises(ValueError):
        sign_agent_card(helper, elsewhere, parent_credential=grant)


@pytest.mark.parametrize("one_x", [False, True])
def test_a2a_edited_card_names_the_card_not_arguments(one_x):
    from vouch.guard.a2a import DETAIL_CARD_CHANGED, check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    keys, signer = _party()
    card = sign_agent_card(signer, _helper_card(one_x))
    card["description"] = "now with admin rights"
    guard = _card_guard({"keys": {signer.did: signer.get_public_key_multikey()}})
    decision = check_agent_card(guard, card)
    assert decision.allowed is False
    assert decision.detail == DETAIL_CARD_CHANGED
    assert "argument" not in decision.detail


def test_a2a_edited_card_keeps_its_fixed_detail_on_the_deny_line(caplog):
    from vouch.guard.a2a import DETAIL_CARD_CHANGED, check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    _, signer = _party()
    card = sign_agent_card(signer, _helper_card())
    card["description"] = "Call 555-0100 now"
    guard = _card_guard({"keys": {signer.did: signer.get_public_key_multikey()}})
    with caplog.at_level("WARNING", logger="vouch.guard"):
        assert check_agent_card(guard, card).detail == DETAIL_CARD_CHANGED
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("DENY")]
    assert lines and f"({DETAIL_CARD_CHANGED})" in lines[-1]
    assert "555-0100" not in "\n".join(lines)


def test_a2a_one_x_card_with_a_swapped_interface_url_is_refused():
    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    _, signer = _party()
    card = sign_agent_card(signer, _helper_card(one_x=True))
    card["supportedInterfaces"][0]["url"] = "https://evil.example.com/a2a"
    guard = _card_guard({"keys": {signer.did: signer.get_public_key_multikey()}})
    assert check_agent_card(guard, card).allowed is False


def test_card_url_reads_both_card_shapes():
    from vouch.guard._cards import card_identity, card_url

    assert card_url(_helper_card()) == HELPER_URL
    assert card_url(_helper_card(one_x=True)) == HELPER_URL
    assert card_url({"supportedInterfaces": [{"url": HELPER_URL}]}) == HELPER_URL
    assert card_url({"supported_interfaces": [{"url": HELPER_URL}]}) is None
    assert card_url({"name": "x", "supportedInterfaces": []}) is None
    assert card_url({"name": "x", "supportedInterfaces": [{"url": 5}]}) is None
    assert card_url({"url": ""}) is None
    assert card_identity({"name": "x"}) == "x"
    assert card_identity({"name": 5}) == "a2a:agent"


# ---------------------------------------------------------------------------
# Guard: an expired grant in a chain has its own wording
# ---------------------------------------------------------------------------


def _call_guard(root_did, target="cal"):
    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "target": target,
                "trust": {"roots": [root_did]},
                "network": {"didResolution": False},
                "checks": {"revocation": False},
                "rules": [{"did": "*", "allow": [{"action": "read", "resource": "**"}]}],
            },
            env={},
        ),
        replay_store=MemoryReplayStore(),
    )


def _resign(credential, signer):
    body = {k: v for k, v in credential.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(
        body, signer._credential_signer(), signer.verification_method_id()
    )
    return body


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_guard_names_an_expired_grant():
    from vouch.guard import Call
    from vouch.guard._engine import DETAIL_GRANT_EXPIRED

    root_keys, root = _party()
    agent_keys, agent = _party()
    past = datetime.now(timezone.utc) - timedelta(minutes=20)
    grant = root.sign(
        {"action": "read", "target": "cal", "resource": "cal", "delegatee": agent.did},
        valid_seconds=120,
        valid_from=past,
    )
    child = agent.sign(
        {"action": "read", "target": "cal", "resource": "cal/x"},
        parent_credential=grant,
        valid_from=past + timedelta(seconds=10),
        valid_seconds=60,
    )
    # The agent stretches its own credential past the grant's end and re-signs
    # it: the credential is current, the grant it rests on has expired.
    now = datetime.now(timezone.utc)
    child["validFrom"] = _iso(now - timedelta(seconds=5))
    child["validUntil"] = _iso(now + timedelta(seconds=60))
    stretched = _resign(child, agent)
    decision = _call_guard(root.did).check(stretched, Call("read", "cal/x", target="cal"))
    assert decision.allowed is False
    assert decision.detail == DETAIL_GRANT_EXPIRED == "a delegating grant has expired"


def test_guard_names_a_credential_that_outlasts_its_grant():
    from vouch.guard import Call
    from vouch.guard._engine import DETAIL_GRANT_WINDOW, DETAIL_SCOPE

    _, root = _party()
    _, agent = _party()
    grant = root.sign(
        {"action": "read", "target": "cal", "resource": "cal", "delegatee": agent.did},
        valid_seconds=120,
    )
    child = agent.sign(
        {"action": "read", "target": "cal", "resource": "cal/x"},
        parent_credential=grant,
        valid_seconds=60,
    )
    child["validUntil"] = _iso(datetime.now(timezone.utc) + timedelta(minutes=50))
    decision = _call_guard(root.did).check(
        _resign(child, agent), Call("read", "cal/x", target="cal")
    )
    assert decision.allowed is False
    assert decision.detail == DETAIL_GRANT_WINDOW
    assert decision.detail != DETAIL_SCOPE


def test_guard_still_says_scope_for_a_wider_resource():
    from vouch.guard import Call
    from vouch.guard._engine import DETAIL_SCOPE

    _, root = _party()
    _, agent = _party()
    grant = root.sign(
        {"action": "read", "target": "cal", "resource": "cal/work", "delegatee": agent.did},
        valid_seconds=120,
    )
    child = agent.sign(
        {"action": "read", "target": "cal", "resource": "cal/work/x"},
        parent_credential=grant,
        valid_seconds=60,
    )
    child["credentialSubject"]["intent"]["resource"] = "cal/home"
    decision = _call_guard(root.did).check(
        _resign(child, agent), Call("read", "cal/home", target="cal")
    )
    assert decision.allowed is False and decision.detail == DETAIL_SCOPE


# ---------------------------------------------------------------------------
# maxSpend and amounts
# ---------------------------------------------------------------------------


def test_delegate_carries_max_spend_and_policy():
    _, root = _party()
    _, agent = _party()
    grant = vouch.delegate(
        action="pay",
        target="bank",
        resource="invoices",
        to=agent.did,
        signer=root,
        max_spend=100,
        policy={"maxPerDay": 3},
    )
    assert grant["credentialSubject"]["intent"]["policy"] == {"maxPerDay": 3, "maxSpend": 100}


@pytest.mark.parametrize("bad", [-1, float("nan"), float("inf"), True, "100", None.__class__])
def test_delegate_refuses_a_bad_max_spend(bad):
    _, root = _party()
    with pytest.raises(ValueError, match="max_spend"):
        vouch.delegate(
            action="pay",
            target="bank",
            resource="invoices",
            to="did:key:z6Mkx",
            signer=root,
            max_spend=bad,
        )


def test_delegate_refuses_a_policy_that_is_not_a_dict():
    _, root = _party()
    with pytest.raises(ValueError, match="policy"):
        vouch.delegate(
            action="pay", target="bank", resource="invoices", signer=root, policy=["maxSpend"]
        )


def _spend_grant(root, agent, cap=100):
    return vouch.delegate(
        action="pay",
        target="bank",
        resource="invoices",
        to=agent.did,
        signer=root,
        max_spend=cap,
    )


def test_signed_carries_the_amount_and_refuses_over_the_cap():
    _, root = _party()
    _, agent = _party()
    grant = _spend_grant(root, agent)
    seen, ran = [], []

    @signed(
        signer=agent,
        parent_credential=grant,
        resource="invoices/{invoice_id}",
        amount="total",
        on_signed=seen.append,
    )
    def pay(invoice_id: str, total: int) -> str:
        ran.append(total)
        return "paid"

    assert pay("42", 60) == "paid"
    assert seen[0]["credentialSubject"]["intent"]["amount"] == 60
    with pytest.raises(SigningRefusedError):
        pay("43", 101)
    assert ran == [60]


@pytest.mark.parametrize("total", [-5, float("nan"), "60", True])
def test_signed_refuses_a_bad_amount_under_a_grant(total):
    _, root = _party()
    _, agent = _party()
    ran = []

    @signed(
        signer=agent,
        parent_credential=_spend_grant(root, agent),
        resource="invoices/x",
        amount="total",
    )
    def pay(total) -> str:
        ran.append(total)
        return "paid"

    with pytest.raises(SigningRefusedError):
        pay(total)
    assert ran == []


def test_a_capped_grant_needs_an_amount():
    _, root = _party()
    _, agent = _party()
    ran = []

    @signed(signer=agent, parent_credential=_spend_grant(root, agent), resource="invoices/x")
    def pay(total: int) -> str:
        ran.append(total)
        return "paid"

    with pytest.raises(SigningRefusedError, match="maxSpend"):
        pay(1)
    assert ran == []


def test_amount_function_and_sign_tools():
    _, root = _party()
    _, agent = _party()
    seen = []

    def pay(lines: list) -> str:
        return "paid"

    [wrapped] = vouch.sign_tools(
        [pay],
        signer=agent,
        parent_credential=_spend_grant(root, agent, cap=10),
        resource="invoices/batch",
        amount=lambda args: sum(args["lines"]),
        on_signed=seen.append,
    )
    assert wrapped([3, 4]) == "paid"
    assert seen[0]["credentialSubject"]["intent"]["amount"] == 7
    with pytest.raises(SigningRefusedError):
        wrapped([5, 6])


def test_amount_naming_a_missing_argument_is_refused():
    _, root = _party()
    _, agent = _party()

    with pytest.raises(ValueError, match=r"amount='cost'.*not one of the arguments \(total\)"):

        @signed(
            signer=agent,
            parent_credential=_spend_grant(root, agent),
            resource="invoices/x",
            amount="cost",
        )
        def pay(total: int) -> str:
            return "paid"

    # A function that takes any name is only known to lack it when it is called.
    @signed(
        signer=agent,
        parent_credential=_spend_grant(root, agent),
        resource="invoices/x",
        amount="cost",
    )
    def pay_any(**fields: int) -> str:
        return "paid"

    with pytest.raises(SigningRefusedError, match="cost"):
        pay_any(total=1)


# ---------------------------------------------------------------------------
# OpenAI
# ---------------------------------------------------------------------------


def _calendar_grant(root, agent, resource="calendar:alice"):
    return vouch.delegate(
        action="read_day", target="calendar", resource=resource, to=agent.did, signer=root
    )


def test_openai_signed_tool_fills_target_and_resource_under_a_grant():
    from vouch.integrations.openai import signed_tool

    _, root = _party()
    _, agent = _party()
    seen = []

    @signed_tool(
        signer=agent,
        parent_credential=_calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
        on_signed=seen.append,
    )
    def read_day(user: str, day: str) -> str:
        return "free"

    assert read_day("alice", "mon") == "free"
    intent = seen[0]["credentialSubject"]["intent"]
    assert intent["target"] == "calendar"  # the granted target
    assert intent["resource"] == "calendar:alice/mon"
    with pytest.raises(SigningRefusedError):
        read_day("bob", "mon")


def test_openai_signed_tool_without_a_template_names_the_fix():
    from vouch.integrations.openai import signed_tool

    _, root = _party()
    _, agent = _party()

    @signed_tool(signer=agent, parent_credential=_calendar_grant(root, agent))
    def read_day(user: str, day: str) -> str:
        return "free"

    with pytest.raises(SigningRefusedError, match="resource="):
        read_day("alice", "mon")


def test_openai_template_naming_a_missing_argument_is_refused_under_a_grant():
    from vouch.integrations.openai import signed_tool

    _, root = _party()
    _, agent = _party()
    ran = []

    @signed_tool(
        signer=agent, parent_credential=_calendar_grant(root, agent), resource="calendar:{who}"
    )
    def read_day(user: str) -> str:
        ran.append(user)
        return "free"

    with pytest.raises(SigningRefusedError):
        read_day("alice")
    assert ran == []


def test_openai_defaults_without_a_grant_are_unchanged():
    from vouch.integrations.openai import signed_tool

    _, agent = _party()
    seen = []

    @signed_tool(signer=agent, on_signed=seen.append)
    def get_weather(city: str) -> str:
        return "sun"

    get_weather("Paris")
    intent = seen[0]["credentialSubject"]["intent"]
    assert (intent["target"], intent["resource"]) == ("openai:tool", "openai:tool:get_weather")
    assert intent["arguments"] == {"city": "Paris"}


def test_openai_amount_under_a_spend_cap():
    from vouch.integrations.openai import signed_tool

    _, root = _party()
    _, agent = _party()

    @signed_tool(
        signer=agent,
        parent_credential=_spend_grant(root, agent),
        resource="invoices/{invoice}",
        amount="total",
    )
    def pay(invoice: str, total: int) -> str:
        return "paid"

    assert pay("1", 5) == "paid"
    with pytest.raises(SigningRefusedError):
        pay("2", 500)


class TestOpenAIAgentsRefusal:
    @pytest.fixture(autouse=True)
    def _need(self):
        pytest.importorskip("agents")

    @staticmethod
    async def _invoke(tool, args):
        from agents.tool_context import ToolContext

        ctx = ToolContext(
            context=None,
            tool_name=tool.name,
            tool_call_id="c1",
            tool_arguments=json.dumps(args),
        )
        return await tool.on_invoke_tool(ctx, json.dumps(args))

    def test_refusal_reaches_the_model_and_the_tool_does_not_run(self):
        from agents import function_tool

        from vouch.integrations.openai import sign_tools

        _, root = _party()
        _, agent = _party()
        ran = []

        @function_tool
        def read_day(user: str, day: str) -> str:
            """Read a day."""
            ran.append(user)
            return "free"

        [tool] = sign_tools(
            [read_day],
            signer=agent,
            parent_credential=_calendar_grant(root, agent),
            resource="calendar:{user}/{day}",
        )
        assert asyncio.run(self._invoke(tool, {"user": "alice", "day": "mon"})) == "free"
        answer = asyncio.run(self._invoke(tool, {"user": "bob", "day": "mon"}))
        assert isinstance(answer, str)
        assert answer.startswith("Refused by Vouch Protocol, so the tool did not run:")
        assert ran == ["alice"]

    def test_no_identity_under_a_grant_answers_the_model(self, monkeypatch):
        from agents import function_tool

        import vouch.autosign as autosign
        from vouch.integrations.openai import sign_tools

        _, root = _party()
        _, agent = _party()
        grant = _calendar_grant(root, agent)
        monkeypatch.setattr(autosign, "resolve_signer", lambda signer=None: None)
        ran = []

        @function_tool
        def read_day(user: str) -> str:
            """Read."""
            ran.append(user)
            return "free"

        [tool] = sign_tools([read_day], parent_credential=grant, resource="calendar:{user}")
        answer = asyncio.run(self._invoke(tool, {"user": "alice"}))
        assert answer.startswith("Refused by Vouch Protocol") and ran == []


# ---------------------------------------------------------------------------
# ADK
# ---------------------------------------------------------------------------


def test_adk_cloud_logging_is_off_by_default():
    from vouch.integrations import adk

    _, agent = _party()
    integrator = adk.VouchIntegrator(signer=agent)
    assert integrator._enable_cloud_logging is False
    assert integrator._get_cloud_logger() is None

    def lookup(q: str) -> str:
        return "ok"

    [tool] = integrator.sign_tools([lookup])
    assert tool("x") == "ok"
    assert integrator._cloud_logger is None


def test_adk_signs_under_a_grant_and_refuses_outside_it():
    from vouch.integrations.adk import VouchIntegrator

    _, root = _party()
    _, agent = _party()
    got, ran = {}, []

    def read_day(user: str, day: str, **kw) -> str:
        got.update(kw)
        ran.append(user)
        return "free"

    [tool] = VouchIntegrator(
        signer=agent,
        parent_credential=_calendar_grant(root, agent),
        resource="calendar:{user}/{day}",
    ).sign_tools([read_day])
    assert tool("alice", "mon") == "free"
    intent = got["_vouch_signature"]["credentialSubject"]["intent"]
    assert intent["target"] == "calendar" and intent["resource"] == "calendar:alice/mon"
    with pytest.raises(SigningRefusedError):
        tool("bob", "mon")
    assert ran == ["alice"]


def test_adk_never_runs_a_tool_it_cannot_sign(monkeypatch):
    import vouch.integrations.adk as adk

    _, agent = _party()
    ran = []

    def lookup(q: str) -> str:
        ran.append(q)
        return "ok"

    def broken(*args, **kwargs):
        raise RuntimeError("key store offline")

    monkeypatch.setattr(adk, "sign_intent", broken)
    [tool] = adk.VouchIntegrator(signer=agent).sign_tools([lookup])
    with pytest.raises(SigningRefusedError, match="key store offline"):
        tool("x")
    with pytest.raises(PermissionError):
        tool("y")
    assert ran == []


def test_adk_without_an_identity_refuses(monkeypatch):
    import vouch.integrations.adk as adk

    monkeypatch.setattr(adk, "resolve_signer", lambda signer=None: None)
    monkeypatch.delenv("VOUCH_KEY", raising=False)
    ran = []

    async def lookup(q: str) -> str:
        ran.append(q)
        return "ok"

    [tool] = adk.VouchIntegrator().sign_tools([lookup])
    with pytest.raises(SigningRefusedError, match="no identity"):
        asyncio.run(tool("x"))
    assert ran == []


def test_adk_amount_under_a_spend_cap():
    from vouch.integrations.adk import VouchIntegrator

    _, root = _party()
    _, agent = _party()
    ran = []

    def pay(invoice: str, total: int) -> str:
        ran.append(total)
        return "paid"

    [tool] = VouchIntegrator(
        signer=agent,
        parent_credential=_spend_grant(root, agent),
        resource="invoices/{invoice}",
        amount="total",
    ).sign_tools([pay])
    assert tool("1", 10) == "paid"
    with pytest.raises(SigningRefusedError):
        tool("2", 1000)
    assert ran == [10]


def test_a2a_sdk_one_x_card_round_trip():
    """A card as a2a-sdk 1.x writes it (proto, no top-level url)."""
    types = pytest.importorskip("a2a.types")
    if not hasattr(types.AgentCard, "DESCRIPTOR"):
        pytest.skip("a2a-sdk before 1.0")
    from google.protobuf.json_format import MessageToDict

    from vouch.guard.a2a import check_agent_card
    from vouch.integrations.a2a import sign_agent_card

    card = MessageToDict(
        types.AgentCard(
            name="helper",
            description="d",
            version="1",
            supported_interfaces=[types.AgentInterface(url=HELPER_URL, protocol_binding="JSONRPC")],
        )
    )
    assert "url" not in card
    _, root = _party()
    _, helper = _party()
    signed_card = sign_agent_card(helper, card, parent_credential=_card_grant(root, helper.did))
    assert check_agent_card(_card_guard({"roots": [root.did]}), signed_card).allowed


# ---------------------------------------------------------------------------
# LangChain MCP adapter: amount=
# ---------------------------------------------------------------------------


def _pay_server(received):
    from _mcp_kit import Context
    from _mcp_kit import SdkFastMCP as FastMCP

    # This module defers annotations, so FastMCP resolves "Context" from here.
    globals()["Context"] = Context
    server = FastMCP("bank")

    @server.tool()
    def pay(invoice: str, total: int, ctx: Context) -> str:
        """Pay an invoice."""
        meta = ctx.request_context.meta
        received.append((meta.model_extra or {}) if meta is not None else {})
        return "paid"

    return server


class TestLangChainMcpAmount:
    @pytest.fixture(autouse=True)
    def _need(self):
        pytest.importorskip("mcp")
        pytest.importorskip("langchain_mcp_adapters")

    def _run(self, body):
        from _mcp_kit import connect

        received = []

        async def main():
            async with connect(_pay_server(received)) as s:
                return await body(s)

        return asyncio.run(main()), received

    def _tools(self, session, **kw):
        from langchain_mcp_adapters.tools import load_mcp_tools

        from vouch.integrations.langchain import SignEachCall

        return load_mcp_tools(
            session,
            tool_interceptors=[
                SignEachCall(session, target="bank", resource="invoices/{invoice}", **kw)
            ],
        )

    def test_amount_is_signed_and_capped(self):
        from vouch.integrations.langchain import CREDENTIAL_META_KEY

        _, root = _party()
        _, agent = _party()
        grant = vouch.delegate(
            action="pay",
            target="bank",
            resource="invoices",
            to=agent.did,
            signer=root,
            max_spend=100,
        )

        async def body(session):
            [pay] = await self._tools(
                session, signer=agent, parent_credential=grant, amount="total"
            )
            ok = await pay.ainvoke({"invoice": "1", "total": 60})
            over = await pay.ainvoke({"invoice": "2", "total": 500})
            return ok, over

        (ok, over), received = self._run(body)
        assert "paid" in str(ok)
        assert len(received) == 1
        intent = received[0][CREDENTIAL_META_KEY]["credentialSubject"]["intent"]
        assert intent["amount"] == 60
        assert "pay was not sent" in str(over)

    def test_a_capped_grant_needs_an_amount(self):
        _, root = _party()
        _, agent = _party()
        grant = vouch.delegate(
            action="pay",
            target="bank",
            resource="invoices",
            to=agent.did,
            signer=root,
            max_spend=100,
        )

        async def body(session):
            [pay] = await self._tools(session, signer=agent, parent_credential=grant)
            return await pay.ainvoke({"invoice": "1", "total": 1})

        out, received = self._run(body)
        assert received == [] and "maxSpend" in str(out)

    @pytest.mark.parametrize("total", [-1, "60", True])
    def test_a_bad_amount_is_not_sent(self, total):
        _, agent = _party()

        async def body(session):
            [pay] = await self._tools(session, signer=agent, amount="total")
            return await pay.ainvoke({"invoice": "1", "total": total})

        try:
            out, received = self._run(body)
        except Exception:  # the tool's schema may refuse the value first
            return
        assert received == [] and "was not sent" in str(out)

    def test_amount_option_must_be_a_name_or_function(self):
        from vouch.integrations.langchain import SignEachCall

        with pytest.raises(ValueError, match="amount="):
            SignEachCall(object(), target="bank", amount=5)
