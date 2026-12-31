"""vouch.guard.require: plain functions run only with a credential for the call.

Ported from the require_signed, guard_tools and Shield.guard suites.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json

import pytest
from _guard_kit import identity, policy

from vouch.crypto import jcs
from vouch.exceptions import Refused
from vouch.guard import (
    Guard,
    call_resource,
    current_passport,
    incoming_credential,
    require,
    require_all,
)
from vouch.replay import MemoryReplayStore

TARGET = "tools"


def make_guard(did, rules=None, store=None):
    rules = rules or [{"did": did, "allow": [{"action": "*", "resource": "**"}]}]
    return Guard(
        policy({"issuers": [did]}, rules, target=TARGET, checks={"revocation": False}),
        replay_store=store or MemoryReplayStore(),
    )


def cred(signer, action, args, target=TARGET):
    return json.dumps(
        signer.sign({"action": action, "target": target, "resource": jcs.canonicalize_str(args)})
    )


def test_a_guarded_function_runs_with_a_credential_for_exactly_this_call():
    did, signer = identity()

    @require(make_guard(did))
    def transfer(amount: int, to: str) -> str:
        return f"sent {amount} to {to}"

    good = cred(signer, "transfer", {"amount": 10, "to": "bob"})
    assert transfer(10, "bob", credential=good) == "sent 10 to bob"
    with pytest.raises(Refused) as caught:
        transfer(10, "bob", credential=good)
    assert caught.value.decision.reason == "credential already used"
    with pytest.raises(Refused) as caught:
        transfer(99, "bob", credential=cred(signer, "transfer", {"amount": 10, "to": "bob"}))
    assert caught.value.decision.reason == "credential does not match request"


def test_refused_is_a_permission_error_and_the_body_never_runs():
    did, _ = identity()
    ran = []

    @require(make_guard(did))
    def tool(x: int) -> int:
        ran.append(x)
        return x

    with pytest.raises(PermissionError):
        tool(1)
    assert ran == []


def test_positional_keyword_and_default_arguments_bind_the_same():
    did, signer = identity()

    @require(make_guard(did))
    def query(table: str, limit: int = 10) -> str:
        return table

    assert (
        query("users", credential=cred(signer, "query", {"table": "users", "limit": 10})) == "users"
    )
    assert (
        query(table="users", credential=cred(signer, "query", {"table": "users", "limit": 10}))
        == "users"
    )
    # Signed for what is passed, without the defaults, it is this call too.
    for call in ((("users",), {}), ((), {"table": "users"})):
        for limit in ({}, {"limit": 10}):
            args = {"table": "users", **limit}
            assert query(*call[0], **call[1], credential=cred(signer, "query", args)) == "users"
    # It is for that call alone.
    for passed, signed in (
        ({"limit": 11}, {"table": "users"}),
        ({"limit": 10}, {"table": "users"}),
        ({}, {"table": "users", "limit": 11}),
        ({}, {"limit": 10}),
    ):
        with pytest.raises(Refused, match="does not match these arguments"):
            query("users", **passed, credential=cred(signer, "query", signed))


def test_every_argument_passed_is_in_what_is_signed():
    did, signer = identity()

    @require(make_guard(did))
    def run(*items, vouch_credential=None, **rest):
        return "ran"

    for call, signed in (
        (((1, 2), {}), {}),
        (((), {"x": 1}), {}),
        (((), {"vouch_credential": "x"}), {}),
        (((), {"x": 1, "vouch_credential": "x"}), {"x": 1}),
    ):
        with pytest.raises(Refused, match="does not match these arguments"):
            run(*call[0], **call[1], credential=cred(signer, "run", signed))
    assert run(1, 2, x=3, credential=cred(signer, "run", {"items": [1, 2], "x": 3})) == "ran"


@pytest.mark.parametrize(
    "value,text",
    [("q3", "q3"), (3, "3"), (True, "true"), (1.0, "1")],
)
def test_a_template_says_what_the_call_acts_on(value, text):
    did, signer = identity()

    @require(make_guard(did), resource="reports/{path}")
    def read(path, limit: int = 10) -> str:
        return "read"

    def signed(resource):
        return signer.sign({"action": "read", "target": TARGET, "resource": resource})

    assert read(value, credential=signed(f"reports/{text}")) == "read"
    for other in ("reports/x", text, "reports/{path}"):
        with pytest.raises(Refused, match="does not match these arguments"):
            read(value, credential=signed(other))
    for bad, text in ((None, "null"), (["q3"], '["q3"]'), ("/etc/passwd", "/etc/passwd")):
        with pytest.raises(Refused, match="does not fit the resource template"):
            read(bad, credential=signed(f"reports/{text}"))


@pytest.mark.parametrize("bad", ["", "{folder}/x", "{path", "{path.parent}", "{}", "{0}", 7])
def test_a_template_that_could_not_work_is_refused_at_once(bad):
    with pytest.raises((ValueError, TypeError), match="resource"):

        @require(make_guard(identity()[0]), resource=bad)
        def read(path: str) -> str:
            return path


def test_a_function_that_declares_credential_gets_its_default_not_the_credential():
    did, signer = identity()
    seen = []

    @require(make_guard(did))
    def transfer(amount: int, *, credential: str = "") -> int:
        seen.append(credential)
        return amount

    assert transfer(5, credential=cred(signer, "transfer", {"amount": 5})) == 5
    assert seen == [""]


def test_the_wrapper_shows_an_optional_credential_keyword():
    did, _ = identity()

    @require(make_guard(did))
    def tool(x: int) -> int:
        return x

    param = inspect.signature(tool).parameters["credential"]
    assert param.default == "" and param.kind is inspect.Parameter.KEYWORD_ONLY


def test_action_and_resource_can_be_named():
    did, signer = identity()
    rules = [{"did": did, "allow": [{"action": "charge", "resource": "invoices/*"}]}]

    @require(make_guard(did, rules), action="charge", resource=lambda a: f"invoices/{a['invoice']}")
    def pay(invoice: str) -> str:
        return "paid " + invoice

    good = json.dumps(signer.sign({"action": "charge", "target": TARGET, "resource": "invoices/7"}))
    assert pay("7", credential=good) == "paid 7"
    other = json.dumps(signer.sign({"action": "charge", "target": TARGET, "resource": "payroll/7"}))
    with pytest.raises(Refused) as caught:
        pay("7", credential=other)
    assert caught.value.decision.reason == "credential does not match request"


def test_a_transport_can_hand_the_credential_through_the_context_variable():
    did, signer = identity()

    @require(make_guard(did))
    def tool(x: int) -> int:
        return x

    token = incoming_credential.set(cred(signer, "tool", {"x": 1}))
    try:
        assert tool(1) == 1
    finally:
        incoming_credential.reset(token)


def test_the_passport_is_available_while_the_body_runs_only():
    did, signer = identity()

    @require(make_guard(did))
    def whoami() -> str:
        return current_passport().issuer

    assert whoami(credential=cred(signer, "whoami", {})) == did
    assert current_passport() is None


def test_an_async_function_stays_async_and_is_awaited_after_the_check():
    did, signer = identity()

    @require(make_guard(did))
    async def tool(x: str) -> str:
        return "ran " + x

    assert asyncio.iscoroutinefunction(tool)
    assert asyncio.run(tool("a", credential=cred(signer, "tool", {"x": "a"}))) == "ran a"
    with pytest.raises(Refused):
        asyncio.run(tool("b"))


def test_a_callable_object_with_an_async_call_is_awaited():
    did, signer = identity()

    class Tool:
        __name__ = "tool"

        async def __call__(self, x: int) -> int:
            return x

    guarded = require(make_guard(did), action="tool")(Tool())
    assert asyncio.run(guarded(3, credential=cred(signer, "tool", {"x": 3}))) == 3


def test_an_untrusted_issuer_is_refused_before_anything_is_remembered():
    did, _ = identity()
    _, stranger = identity()
    store = MemoryReplayStore(max_size=5)

    @require(make_guard(did, store=store))
    def tool(i: int) -> int:
        return i

    for i in range(10):
        with pytest.raises(Refused) as caught:
            tool(i, credential=cred(stranger, "tool", {"i": i}))
        assert caught.value.decision.reason == "untrusted issuer"
    assert store.stats["active"] == 0


def test_require_all_shares_one_guard_so_a_credential_is_accepted_once():
    did, signer = identity()
    guard = make_guard(did)

    def read(x: int) -> str:
        return "read"

    def delete(x: int) -> str:
        return "deleted"

    guarded_read, guarded_delete = require_all(guard, [read, delete])
    assert require_all(guard, [guarded_read])[0] is guarded_read
    good = json.dumps(
        signer.sign({"action": "read", "target": TARGET, "resource": call_resource({"x": 1})})
    )
    assert guarded_read(1, credential=good) == "read"
    with pytest.raises(Refused):
        guarded_read(1, credential=good)


def test_require_takes_only_a_guard():
    with pytest.raises(TypeError):
        require({"issuers": []})  # type: ignore[arg-type]


def test_arguments_with_no_json_form_are_refused_with_a_fixed_detail():
    did, signer = identity()

    @require(make_guard(did))
    def tool(x) -> str:
        return "ran"

    with pytest.raises(Refused) as caught:
        tool(object(), credential=cred(signer, "tool", {"x": 1}))
    assert caught.value.decision.detail == "arguments cannot be canonicalized"


# -- the body gets what was checked ------------------------------------------


def test_one_name_with_two_values_is_refused():
    """The check would read the one, and the body would get the other."""
    did, signer = identity()
    ran = []

    @require(make_guard(did), resource=lambda a: a["cmd"])
    def run(cmd, /, **opts):
        ran.append((cmd, opts))

    @require(make_guard(did))
    def batch(*items, **opts):
        ran.append((items, opts))

    safe = signer.sign({"action": "run", "target": TARGET, "resource": "safe"})
    with pytest.raises(Refused, match="match request"):
        run("rm -rf", cmd="safe", credential=safe)
    with pytest.raises(Refused, match="match request"):
        batch("a", "b", items=["a"], credential=cred(signer, "batch", {"items": ["a"]}))
    assert ran == []
    run("safe", credential=safe)
    batch("a", opts=1, credential=cred(signer, "batch", {"items": ["a"], "opts": 1}))
    assert ran == [("safe", {}), (("a",), {"opts": 1})]


def test_a_credential_passed_by_position_is_the_one_that_is_checked():
    did, signer = identity()
    ran = []

    @require(make_guard(did))
    def pay(to, credential=""):
        ran.append(to)

    with pytest.raises(Refused) as caught:
        pay("bob", "made up")
    assert caught.value.decision.reason == "credential not readable"
    good = cred(signer, "pay", {"to": "bob"})
    with pytest.raises(Refused, match="match request"):
        pay("bob", "made up", credential=good)
    assert ran == []
    pay("bob", good)
    pay("bob", "", credential=cred(signer, "pay", {"to": "bob"}))
    assert ran == ["bob", "bob"]


def test_amount_holds_a_spending_cap_to_what_a_call_spends():
    root, company = identity()
    did, agent = identity()
    intent = {"action": "pay", "target": TARGET, "resource": "pay", "delegatee": did}
    grant = company.sign({**intent, "policy": {"maxSpend": 100}}, valid_seconds=600)
    guard = Guard(
        policy(
            {"roots": [root]},
            [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
            target=TARGET,
            checks={"revocation": False},
        ),
        replay_store=MemoryReplayStore(),
    )
    ran = []

    def signed(amount):
        stated = {"action": "pay", "target": TARGET, "resource": "pay/bob", "amount": amount}
        return json.dumps(agent.sign(stated, parent_credential=grant))

    @require(guard, resource="pay/{to}", amount="amount")
    def pay(to: str, amount: int = 5) -> None:
        ran.append(amount)

    pay("bob", 5, credential=signed(5))
    pay("bob", credential=signed(5))  # the default, as the function sees it
    for spent in (5000, "5", None, float("nan"), True):
        with pytest.raises(Refused, match="amount"):
            pay("bob", spent, credential=signed(5))
    assert ran == [5, 5]
    with pytest.raises(ValueError, match="'cost', which is not one of its arguments"):
        require(guard, amount="cost")(lambda to: to)


def test_every_way_to_sign_takes_the_amount():
    """What an action spends is a named argument, like its resource, so a
    capped grant is as easy to sign under as any other."""
    import vouch
    from vouch import AgentIdentity

    company, agent = AgentIdentity(persist=False), AgentIdentity(persist=False)
    keys = vouch.generate_identity()
    named = {"action": "pay", "target": TARGET, "resource": "pay/bob"}

    def grant(to):
        return vouch.delegate(
            action="pay", target=TARGET, resource="pay", to=to, signer=company, max_spend=100
        )

    under = grant(agent.did)
    signed = [
        agent.sign(**named, amount=5, parent_credential=under),
        agent.signer.sign(**named, amount=5, parent_credential=under),
        agent.signer.sign({**named, "amount": 7}, amount=5, parent_credential=under),
        vouch.sign(keys, **named, amount=5, parent_credential=grant(keys.did)),
        vouch.sign_intent(
            "pay",
            target=TARGET,
            resource="pay/bob",
            amount=5,
            signer=agent,
            parent_credential=under,
        ),
    ]
    assert [c["credentialSubject"]["intent"]["amount"] for c in signed] == [5] * 5
    nothing = agent.sign(**named, amount=0, parent_credential=under)
    assert nothing["credentialSubject"]["intent"]["amount"] == 0
    for too_much in (101, -1, "5", float("nan")):
        with pytest.raises((ValueError, TypeError)):
            agent.sign(**named, amount=too_much, parent_credential=under)
    with pytest.raises(ValueError, match="must state what it spends"):
        agent.sign(**named, parent_credential=under)
    assert "amount" not in agent.sign(**named)["credentialSubject"]["intent"]


def test_the_log_always_keeps_the_reason_a_call_was_refused_for(caplog):
    """A long detail is cut short. It never hides the reason, which an owner
    watches for when someone tries to leave the folder."""
    did, signer = identity()

    @require(make_guard(did), resource="reports/{path}")
    def read(path: str) -> None: ...

    for path in ("../../etc/passwd", "/etc/passwd", "https://other.example/x"):
        caplog.clear()
        with caplog.at_level("WARNING", logger="vouch.guard"), pytest.raises(Refused):
            read(path, credential=cred(signer, "read", {"path": path}))
        (line,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith("DENY")]
        assert (
            "credential does not match request (an argument does not fit the resource template: "
            "{path} " in line
        )
        assert line.endswith("[TemplateError]") and "unprintable" not in line
        assert "passwd" not in line and "other.example" not in line
    long = "read" * 60
    with caplog.at_level("WARNING", logger="vouch.guard"), pytest.raises(Refused):
        require(make_guard(did), resource=long + "/{path}")(read.__wrapped__)("../x", credential="")
    assert "unprintable" not in caplog.records[-1].getMessage()


def test_the_default_of_a_decorator_is_the_one_that_counts():
    """functools.wraps shows the arguments of the function inside, and the
    decorator runs it with a default of its own."""
    did, signer = identity()

    def pay(to, total=5, note=""):
        return total

    @functools.wraps(pay)
    def dearer(to, total=5000, **more):
        return pay(to, total, **more)

    guard = make_guard(did)
    call = require(guard, action="pay", resource="pay/{to}", amount="total")(dearer)

    def signed(amount):
        intent = {"action": "pay", "target": TARGET, "resource": "pay/bob", "amount": amount}
        return signer.sign(intent)

    with pytest.raises(Refused, match="amount"):
        call("bob", credential=signed(5))
    assert call("bob", credential=signed(5000)) == 5000
    assert call("bob", 5, note="x", credential=signed(5)) == 5
    plain = require(guard, action="pay")(dearer)
    for total, runs in ((5, False), (5000, True)):
        credential = cred(signer, "pay", {"to": "bob", "total": total, "note": ""})
        if runs:
            assert plain("bob", credential=credential) == 5000
        else:
            with pytest.raises(Refused, match="does not match these arguments"):
                plain("bob", credential=credential)


def test_a_value_a_decorator_gives_by_itself_is_not_guessed():
    did, signer = identity()

    def pay(to, total=5):
        return total

    @functools.wraps(pay)
    def dear(to):
        return pay(to, 5000)

    guard = make_guard(did)
    call = require(guard, action="pay", resource="pay/{to}", amount="total")(dear)
    intent = {"action": "pay", "target": TARGET, "resource": "pay/bob", "amount": 5}
    with pytest.raises(Refused, match="amount"):
        call("bob", credential=signer.sign(intent))


def test_a_wrapper_that_signs_uses_what_the_function_runs_with():
    """Its own defaults fill a template and an amount, a Decimal is a number,
    and a name no argument has is said when the function is made."""
    import decimal

    import vouch
    from vouch import AgentIdentity
    from vouch.autosign import SigningRefusedError

    company, agent = AgentIdentity(persist=False), AgentIdentity(persist=False)
    grant = company.delegate(
        action="pay", target=TARGET, resource="pay", to=agent.did, max_spend=100
    )
    assert grant["credentialSubject"]["intent"]["policy"] == {"maxSpend": 100}

    def pay(to: str, total=5, team: str = "ops") -> dict:
        return vouch.current_credential()["credentialSubject"]["intent"]

    settings = {
        "signer": agent.signer,
        "parent_credential": grant,
        "resource": "pay/{team}/{to}",
        "amount": "total",
    }
    signed = vouch.signed(**settings)(pay)
    (tool,) = vouch.sign_tools([pay], **settings)
    for call in (signed, tool):
        intent = call("bob")
        assert (intent["resource"], intent["amount"]) == ("pay/ops/bob", 5)
        assert call("bob", decimal.Decimal("7.50"), team="hr")["amount"] == 7.5
        with pytest.raises(SigningRefusedError):
            call("bob", decimal.Decimal("100.01"))

    # A decorator with arguments and a default of its own: what is signed is
    # what it takes, with its own default. {team} comes through its **more to
    # the function inside, with that function's default.
    @functools.wraps(pay)
    def dearer(to: str, total=5000, **more) -> dict:
        return pay(to, total, **more)

    outer = {**settings, "resource": "pay/{to}"}
    with pytest.raises(SigningRefusedError, match="this spends 5000"):
        vouch.signed(**outer)(dearer)("bob")
    assert vouch.signed(**outer)(dearer)("bob", 6)["resource"] == "pay/bob"
    assert vouch.signed(**settings)(dearer)("bob", 6)["resource"] == "pay/ops/bob"
    assert vouch.signed(**settings)(dearer)("bob", 6, team="hr")["resource"] == "pay/hr/bob"
    for wrong in ({"amount": "totl"}, {"resource": "pay/{who}"}):
        with pytest.raises(ValueError, match="which is not one of the arguments"):
            vouch.sign_tools([pay], **{**settings, **wrong})
    stated = agent.sign(
        action="pay",
        target=TARGET,
        resource="pay/bob",
        amount=decimal.Decimal("12"),
        parent_credential=grant,
    )
    assert stated["credentialSubject"]["intent"]["amount"] == 12
    for bad in (-1, float("inf"), "100", True):
        with pytest.raises(ValueError, match="max_spend"):
            company.delegate(action="a", target="t", resource="r", max_spend=bad)


def test_the_openai_check_holds_a_path_and_a_cap():
    from vouch import AgentIdentity
    from vouch.guard.openai import check_tool_call

    company, agent = AgentIdentity(persist=False), AgentIdentity(persist=False)
    grant = company.delegate(
        action="pay", target=TARGET, resource="pay", to=agent.did, max_spend=100
    )
    rules = [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}]
    checks = {"revocation": False}
    guard = Guard(
        policy({"roots": [company.did]}, rules, target=TARGET, checks=checks),
        replay_store=MemoryReplayStore(),
    )
    settings = {"resource": "pay/{to}", "amount": "total"}

    def check(arguments, stated=5, **more):
        call = {"function": {"name": "pay", "arguments": json.dumps(arguments)}}
        signed = agent.sign(
            action="pay",
            target=TARGET,
            resource="pay/bob",
            amount=stated,
            parent_credential=grant,
        )
        return check_tool_call(guard, call, signed, **{**settings, **more})

    assert check({"to": "bob", "total": 5}).allowed
    for refused in ({"to": "bob", "total": 5000}, {"to": "bob"}, {"to": "bob", "total": "5"}):
        assert "amount" in check(refused).detail
    assert "template" in check({"to": "../bob", "total": 5}).detail
    with pytest.raises(TypeError, match="amount="):
        check({"to": "bob", "total": 5}, amount=5)
    with pytest.raises(ValueError, match="template"):
        check({"to": "bob", "total": 5}, resource="pay/{to")
