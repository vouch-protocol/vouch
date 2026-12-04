"""vouch.guard.require: plain functions run only with a credential for the call.

Ported from the require_signed, guard_tools and Shield.guard suites.
"""

from __future__ import annotations

import asyncio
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
from vouch.replay import MemoryNonceTracker

TARGET = "tools"


def make_guard(did, rules=None, store=None):
    rules = rules or [{"did": did, "allow": [{"action": "*", "resource": "**"}]}]
    return Guard(
        policy({"issuers": [did]}, rules, target=TARGET, checks={"revocation": False}),
        replay_store=store or MemoryNonceTracker(),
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
    with pytest.raises(Refused):
        query("users", credential=cred(signer, "query", {"table": "users"}))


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
        return current_passport().iss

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
    store = MemoryNonceTracker(max_size=5)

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
