"""A guarded function that takes arguments needs a template that names one.

A template with no ``{name}`` in it, such as ``"trash"``, would let one
credential stand for calls with any arguments. So ``require`` and OpenAI's
``check_tool_call`` refuse a call with arguments under such a template, as
the MCP guards do. The program still starts, and the log says why.
"""

from __future__ import annotations

import asyncio
import json
import logging

import pytest
from _guard_kit import identity, policy

from vouch.exceptions import Refused
from vouch.guard import Guard, require
from vouch.guard.openai import check_tool_call
from vouch.replay import MemoryNonceTracker

TARGET = "files"
NAMES_NONE = "names none of the tool's arguments"


def make_guard(did):
    rules = [{"did": did, "allow": [{"action": "*", "resource": "**"}]}]
    return Guard(
        policy({"issuers": [did]}, rules, target=TARGET, checks={"revocation": False}),
        replay_store=MemoryNonceTracker(),
    )


def signed(signer, action, resource):
    return signer.sign({"action": action, "target": TARGET, "resource": resource})


def refusal(call, *args, **kwargs):
    with pytest.raises(Refused) as caught:
        call(*args, **kwargs)
    return caught.value.decision


def test_a_function_that_takes_arguments_starts_and_refuses_each_call(caplog):
    did, signer = identity()
    ran = []

    with caplog.at_level(logging.WARNING, logger="vouch.guard"):

        @require(make_guard(did), resource="trash")
        def delete_file(path: str = "today") -> str:
            ran.append(path)
            return f"deleted {path}"

    # The owner hears why, with a template that works.
    assert "names none of its arguments, so one credential" in caplog.text
    assert "such as 'trash/{path}', or leave" in caplog.text
    assert "Every call to it is refused" in caplog.text

    for args in (("/etc/important",), ()):
        said = refusal(delete_file, *args, credential=signed(signer, "delete_file", "trash"))
        assert said.reason == "credential does not match request"
        assert NAMES_NONE in said.detail
    said = refusal(delete_file, path="x", credential=signed(signer, "delete_file", "trash"))
    assert NAMES_NONE in said.detail
    assert ran == []


def test_a_function_with_no_arguments_may_have_a_fixed_template(caplog):
    did, signer = identity()
    other, stranger = identity()
    guard = make_guard(did)

    with caplog.at_level(logging.WARNING, logger="vouch.guard"):

        @require(guard, resource="trash/status")
        def status() -> str:
            return "empty"

    assert caplog.text == ""
    good = signed(signer, "status", "trash/status")
    assert status(credential=good) == "empty"
    # Used once, from a signer the policy trusts, for this resource.
    assert refusal(status, credential=good).reason == "credential already used"
    assert not refusal(status, credential=signed(stranger, "status", "trash/status")).allowed
    wrong = refusal(status, credential=signed(signer, "status", "trash/other"))
    assert wrong.reason == "credential does not match request"
    tampered = signed(signer, "status", "trash/other")
    tampered["credentialSubject"]["intent"]["resource"] = "trash/status"
    assert not refusal(status, credential=tampered).allowed


def test_a_function_that_takes_any_keyword_is_checked_call_by_call(caplog):
    did, signer = identity()
    ran = []

    with caplog.at_level(logging.WARNING, logger="vouch.guard"):

        @require(make_guard(did), resource="trash")
        def sweep(**options):
            ran.append(options)
            return "swept"

    # What it takes is not known until a call comes.
    assert caplog.text == ""
    assert sweep(credential=signed(signer, "sweep", "trash")) == "swept"
    said = refusal(sweep, path="/etc", credential=signed(signer, "sweep", "trash"))
    assert said.reason == "credential does not match request"
    assert NAMES_NONE in said.detail
    assert ran == [{}]


def test_an_async_function_keeps_the_same_rule():
    did, signer = identity()
    ran = []

    @require(make_guard(did), resource="trash")
    async def delete_file(path: str) -> str:
        ran.append(path)
        return path

    async def call():
        return await delete_file(
            "/etc/important", credential=signed(signer, "delete_file", "trash")
        )

    with pytest.raises(Refused) as caught:
        asyncio.run(call())
    assert NAMES_NONE in caught.value.decision.detail
    assert ran == []


def test_a_template_that_names_an_argument_and_a_function_of_them_work_as_before():
    did, signer = identity()
    guard = make_guard(did)

    @require(guard, resource="trash/{path}")
    def delete_file(path: str) -> str:
        return f"deleted {path}"

    assert delete_file("a", credential=signed(signer, "delete_file", "trash/a")) == "deleted a"

    # A function is the owner's own code: it says what the call acts on.
    @require(guard, action="empty", resource=lambda args: "trash")
    def empty_trash(older_than: int) -> str:
        return "emptied"

    assert empty_trash(7, credential=signed(signer, "empty", "trash")) == "emptied"


def test_the_openai_check_refuses_arguments_under_a_fixed_template():
    did, signer = identity()
    guard = make_guard(did)

    def check(arguments, resource="trash"):
        call = {"function": {"name": "delete_file", "arguments": json.dumps(arguments)}}
        return check_tool_call(
            guard, call, signed(signer, "delete_file", "trash"), resource=resource
        )

    said = check({"path": "/etc/important"})
    assert not said.allowed and said.reason == "credential does not match request"
    assert NAMES_NONE in said.detail
    # A call with no arguments has nothing a credential leaves out.
    assert check({}).allowed
    # A template that names the argument holds the call to it.
    assert not check({"path": "a"}, resource="trash/{path}").allowed
    call = {"function": {"name": "delete_file", "arguments": json.dumps({"path": "a"})}}
    fits = signed(signer, "delete_file", "trash/a")
    assert check_tool_call(guard, call, fits, resource="trash/{path}").allowed
    assert not check_tool_call(guard, call, fits, resource="trash/{path}").allowed
