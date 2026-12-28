"""One rule, asked in one place: a template with no ``{name}`` field does not
stand for a tool or a call that has arguments.

The guards and the code that signs a call both ask
``vouch._template.names_no_argument``, and every signing side says why a call
was not signed in the same words.
"""

from __future__ import annotations

import pytest

from vouch._template import (
    NOT_SIGNED_FOR_FIXED,
    fixed_resource_problem,
    names_no_argument,
)
from vouch.servers.connect import CallSigner


@pytest.mark.parametrize(
    "resource, names, said",
    [
        ("calendar", ["event"], True),
        ("calendar", {"event": "q3"}, True),
        ("*", ["event"], True),
        ("calendar/**", ["event"], True),
        # The guard's own credential argument is no argument of the tool.
        ("calendar", ["credential", "event"], True),
        ("calendar", ["credential"], False),
        # Nothing to leave out: a tool or a call with no arguments.
        ("calendar", [], False),
        ("calendar", None, False),
        # A template that names an argument, a function, and no resource at all.
        ("calendar/{event}", ["event"], False),
        ("calendar/{event}", ["other"], False),
        (lambda arguments: "calendar", ["event"], False),
        (None, ["event"], False),
        (7, ["event"], False),
    ],
)
def test_the_rule_is_the_same_for_a_tool_and_for_a_call(resource, names, said):
    assert names_no_argument(resource, names) is said
    assert (fixed_resource_problem(resource, names, "read") is not None) is said


def test_the_owner_is_shown_a_template_that_works():
    said = fixed_resource_problem("calendar/*", ["credential", "event", "day"], "read")
    assert said is not None
    assert "'read': the resource template 'calendar/*' names none of its arguments" in said
    assert "such as 'calendar/{event}', or leave resource out" in said


def _sign_each_call(**options):
    from vouch.integrations.langchain.mcp import SignEachCall
    from vouch.keys import generate_identity
    from vouch.signer import Signer

    class Session:
        async def list_tools(self):
            return type("Listed", (), {"tools": []})

    signer = Signer.from_keypair(generate_identity())
    return SignEachCall(Session(), signer=signer, target="files", **options)


def test_every_signing_side_says_it_in_the_same_words():
    published = {"resource": "calendar"}

    signing = _sign_each_call(use_published_resource=True)
    with pytest.raises(ValueError) as each_call:
        signing._resource_for("read", {"event": "q3"}, published)
    assert str(each_call.value).startswith(NOT_SIGNED_FOR_FIXED)
    assert signing._resource_for("read", {}, published) == "calendar"
    assert signing._resource_for("read", {"credential": "x"}, published) == "calendar"

    relay = CallSigner("files", {"read": published})
    with pytest.raises(ValueError) as relayed:
        relay.intent("read", {"event": "q3"})
    assert str(relayed.value) == NOT_SIGNED_FOR_FIXED
    assert relay.intent("read", {})["resource"] == "calendar"
    # The guard takes a credential argument as its own: it is no argument of the call.
    assert relay.intent("read", {"credential": "x"})["resource"] == "calendar"

    # A template the owner chose is the owner's word, as before.
    yours = CallSigner("files", {"read": {"resource": "calendar", "yours": True}})
    assert yours.intent("read", {"event": "q3"})["resource"] == "calendar"
    own = _sign_each_call(resource="calendar", use_published_resource=True)
    assert own._resource_for("read", {"event": "q3"}, published) == "calendar"
