"""Two things about what ``require`` counts and computes.

A method's ``self`` (or a class method's ``cls``) is the object it is called
on, not an argument from the caller. So a method that takes nothing else can
keep a template with no ``{name}`` field, as it could before. Any other
argument still counts.

A ``resource=`` function gives one name, as a filled template does. A result
that holds ``*`` is refused, because a rule reads ``*`` as a pattern for many
names.
"""

from __future__ import annotations

import logging

import pytest

from _guard_kit import identity, policy
from vouch.guard import Guard, Refused, require
from vouch.guard._resource import STAR_FROM_FUNCTION, call_resource
from vouch._template import TemplateError
from vouch.replay import MemoryNonceTracker

TARGET = "files"


@pytest.fixture()
def kit():
    did, signer = identity()
    rules = [{"did": did, "allow": [{"action": "*", "resource": "**"}]}]
    guard = Guard(
        policy({"issuers": [did]}, rules, target=TARGET, checks={"revocation": False}),
        replay_store=MemoryNonceTracker(),
    )
    return guard, signer


def _signed(signer, action, resource):
    return signer.sign({"action": action, "target": TARGET, "resource": resource})


def test_a_method_with_only_self_keeps_a_fixed_template(kit, caplog):
    guard, signer = kit
    with caplog.at_level(logging.WARNING):

        class Service:
            @require(guard, resource="trash")
            def empty_trash(self, credential=None):
                return "emptied"

    assert "names none of its arguments" not in caplog.text
    assert Service().empty_trash(credential=_signed(signer, "empty_trash", "trash")) == "emptied"


def test_a_class_method_with_only_cls_keeps_a_fixed_template(kit):
    guard, signer = kit

    class Service:
        @classmethod
        @require(guard, resource="trash")
        def empty_trash(cls, credential=None):
            return "emptied"

    assert Service.empty_trash(credential=_signed(signer, "empty_trash", "trash")) == "emptied"


def test_a_method_with_another_argument_still_needs_a_named_template(kit, caplog):
    guard, signer = kit
    with caplog.at_level(logging.WARNING):

        class Service:
            @require(guard, resource="trash")
            def delete(self, path, credential=None):
                return f"deleted {path}"

    assert "'delete': the resource template 'trash' names none of its arguments" in caplog.text
    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Service().delete("a", credential=_signed(signer, "delete", "trash"))


def test_a_method_with_a_named_template_signs_its_argument(kit):
    guard, signer = kit

    class Service:
        @require(guard, resource="files/{path}")
        def delete(self, path, credential=None):
            return f"deleted {path}"

    assert Service().delete("a", credential=_signed(signer, "delete", "files/a")) == "deleted a"
    with pytest.raises(Refused):
        Service().delete("b", credential=_signed(signer, "delete", "files/a"))


def test_a_nested_function_named_self_is_not_a_method(kit, caplog):
    # Written inside a function, not a class body: its first argument comes
    # from the caller, whatever its name.
    guard, signer = kit
    with caplog.at_level(logging.WARNING):

        def make():
            @require(guard, resource="trash")
            def empty_trash(self, credential=None):
                return f"emptied {self}"

            return empty_trash

        empty_trash = make()
    assert "names none of its arguments" in caplog.text
    with pytest.raises(Refused, match="names none of the tool's arguments"):
        empty_trash("x", credential=_signed(signer, "empty_trash", "trash"))


def test_a_module_function_whose_first_argument_is_self_still_counts(kit):
    guard, signer = kit

    def empty_trash(self, credential=None):
        return f"emptied {self}"

    empty_trash.__qualname__ = "empty_trash"
    guarded = require(guard, resource="trash")(empty_trash)
    with pytest.raises(Refused, match="names none of the tool's arguments"):
        guarded("x", credential=_signed(signer, "empty_trash", "trash"))


def test_a_method_whose_first_argument_is_not_self_still_counts(kit):
    guard, signer = kit

    class Service:
        @staticmethod
        @require(guard, resource="trash")
        def empty_trash(where, credential=None):
            return f"emptied {where}"

    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Service.empty_trash("b", credential=_signed(signer, "empty_trash", "trash"))


@pytest.mark.parametrize("first", ["self", "cls"])
def test_a_staticmethod_whose_first_argument_is_named_self_or_cls_still_counts(kit, first):
    # Written in a class body, but a staticmethod: the caller passes the
    # value of its first parameter, so it is an argument whatever its name.
    guard, signer = kit
    namespace = {"require": require, "guard": guard}
    exec(  # noqa: S102 - builds the parameter name under test
        "class Store:\n"
        "    @staticmethod\n"
        "    @require(guard, resource='trash')\n"
        f"    def wipe({first}, credential=None):\n"
        f"        return 'wiped ' + {first}\n",
        namespace,
    )
    store = namespace["Store"]
    for value in ("a.txt", "everything"):
        with pytest.raises(Refused, match="names none of the tool's arguments"):
            store.wipe(value, credential=_signed(signer, "wipe", "trash"))
        with pytest.raises(Refused, match="names none of the tool's arguments"):
            store().wipe(value, credential=_signed(signer, "wipe", "trash"))


def test_a_method_called_unbound_with_another_value_for_self_counts_it(kit):
    guard, signer = kit

    class Files:
        @require(guard, resource="trash")
        def delete(self, credential=None):
            return f"deleted {self!r}"

    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Files.delete("secret", credential=_signed(signer, "delete", "trash"))
    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Files.delete(self="secret", credential=_signed(signer, "delete", "trash"))
    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Files.delete(Files, credential=_signed(signer, "delete", "trash"))
    # The real receiver, and an instance of a subclass, still pass.
    assert Files().delete(credential=_signed(signer, "delete", "trash")).startswith("deleted")

    class More(Files):
        pass

    assert More().delete(credential=_signed(signer, "delete", "trash")).startswith("deleted")


def test_a_class_method_called_with_a_value_for_cls_counts_it(kit):
    guard, signer = kit

    class Service:
        @require(guard, resource="trash")
        def empty_trash(cls, credential=None):
            return "emptied"

    # Not wrapped in classmethod, so the caller can pass any cls.
    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Service.empty_trash("x", credential=_signed(signer, "empty_trash", "trash"))
    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Service.empty_trash(Service(), credential=_signed(signer, "empty_trash", "trash"))
    assert Service.empty_trash(Service, credential=_signed(signer, "empty_trash", "trash")) == (
        "emptied"
    )

    class Other:
        pass

    with pytest.raises(Refused, match="names none of the tool's arguments"):
        Service.empty_trash(Other, credential=_signed(signer, "empty_trash", "trash"))


# ---------------------------------------------------------------------------
# A resource function's result holds no '*'
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("event", ["**", "*", "a*b"])
def test_a_function_result_with_a_star_is_refused(kit, event):
    guard, signer = kit

    @require(guard, resource=lambda a: f"calendar/{a['event']}")
    def delete_event(event, credential=None):
        return f"deleted {event}"

    with pytest.raises(Refused, match="a resource function gives one name"):
        delete_event(event, credential=_signed(signer, "delete_event", f"calendar/{event}"))


def test_a_function_result_without_a_star_is_allowed(kit):
    guard, signer = kit

    @require(guard, resource=lambda a: f"calendar/{a['event']}")
    def delete_event(event, credential=None):
        return f"deleted {event}"

    assert delete_event("x", credential=_signed(signer, "delete_event", "calendar/x")) == (
        "deleted x"
    )


def test_call_resource_says_why():
    with pytest.raises(TemplateError) as raised:
        call_resource({"event": "**"}, lambda a: f"calendar/{a['event']}")
    assert str(raised.value) == STAR_FROM_FUNCTION
    # Signing every argument takes a star as before.
    assert call_resource({"event": "**"}) == '{"event":"**"}'


def test_the_refusal_for_a_function_result_names_no_template(kit):
    from vouch.guard import Call
    from vouch.guard._engine import DETAIL_STAR_FROM_FUNCTION, DETAIL_TEMPLATE
    from vouch.guard._resource import resource_problem

    guard, signer = kit
    credential = _signed(signer, "delete_event", "calendar/*")
    star = Call(
        "delete_event", "", resource_error=resource_problem(TemplateError(STAR_FROM_FUNCTION))
    )
    decision = guard.check(credential, star)
    assert not decision.allowed
    assert decision.detail == DETAIL_STAR_FROM_FUNCTION
    assert DETAIL_TEMPLATE not in decision.detail
    # A template that does not fit still says so.
    other = Call(
        "delete_event", "", resource_error=resource_problem(TemplateError("names {event}"))
    )
    assert guard.check(credential, other).detail == f"{DETAIL_TEMPLATE}: names {{event}}"
