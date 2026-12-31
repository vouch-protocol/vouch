"""Adversarial tests for the agent-side signing core (vouch.autosign).

Each test pins one property of the tool-call signing wrappers:

* a call made under a delegation grant is signed for its own arguments and is
  not run when it reaches outside the grant (it never runs unsigned);
* ``async def`` tools stay coroutine functions and are signed when awaited;
* positional and keyword calls bind the same arguments;
* the current credential never outlives a failed signing;
* a tool body sees only the credential signed for its call;
* nothing passes through ``sign_tools`` unsigned;
* autosign() says when a module took the decorator before it ran.
"""

import asyncio
import types
import warnings

import pytest

import vouch
import vouch.autosign as autosign
from vouch import Signer, Verifier, generate_identity
from vouch.autosign import current_credential, sign_tools, reset_default_signer, signed


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


@pytest.fixture
def agent():
    return _signer()


@pytest.fixture
def company():
    return _signer()


@pytest.fixture
def no_identity(monkeypatch, tmp_path):
    """No identity anywhere: env cleared, empty keystore, no auto identity."""
    for name in ("VOUCH_PRIVATE_KEY", "VOUCH_DID", "VOUCH_AUTO_IDENTITY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    reset_default_signer()
    yield
    reset_default_signer()


def _grant(company, agent, resource="invoices/42"):
    return vouch.delegate(
        action="pay", target="bank", resource=resource, to=agent.get_did(), signer=company
    )


def _intent(cred):
    return cred["credentialSubject"]["intent"]


# ---------------------------------------------------------------------------
# H4: delegated calls are signed for themselves, and refused outside the grant
# ---------------------------------------------------------------------------


class TestDelegatedCalls:
    def test_out_of_grant_call_is_not_run(self, agent, company):
        grant = _grant(company, agent)
        ran = []

        def pay(invoice: str, amount: int) -> str:
            ran.append(invoice)
            return "paid"

        [p] = sign_tools(
            [pay], signer=agent, parent_credential=grant, resource="invoices/{invoice}"
        )
        with pytest.raises(autosign.SigningRefusedError):
            p(invoice="999", amount=10**6)
        assert ran == []

    def test_resource_comes_from_the_call_not_the_grant(self, agent, company):
        grant = _grant(company, agent, resource="invoices")
        seen = []

        def pay(invoice: str) -> str:
            return "paid"

        [p] = sign_tools(
            [pay],
            signer=agent,
            parent_credential=grant,
            resource="invoices/{invoice}",
            on_signed=seen.append,
        )
        p(invoice="42")
        assert _intent(seen[0])["resource"] == "invoices/42"
        assert _intent(seen[0])["resource"] != "invoices"

    def test_no_derivable_resource_is_refused_not_widened(self, agent, company):
        """Without resource=, a call whose arguments name no resource is not
        signed for the grant's whole scope."""
        grant = _grant(company, agent)
        ran = []

        def pay(invoice: str) -> str:
            ran.append(1)
            return "paid"

        [p] = sign_tools([pay], signer=agent, parent_credential=grant)
        with pytest.raises(autosign.SigningRefusedError, match="resource="):
            p(invoice="42")
        assert ran == []

    def test_other_action_under_grant_is_not_run(self, agent, company):
        grant = _grant(company, agent)
        ran = []

        def refund(invoice: str) -> str:
            ran.append(1)
            return "refunded"

        [r] = sign_tools(
            [refund], signer=agent, parent_credential=grant, resource="invoices/{invoice}"
        )
        with pytest.raises(autosign.SigningRefusedError):
            r(invoice="42")
        assert ran == []

    def test_delegated_call_without_identity_is_not_run(self, company, no_identity):
        other = _signer()
        grant = _grant(company, other)
        ran = []

        @signed(action="pay", target="bank", resource="invoices/42", parent_credential=grant)
        def pay():
            ran.append(1)

        with pytest.raises(autosign.SigningRefusedError, match="no identity"):
            pay()
        assert ran == []

    def test_async_out_of_grant_call_is_not_run(self, agent, company):
        grant = _grant(company, agent)
        ran = []

        async def pay(invoice: str) -> str:
            ran.append(1)
            return "paid"

        [p] = sign_tools(
            [pay], signer=agent, parent_credential=grant, resource="invoices/{invoice}"
        )
        with pytest.raises(autosign.SigningRefusedError):
            asyncio.run(p(invoice="7"))
        assert ran == []

    def test_grant_applies_to_an_already_signed_tool(self, agent, company):
        """A tool signed earlier (by @signed or an autosign()-ed decorator)
        still honours a grant given to sign_tools() later."""
        grant = _grant(company, agent)
        ran = []

        @signed(signer=agent)
        def refund(invoice: str) -> str:
            ran.append(1)
            return "refunded"

        [r] = sign_tools(
            [refund], signer=agent, parent_credential=grant, resource="invoices/{invoice}"
        )
        with pytest.raises(autosign.SigningRefusedError):
            r(invoice="42")
        assert ran == []
        assert sign_tools([r])[0] is r  # no options: idempotent

    def test_in_grant_call_verifies_with_its_chain(self, agent, company):
        grant = _grant(company, agent, resource="invoices")
        seen = []

        def pay(invoice: str) -> str:
            return "paid"

        [p] = sign_tools(
            [pay],
            signer=agent,
            parent_credential=grant,
            resource="invoices/{invoice}",
            on_signed=seen.append,
        )
        assert p("42") == "paid"
        ok, passport = Verifier.verify(
            seen[0],
            agent.get_public_key_multikey(),
            trusted_root={company.get_did(): company.get_public_key_multikey()},
        )
        assert ok, getattr(passport, "reason", None)


# ---------------------------------------------------------------------------
# M5: async tools are signed and keep working
# ---------------------------------------------------------------------------


class TestAsyncTools:
    def test_signed_async_stays_a_coroutine_function_and_runs(self, agent):
        @signed(signer=agent)
        async def lookup(query: str) -> str:
            cred = current_credential()
            return _intent(cred)["action"] if cred else "unsigned"

        import inspect

        assert inspect.iscoroutinefunction(lookup)
        assert asyncio.run(lookup(query="x")) == "lookup"

    def test_protect_async_is_signed(self, agent):
        seen = []

        async def fetch(url: str) -> str:
            return "body ran"

        [f] = sign_tools([fetch], signer=agent, on_signed=seen.append)
        assert asyncio.run(f(url="https://api.example.com")) == "body ran"
        assert _intent(seen[0])["action"] == "fetch"
        assert _intent(seen[0])["target"] == "https://api.example.com"

    def test_async_callable_object_stays_async(self, agent):
        class Tool:
            __name__ = "tool_obj"

            async def __call__(self, x: int) -> int:
                return x + 1

        wrapped = signed(Tool(), signer=agent)
        import inspect

        # Frameworks pick sync or async dispatch by this check.
        assert inspect.iscoroutinefunction(wrapped)
        assert asyncio.run(wrapped(1)) == 2


# ---------------------------------------------------------------------------
# M6: positional arguments bind by parameter name
# ---------------------------------------------------------------------------


class TestPositionalBinding:
    def test_positional_and_keyword_calls_sign_the_same_resource(self, agent):
        seen = []

        def charge(invoice_id: str, amount: float) -> str:
            return "ok"

        [c] = sign_tools([charge], signer=agent, on_signed=seen.append)
        c("inv-1", 5.0)
        c(invoice_id="inv-1", amount=5.0)
        assert _intent(seen[0])["resource"] == "inv-1"
        assert _intent(seen[0]) == _intent(seen[1])

    def test_positional_target(self, agent):
        seen = []

        def call(url: str) -> str:
            return "ok"

        [c] = sign_tools([call], signer=agent, on_signed=seen.append)
        c("https://api.example.com/x")
        assert _intent(seen[0])["target"] == "https://api.example.com/x"

    def test_call_arguments_names_everything(self):
        def f(a, b=2, *rest, c, **more):
            return None

        got = autosign.call_arguments(f, (1, 3, 4), {"c": 5, "d": 6, "vouch_credential": "x"})
        assert got == {"a": 1, "b": 3, "rest": [4], "c": 5, "d": 6}

    def test_template_cannot_reach_attributes(self):
        # Only plain {name} fields are filled; attribute access is left as text.
        assert autosign.fill_template("x/{a.__class__}", {"a": "s"}) == "x/{a.__class__}"
        assert autosign.fill_template("inv/{a}", {"a": 7}) == "inv/7"
        with pytest.raises(ValueError):
            autosign.fill_template("inv/{missing}", {"a": 7})


# ---------------------------------------------------------------------------
# L1: the current credential never outlives a failed signing
# ---------------------------------------------------------------------------


class TestStaleCredential:
    def test_failed_signing_clears_previous_credential(self, agent):
        def resource(args):
            if args["n"] == 2:
                raise RuntimeError("cannot name the resource")
            return f"r/{args['n']}"

        seen_in_body = []

        def step(n: int) -> None:
            seen_in_body.append(current_credential())

        [s] = sign_tools([step], signer=agent, resource=resource)
        s(1)
        assert current_credential() is not None
        with pytest.raises(autosign.SigningRefusedError, match="cannot name the resource"):
            s(2)  # signing fails (no parent): the call does not run
        assert seen_in_body[0] is not None and len(seen_in_body) == 1
        assert current_credential() is None

    def test_sign_intent_without_identity_clears(self, agent, no_identity):
        autosign.sign_intent("a", signer=agent)
        assert current_credential() is not None
        assert autosign.sign_intent("b") is None
        assert current_credential() is None

    def test_refused_delegated_call_leaves_no_credential(self, agent, company):
        grant = _grant(company, agent)
        autosign.sign_intent("earlier", signer=agent)

        def pay(invoice: str) -> None:
            return None

        [p] = sign_tools(
            [pay], signer=agent, parent_credential=grant, resource="invoices/{invoice}"
        )
        with pytest.raises(autosign.SigningRefusedError):
            p(invoice="nope")
        assert current_credential() is None


# ---------------------------------------------------------------------------
# The body sees only its own credential; nothing passes protect unsigned
# ---------------------------------------------------------------------------


class TestInjectionAndCoverage:
    def test_caller_supplied_vouch_credential_is_replaced(self, agent):
        forged = {"forged": True}

        @signed(signer=agent)
        def tool(x: int, vouch_credential=None):
            return vouch_credential

        got = tool(1, vouch_credential=forged)
        assert got is not forged
        assert got == current_credential()
        got = tool(1, forged)  # positionally, too
        assert got is not forged and got["proof"]

    def test_protect_refuses_what_it_cannot_sign(self, agent):
        with pytest.raises(TypeError):
            sign_tools([object()], signer=agent)

    def test_on_signed_gets_each_credential(self, agent):
        seen = []

        def a(x: int) -> int:
            return x

        [w] = sign_tools([a], signer=agent, on_signed=seen.append)
        w(1)
        w(2)
        assert len(seen) == 2 and seen[0] is not seen[1]


# ---------------------------------------------------------------------------
# autosign(): warn about early imports, switch the framework's own aliases
# ---------------------------------------------------------------------------


class TestAutosignImports:
    def _framework(self, name):
        import sys

        def tool(fn=None, *args, **kwargs):
            def make(f):
                obj = types.SimpleNamespace(func=f, name=getattr(f, "__name__", "t"), kind="tool")
                return obj

            if callable(fn):
                return make(fn)
            return make

        fw = types.ModuleType(name)
        fw.tool = tool
        alias = types.ModuleType(name + ".reexport")
        alias.tool = tool
        user = types.ModuleType("user_agent_module_" + name)
        user.tool = tool
        for m in (fw, alias, user):
            sys.modules[m.__name__] = m
        return fw, alias, user, tool

    def test_warns_about_a_module_that_imported_the_decorator_first(self, agent):
        import sys

        fw, alias, user, original = self._framework("fakefw_one")
        try:
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                autosign.install_decorator_autosign(
                    fw,
                    "tool",
                    signer=agent,
                    wrap_tool=lambda t: t,
                    is_tool=lambda o: getattr(o, "kind", None) == "tool",
                    family=("fakefw_one",),
                )
            texts = [str(w.message) for w in caught]
            assert any("user_agent_module_fakefw_one.tool" in t for t in texts)
            # The framework's own re-export is switched; the user's is left alone.
            assert alias.tool is fw.tool and fw.tool is not original
            assert user.tool is original
        finally:
            for n in ("fakefw_one", "fakefw_one.reexport", "user_agent_module_fakefw_one"):
                sys.modules.pop(n, None)

    def test_register_function_signs_under_the_registered_name(self, agent):
        mod = types.ModuleType("fake_autogen")
        registry = {}

        def register_function(fn, *, name=None, **_):
            registry[name or fn.__name__] = fn

        mod.register_function = register_function
        autosign.install_callable_arg_autosign(
            mod, "register_function", signer=agent, action_kwarg="name"
        )

        def charge(invoice_id: str):
            return current_credential()

        mod.register_function(charge, name="charge_invoice")
        assert _intent(registry["charge_invoice"]("42"))["action"] == "charge_invoice"


# -- templates that cannot be filled -----------------------------------------


def test_a_template_no_call_could_fill_is_refused_when_the_function_is_made():
    for bad in ("{a}{b}", "reports/{nam}"):
        for setting in ("resource", "target"):
            with pytest.raises(ValueError, match="template|nothing stands between"):
                signed(**{setting: bad})(lambda a, b: a)
    # A function that takes anything may be given that name by its caller.
    signed(resource="reports/{nam}")(lambda **kw: kw)


def test_a_value_that_does_not_fit_refuses_the_call():
    """With no grant too, a value the template cannot take refuses the call,
    as ``sign_tools`` does: it is never signed for something else. Before: it
    ran, signed for what it would be signed for without the template."""
    seen = []

    @signed(signer=_signer(), resource="reports/{path}", target="files")
    def read(path: str) -> str:
        seen.append(current_credential())
        return path

    with pytest.raises(autosign.SigningRefusedError, match=r"read was not run: .*\{path\} has a"):
        read("../payroll")
    assert seen == [] and current_credential() is None
