"""Adversarial tests for the CrewAI signing wrapper. Skips without CrewAI."""

import asyncio
import json
import warnings

import pytest

pytest.importorskip("crewai")

from vouch import Signer, generate_identity  # noqa: E402
from vouch.autosign import current_credential, reset_default_signer  # noqa: E402


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def _intent(cred):
    return cred["credentialSubject"]["intent"]


def test_tool_is_signed_under_its_name():
    from crewai.tools import tool

    from vouch.integrations.crewai import sign_tools

    @tool("Charge Invoice")
    def charge_invoice(invoice_id: str, amount: float) -> str:
        """Charge an invoice."""
        return json.dumps(_intent(current_credential()))

    [c] = sign_tools([charge_invoice], signer=_signer())
    got = json.loads(c.run(invoice_id="42", amount=1.0))
    assert got["action"] == "Charge Invoice"
    assert got["resource"] == "42"


def test_async_tool_is_signed_and_runs():
    from crewai.tools import tool

    from vouch.integrations.crewai import sign_tools

    @tool("Lookup")
    async def lookup(order_id: str) -> str:
        """Look up an order."""
        return _intent(current_credential())["action"]

    seen = []
    [lk] = sign_tools([lookup], signer=_signer(), on_signed=seen.append)
    assert asyncio.run(lk.arun(order_id="o-1")) == "Lookup"
    assert lk.run(order_id="o-2") == "Lookup"
    assert len(seen) == 2


def test_base_tool_subclass_signed_under_its_name():
    from crewai.tools import BaseTool

    from vouch.integrations.crewai import sign_tools

    class Refund(BaseTool):
        name: str = "refund"
        description: str = "Refund an order."

        def _run(self, order_id: str) -> str:
            return _intent(current_credential())["action"]

    [r] = sign_tools([Refund()], signer=_signer())
    assert r.run(order_id="o-1") == "refund"


def test_delegated_tool_outside_grant_is_not_run():
    import vouch
    from crewai.tools import tool

    from vouch.integrations.crewai import SigningRefusedError, sign_tools

    agent, boss = _signer(), _signer()
    grant = vouch.delegate(
        action="charge", target="pay", resource="invoices", to=agent.get_did(), signer=boss
    )
    ran = []

    @tool("Charge Invoice")
    def charge_invoice(invoice_id: str) -> str:
        """Charge."""
        ran.append(invoice_id)
        return "charged"

    [c] = sign_tools(
        [charge_invoice],
        signer=agent,
        parent_credential=grant,
        action="charge",
        target="pay",
        resource="invoices/{invoice_id}",
    )
    assert c.run(invoice_id="42") == "charged"
    with pytest.raises(SigningRefusedError):
        c.run(invoice_id="../payroll")
    assert ran == ["42"]


def test_autosign_signs_async_tools_and_warns_on_early_import():
    import crewai.tools as ct

    import vouch.integrations.crewai as vc

    original = ct.tool
    globals()["_early_crewai_tool"] = original
    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            vc.autosign(signer=_signer())
        assert any("_early_crewai_tool" in str(w.message) for w in caught)

        @ct.tool("Fetch")
        async def fetch(url: str) -> str:
            """Fetch."""
            return _intent(current_credential())["action"]

        assert asyncio.run(fetch.arun(url="https://x.example")) == "Fetch"
    finally:
        globals().pop("_early_crewai_tool", None)
        import sys

        for mod in list(sys.modules.values()):
            ns = getattr(mod, "__dict__", None)
            if isinstance(ns, dict):
                for k, v in list(ns.items()):
                    if k == "tool" and getattr(v, "__vouch_autosign__", False):
                        setattr(mod, k, original)
        reset_default_signer()
