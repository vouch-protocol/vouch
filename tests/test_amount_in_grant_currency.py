"""Under a grant whose spend cap names a currency, a signer states that
currency for an amount that names none, and for a sub-grant's cap.

The helpers that fill in ``intent.amount`` for a caller (``Signer.sign`` and
``AgentIdentity.sign`` with ``amount=``, ``AgentIdentity.delegate(max_spend=)``, the governor
and the MCP amount mapping) cannot name a currency. The core then signs the
amount in the grants' currency, so a call under a grant in INR is in INR. A
currency the caller states is kept as it is, and checked as it is.
"""

from __future__ import annotations

import pytest

from vouch import AgentIdentity, grant_chain
from vouch.verifier import verify_delegation_chain

BANK = "https://bank.example/accounts/7"
PAY = {"action": "pay", "target": "bank", "resource": BANK}
INR = {"maxSpend": 5000, "currency": "INR"}


@pytest.fixture(autouse=True)
def _no_grant_env(monkeypatch):
    monkeypatch.delenv("VOUCH_GRANT", raising=False)


class Rupees:
    """root grants pay to a, capped at 5000 INR."""

    def __init__(self) -> None:
        self.root, self.a, self.b = (AgentIdentity(persist=False) for _ in range(3))
        self.grant = self.root._signer.sign(
            intent=dict(PAY, delegatee=self.a.did, policy=dict(INR)), valid_seconds=3600
        )

    def verdict(self, credential):
        return verify_delegation_chain(credential, trusted_root=[self.root.did])


def _intent(credential):
    return credential["credentialSubject"]["intent"]


def test_an_amount_with_no_currency_is_signed_in_the_grant_currency():
    world = Rupees()
    for made in (
        world.a.sign(dict(PAY), amount=10, parent_credential=world.grant),
        world.a._signer.sign(intent=dict(PAY), amount=10, parent_credential=world.grant),
        world.a.sign(dict(PAY, amount=10), parent_credential=world.grant),
    ):
        assert _intent(made)["currency"] == "INR"
        assert world.verdict(made) is None


def test_a_sub_grant_cap_keeps_the_grant_currency():
    world = Rupees()
    sub = world.a.delegate(to=world.b.did, max_spend=100, parent_credential=world.grant, **PAY)
    assert _intent(sub)["policy"] == {"maxSpend": 100, "currency": "INR"}
    chain = grant_chain(world.grant, sub)
    made = world.b.sign(dict(PAY), amount=40, parent_credential=chain)
    assert _intent(made)["currency"] == "INR"
    assert world.verdict(made) is None
    with pytest.raises(ValueError, match="this spends 400"):
        world.b.sign(dict(PAY), amount=400, parent_credential=chain)


@pytest.mark.parametrize("currency", ["USD", "inr", None])
def test_a_currency_the_caller_states_is_kept_and_refused(currency):
    world = Rupees()
    with pytest.raises(ValueError, match="currency_mismatch"):
        world.a.sign(dict(PAY, amount=10, currency=currency), parent_credential=world.grant)


def test_a_grant_with_no_currency_adds_none():
    world = Rupees()
    plain = world.root._signer.sign(
        intent=dict(PAY, delegatee=world.a.did, policy={"maxSpend": 5000}), valid_seconds=3600
    )
    made = world.a.sign(dict(PAY), amount=10, parent_credential=plain)
    assert "currency" not in _intent(made)


def test_an_action_outside_the_grant_is_refused_for_that_not_its_currency():
    world = Rupees()
    with pytest.raises(ValueError) as refused:
        world.a.sign(dict(PAY, action="steal"), amount=10, parent_credential=world.grant)
    assert "non-expansion" in str(refused.value)
    assert "currency_mismatch" not in str(refused.value)
