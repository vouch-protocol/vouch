"""Tests for the budget-validator credential and reference payment verifier."""

import pytest

from vouch import Signer, generate_identity
from vouch.profiles.media.attribution import _pub_from_jwk
from vouch.profiles import budgets as bud


@pytest.fixture
def principal():
    ident = generate_identity(domain="principal.example.com")
    return ident, Signer(private_key=ident.private_key_jwk, did=ident.did)


@pytest.fixture
def credential(principal):
    _, signer = principal
    return bud.build_budget_credential(
        signer,
        subject_did="did:web:agent.example.com",
        currency="USD",
        per_transaction=100.0,
        daily=250.0,
        monthly=1000.0,
        per_counterparty={"did:web:vendor.example.com": 150.0},
    )


AGENT = "did:web:agent.example.com"
VENDOR = "did:web:vendor.example.com"
OTHER = "did:web:other.example.com"


def _ver(credential, principal):
    ident, _ = principal
    return bud.BudgetVerifier(credential, public_key=ident.public_key_jwk, agent_did=AGENT)


def test_credential_is_signed_and_verifies(principal, credential):
    ident, _ = principal
    from vouch.crypto import data_integrity

    assert credential["type"][-1] == bud.BUDGET_CREDENTIAL_TYPE
    assert data_integrity.verify_proof(credential, _pub_from_jwk(ident.public_key_jwk))


def test_per_transaction_limit(credential, principal):
    v = _ver(credential, principal)
    assert v.check_payment(50.0, currency="USD", counterparty=VENDOR).allowed is True
    over = v.check_payment(150.0, currency="USD", counterparty=VENDOR)
    assert over.allowed is False
    assert any("over_per_transaction" in r for r in over.reasons)


def test_currency_mismatch(credential, principal):
    v = _ver(credential, principal)
    bad = v.check_payment(10.0, currency="EUR")
    assert not bad.allowed
    assert any("currency_mismatch" in r for r in bad.reasons)


def test_daily_limit_with_running_tally(credential, principal):
    v = _ver(credential, principal)
    # Spend up to the daily cap across several payments.
    for _ in range(2):
        assert v.check_payment(100.0, currency="USD", counterparty=OTHER).allowed
        v.record_payment(100.0, counterparty=OTHER)
    # 200 spent, daily cap 250: a 100 payment now exceeds it.
    third = v.check_payment(100.0, currency="USD", counterparty=OTHER)
    assert not third.allowed
    assert any("over_daily" in r for r in third.reasons)
    # But a 50 payment still fits.
    assert v.check_payment(50.0, currency="USD", counterparty=OTHER).allowed


def test_per_counterparty_limit(credential, principal):
    v = _ver(credential, principal)
    vendor = "did:web:vendor.example.com"
    assert v.check_payment(100.0, counterparty=vendor, currency="USD").allowed
    v.record_payment(100.0, counterparty=vendor)
    # 100 spent with vendor, cap 150: a 100 payment exceeds the counterparty cap.
    over = v.check_payment(100.0, counterparty=vendor, currency="USD")
    assert not over.allowed
    assert any("over_counterparty" in r for r in over.reasons)


def test_mandate_within_budget(principal, credential):
    ident, _ = principal
    # An AP2-style / x402-style mandate maps onto this dict shape.
    ok_mandate = {"amount": 80.0, "currency": "USD", "payee": "did:web:vendor.example.com"}
    verdict = bud.verify_mandate_within_budget(
        credential,
        ok_mandate,
        budget_public_key=_pub_from_jwk(ident.public_key_jwk),
        agent_did=AGENT,
    )
    assert verdict.allowed, verdict.reasons

    too_big = {"amount": 500.0, "currency": "USD", "payee": "did:web:vendor.example.com"}
    bad = bud.verify_mandate_within_budget(
        credential, too_big, budget_public_key=ident.public_key_jwk, agent_did=AGENT
    )
    assert not bad.allowed
    assert any("over_per_transaction" in r for r in bad.reasons)


def test_mandate_proof_failure_detected(principal, credential):
    # A wrong key makes the budget credential proof check fail.
    other = generate_identity(domain="attacker.example.com")
    verdict = bud.verify_mandate_within_budget(
        credential,
        {"amount": 10.0, "currency": "USD"},
        budget_public_key=_pub_from_jwk(other.public_key_jwk),
        agent_did=AGENT,
    )
    assert not verdict.allowed
    assert any("budget_credential_proof_invalid" in r for r in verdict.reasons)


# ---- Wave 2 hardening -------------------------------------------------------
import math
from datetime import datetime, timedelta, timezone


def _cred(principal, **kw):
    _, signer = principal
    base = dict(subject_did=AGENT, currency="USD", per_transaction=100, daily=200, monthly=1000)
    base.update(kw)
    return bud.build_budget_credential(signer, **base)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -5, 0, True, "abc", "NaN", None, [1]])
def test_h8_bad_amounts_denied_everywhere(principal, bad):
    v = _ver(_cred(principal), principal)
    verdict = v.check_payment(bad, currency="USD")
    assert not verdict.allowed
    assert "amount_invalid" in verdict.reasons
    assert not v.check_and_record(bad, currency="USD").allowed
    with pytest.raises(ValueError):
        v.record_payment(bad)


def test_h8_nan_cannot_poison_the_tally(principal):
    v = _ver(_cred(principal), principal)
    with pytest.raises(ValueError):
        v.record_payment(float("nan"))
    assert v.check_and_record(150, currency="USD").allowed is False  # over per-transaction
    assert v.check_and_record(100, currency="USD").allowed
    assert v.check_and_record(100, currency="USD").allowed
    assert not v.check_and_record(1, currency="USD").allowed  # daily 200 reached


def test_h8_amounts_are_exact(principal):
    v = _ver(_cred(principal, per_transaction=1, daily=0.3), principal)
    for _ in range(3):
        assert v.check_and_record(0.1, currency="USD").allowed  # 0.1*3 == 0.3 exactly
    assert not v.check_and_record(0.1, currency="USD").allowed


def test_h8_builder_refuses_bad_limits(principal):
    for bad in (float("nan"), -1, 0, True):
        with pytest.raises(ValueError):
            _cred(principal, per_transaction=bad)


@pytest.mark.parametrize("amount", ["NaN", "abc", 10**400, float("inf"), {"x": 1}])
def test_h8_m8_mandate_malformed_amount_is_denial(principal, amount):
    ident, _ = principal
    verdict = bud.verify_mandate_within_budget(
        _cred(principal),
        {"amount": amount, "currency": "USD"},
        budget_public_key=ident.public_key_jwk,
        agent_did=AGENT,
    )
    assert not verdict.allowed and verdict.reasons


def test_m8_non_dict_mandate_denied(principal):
    ident, _ = principal
    v = bud.verify_mandate_within_budget(
        _cred(principal), "x", budget_public_key=ident.public_key_jwk, agent_did=AGENT
    )
    assert not v.allowed


def test_h9_key_is_required(principal):
    with pytest.raises(TypeError):
        bud.verify_mandate_within_budget(_cred(principal), {"amount": 1, "currency": "USD"})
    forged = {
        "credentialSubject": {"id": AGENT, "budget": {"currency": "USD", "perTransaction": 10**9}}
    }
    ident, _ = principal
    v = bud.verify_mandate_within_budget(
        forged,
        {"amount": 5, "currency": "USD"},
        budget_public_key=ident.public_key_jwk,
        agent_did=AGENT,
    )
    assert not v.allowed
    assert any(r.startswith("budget_credential_proof") for r in v.reasons)
    none_key = bud.verify_mandate_within_budget(
        _cred(principal), {"amount": 5, "currency": "USD"}, budget_public_key=None, agent_did=AGENT
    )
    assert not none_key.allowed


def test_l6_jwk_key_accepted(principal):
    ident, _ = principal
    ok = bud.verify_mandate_within_budget(
        _cred(principal),
        {"amount": 5, "currency": "USD"},
        budget_public_key=ident.public_key_jwk,
        agent_did=AGENT,
    )
    assert ok.allowed, ok.reasons


def test_h9_expired_and_future_credentials_denied(principal):
    ident, _ = principal
    for secs in (-3600,):
        # Builders refuse a lifetime below one second, so the inverted window
        # is written by hand and signed again with the principal's key.
        from vouch.crypto import data_integrity

        exp = _cred(principal)
        exp.pop("proof")
        start = datetime.fromisoformat(exp["validFrom"].replace("Z", "+00:00"))
        exp["validUntil"] = (start + timedelta(seconds=secs)).strftime("%Y-%m-%dT%H:%M:%SZ")
        _ident, signer = principal
        exp["proof"] = data_integrity.build_proof(
            exp, bud._raw_priv(signer), signer.verification_method_id()
        )
        v = bud.verify_mandate_within_budget(
            exp,
            {"amount": 5, "currency": "USD"},
            budget_public_key=ident.public_key_jwk,
            agent_did=AGENT,
        )
        assert not v.allowed and "budget_credential_inverted" in v.reasons
    cred = _cred(principal)
    far = datetime.now(timezone.utc) + timedelta(days=3)
    v = bud.verify_mandate_within_budget(
        cred,
        {"amount": 5, "currency": "USD"},
        budget_public_key=ident.public_key_jwk,
        agent_did=AGENT,
        now=far,
    )
    assert "budget_credential_expired" in v.reasons
    past = datetime.now(timezone.utc) - timedelta(days=3)
    v = bud.verify_mandate_within_budget(
        cred,
        {"amount": 5, "currency": "USD"},
        budget_public_key=ident.public_key_jwk,
        agent_did=AGENT,
        now=past,
    )
    assert "budget_credential_not_yet_valid" in v.reasons


def test_h9_subject_bound_to_paying_agent(principal):
    ident, _ = principal
    v = bud.verify_mandate_within_budget(
        _cred(principal),
        {"amount": 5, "currency": "USD"},
        budget_public_key=ident.public_key_jwk,
        agent_did="did:web:someone-else.example.com",
    )
    assert not v.allowed and "budget_subject_mismatch" in v.reasons
    with pytest.raises(TypeError):
        bud.verify_mandate_within_budget(
            _cred(principal),
            {"amount": 5, "currency": "USD"},
            budget_public_key=ident.public_key_jwk,
        )


def test_m6_currency_required_and_counterparty_normalised(principal):
    v = _ver(_cred(principal, per_counterparty={"acme": 50}), principal)
    assert "currency_missing" in v.check_payment(10, counterparty="acme").reasons
    assert "counterparty_required" in v.check_payment(10, currency="USD").reasons
    # spelling variants hit the same cap
    assert v.check_and_record(40, currency="USD", counterparty="acme").allowed
    over = v.check_payment(40, currency="USD", counterparty=" ACME ")
    assert not over.allowed and any("over_counterparty" in r for r in over.reasons)


def test_m7_negative_record_refused_and_atomic_check_and_record(principal):
    import threading

    v = _ver(_cred(principal, daily=100, per_transaction=10), principal)
    with pytest.raises(ValueError):
        v.record_payment(-1000)
    results = []

    def pay():
        results.append(v.check_and_record(10, currency="USD").allowed)

    threads = [threading.Thread(target=pay) for _ in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(results) == 10
