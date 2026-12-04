"""Tests for reputation policy and token attachment (Phase 4)."""

from datetime import datetime, timedelta, timezone

from vouch import Signer, generate_identity
from vouch.profiles.reputation.aggregate import ReputationScore
from vouch.profiles.reputation.ledger import build_reputation_credential
from vouch.profiles.reputation.policy import (
    ReputationPolicy,
    evaluate_reputation,
    policy_for_stakes,
    reputation_pointer,
)

AGENT = "did:web:agent.example.com"
AT = datetime(2026, 6, 17, tzinfo=timezone.utc)


def _score(composite, **dims):
    return ReputationScore(version="1.0", dimensions=dims, composite=composite, support={}, count=3)


def _svc():
    kp = generate_identity(domain="registry.example.com")
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def test_allows_when_above_thresholds():
    d = evaluate_reputation(
        _score(85, reliability=90, compliance=80), policy_for_stakes("high"), subject=AGENT
    )
    assert d.allowed is True
    assert d.composite == 85


def test_denies_on_low_composite():
    d = evaluate_reputation(_score(55), policy_for_stakes("high"), subject=AGENT)
    assert d.allowed is False
    assert any("composite" in f for f in d.failures)


def test_denies_on_low_dimension():
    d = evaluate_reputation(
        _score(90, compliance=40),
        ReputationPolicy(min_composite=50, min_dimensions={"compliance": 60}),
        subject=AGENT,
    )
    assert d.allowed is False
    assert any("compliance" in f for f in d.failures)


def test_verifies_and_evaluates_snapshot():
    kp, svc = _svc()
    snap = build_reputation_credential(svc, AGENT, _score(80, compliance=70), valid_from=AT)
    d = evaluate_reputation(
        snap, policy_for_stakes("high"), subject=AGENT, public_key=kp.public_key_jwk
    )
    assert d.allowed is True
    assert d.composite == 80


def test_tampered_snapshot_denied():
    kp, svc = _svc()
    snap = build_reputation_credential(svc, AGENT, _score(80, compliance=70), valid_from=AT)
    snap["credentialSubject"]["score"]["composite"] = 99
    d = evaluate_reputation(
        snap, policy_for_stakes("low"), subject=AGENT, public_key=kp.public_key_jwk
    )
    assert d.allowed is False
    assert any("signature" in f for f in d.failures)


def test_stale_snapshot_denied():
    kp, svc = _svc()
    old = AT - timedelta(days=30)
    snap = build_reputation_credential(svc, AGENT, _score(90), valid_from=old)
    policy = ReputationPolicy(min_composite=50, max_age_seconds=3600)
    d = evaluate_reputation(snap, policy, subject=AGENT, public_key=kp.public_key_jwk, at=AT)
    assert d.allowed is False
    assert any("stale" in f for f in d.failures)


def test_reputation_pointer_shape():
    p = reputation_pointer(registry="https://registry.example.com", record="snap-1", subject=AGENT)
    assert p["type"] == "AccountabilityRecord"
    assert p["kind"] == "reputation"
    assert p["ledger"] == "https://registry.example.com"
    assert p["record"] == "snap-1"


# ---- Wave 2 hardening -------------------------------------------------------
import pytest


def test_h10_snapshot_for_another_subject_refused():
    kp, svc = _svc()
    snap = build_reputation_credential(svc, AGENT, _score(95, compliance=90))
    d = evaluate_reputation(
        snap,
        policy_for_stakes("high"),
        subject="did:web:agent-b.example.com",
        public_key=kp.public_key_jwk,
    )
    assert d.allowed is False
    assert any("different subject" in f for f in d.failures)


def test_h10_subject_is_required():
    with pytest.raises(TypeError):
        evaluate_reputation(_score(90), policy_for_stakes("low"))
    with pytest.raises(ValueError):
        evaluate_reputation(_score(90), policy_for_stakes("low"), subject="")


def test_m9_snapshot_without_key_refused():
    kp, svc = _svc()
    snap = build_reputation_credential(svc, AGENT, _score(95, compliance=90))
    d = evaluate_reputation(snap, policy_for_stakes("low"), subject=AGENT)
    assert d.allowed is False


def test_m9_plain_dict_refused_by_default():
    forged = {"composite": 100, "dimensions": {"compliance": 100}}
    d = evaluate_reputation(forged, policy_for_stakes("high"), subject=AGENT)
    assert d.allowed is False
    assert any("unsigned" in f for f in d.failures)
    ok = evaluate_reputation(forged, policy_for_stakes("high"), subject=AGENT, allow_unsigned=True)
    assert ok.allowed is True


def test_m9_expired_snapshot_and_default_age_check():
    kp, svc = _svc()
    old = build_reputation_credential(
        svc,
        AGENT,
        _score(90, compliance=90),
        valid_from=datetime.now(timezone.utc) - timedelta(days=400),
        valid_seconds=86400,
    )
    d = evaluate_reputation(
        old, policy_for_stakes("high"), subject=AGENT, public_key=kp.public_key_jwk
    )
    assert d.allowed is False
    assert any("expired" in f for f in d.failures)
    # max age is checked against now when `at` is omitted
    stale = ReputationPolicy(min_composite=50, max_age_seconds=3600)
    fresh_but_old = build_reputation_credential(
        svc, AGENT, _score(90), valid_from=datetime.now(timezone.utc) - timedelta(days=2)
    )
    d2 = evaluate_reputation(fresh_but_old, stale, subject=AGENT, public_key=kp.public_key_jwk)
    assert d2.allowed is False and any("stale" in f for f in d2.failures)


def test_m9_future_snapshot_refused():
    kp, svc = _svc()
    fut = build_reputation_credential(
        svc, AGENT, _score(90), valid_from=datetime.now(timezone.utc) + timedelta(days=2)
    )
    d = evaluate_reputation(
        fut, ReputationPolicy(min_composite=50), subject=AGENT, public_key=kp.public_key_jwk
    )
    assert d.allowed is False


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), True, "99"])
def test_m9_non_finite_numbers_refused(bad):
    d = evaluate_reputation(
        {"composite": bad, "dimensions": {"compliance": bad}},
        policy_for_stakes("high"),
        subject=AGENT,
        allow_unsigned=True,
    )
    assert d.allowed is False
    nan_policy = ReputationPolicy(min_composite=float("nan"))
    assert evaluate_reputation(_score(1), nan_policy, subject=AGENT).allowed is False
