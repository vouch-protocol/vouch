"""receipts, reputation_policy and the rendezvous records read times with vouch.timefmt."""

from datetime import datetime, timedelta, timezone

import pytest

from vouch.profiles.reputation import receipts
from vouch.timefmt import ProtocolTimeError
from vouch.profiles.transport import rendezvous


def test_receipts_parse_the_strict_grammar():
    assert receipts._parse_iso("2026-04-26T10:00:00.5+02:00") == datetime(
        2026, 4, 26, 8, 0, 0, 500000, tzinfo=timezone.utc
    )
    for bad in ("2026-04-26 10:00:00Z", "2026-04-26T10:00:00", "٢026-04-26T10:00:00Z"):
        with pytest.raises(ValueError):
            receipts._parse_iso(bad)
    with pytest.raises(ProtocolTimeError):
        receipts._iso(datetime(2026, 4, 26))


def test_reputation_policy_refuses_a_naive_at():
    from vouch.profiles.reputation.policy import ReputationPolicy, evaluate_reputation

    policy = ReputationPolicy(min_composite=0.0, max_age_seconds=60)
    value = {"composite": 0.9, "dimensions": {}}
    with pytest.raises(ProtocolTimeError):
        evaluate_reputation(
            value,
            policy,
            subject="did:web:a.example.com",
            at=datetime(2026, 4, 26),
            allow_unsigned=True,
        )
    assert evaluate_reputation(
        value,
        policy,
        subject="did:web:a.example.com",
        at=datetime.now(timezone.utc),
        allow_unsigned=True,
    ).allowed


def test_reputation_snapshot_with_a_loose_valid_from_is_unusable(monkeypatch):
    import vouch.profiles.reputation.policy as rp

    monkeypatch.setattr(rp, "verify_reputation_credential", lambda v, k: (True, {}))
    from vouch.profiles.reputation.ledger import REPUTATION_CREDENTIAL_TYPE
    from vouch.profiles.reputation.policy import ReputationPolicy, evaluate_reputation

    policy = ReputationPolicy(min_composite=0.0, max_age_seconds=60)
    snapshot = {
        "type": ["VerifiableCredential", REPUTATION_CREDENTIAL_TYPE],
        "validFrom": "2026-04-26 10:00:00Z",
        "credentialSubject": {
            "id": "did:web:a.example.com",
            "score": {"composite": 0.9, "dimensions": {}},
        },
    }
    decision = evaluate_reputation(
        snapshot,
        policy,
        subject="did:web:a.example.com",
        public_key="k",
        at=datetime.now(timezone.utc),
    )
    assert not decision.allowed
    assert "snapshot has no usable validFrom" in decision.failures


def _record(expires):
    return rendezvous.RouteRecord(
        did="did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        endpoint="udp://1.2.3.4:5",
        expires=expires,
    )


def test_route_record_expiry_is_strict():
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _record(future).is_expired() is False
    assert _record("2026-01-01 00:00:00Z").is_expired() is True  # malformed counts as expired
    assert _record("2000-01-01T00:00:00Z").is_expired() is True
    with pytest.raises(ProtocolTimeError):
        _record(future).is_expired(at=datetime(2026, 1, 1))
    assert rendezvous._format_iso8601(datetime(2026, 1, 1, tzinfo=timezone.utc)) == (
        "2026-01-01T00:00:00Z"
    )
