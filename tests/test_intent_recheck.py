"""Tests for event-triggered intent recheck (seal freshness bound to the action)."""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.heartbeat.intent import (
    REASON_INTENT_SEAL_EXPIRED,
    REASON_INTENT_SEAL_MISSING,
    REASON_INTENT_SEAL_STALE,
    TIER_CRITICAL,
    TIER_HIGH,
    TIER_ROUTINE,
    default_requirement,
    reference_requirement,
    pulse_window,
    seal_timestamp,
    verify_intent_freshness,
)
from vouch.profiles.reasoning import (
    LocalEscrow,
    reseal_intent,
    build_justification,
    check_reasoned_action,
    evidence_anchor,
    justification_digest,
    sign_reasoned_action,
)


def _identity(domain: str = "agent.example.com"):
    kp = generate_identity(domain=domain)
    return kp, Signer.from_keypair(kp)


USER_MSG = {"from": "did:web:alice.example", "text": "move $500 to savings"}
INTENT = {"action": "transfer_funds", "target": "account:9911", "resource": "/v1/xfer"}

PULSE = datetime(2026, 8, 2, 10, 0, 0, tzinfo=timezone.utc)  # last heartbeat boundary
INTERVAL = 60

ESCROW_KP, ESCROW_SIGNER = _identity("escrow.example.com")
ESCROW = LocalEscrow(ESCROW_SIGNER)
ESCROW_PUB = ESCROW_KP.public_key_jwk
ESCROW_MLDSA = ESCROW_SIGNER.public_key_mldsa_multikey()
# Both proofs on every record: the real post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default


def _anchor():
    return evidence_anchor("user asked", ref="msg:1", evidence=USER_MSG, anchor_type="user_message")


def _justification(level=TIER_HIGH):
    return build_justification(INTENT, [_anchor()], commitment_level=level)


def _sealed_action(signer, sealed_at, exec_at, level=TIER_HIGH):
    """A credential whose seal the escrow witnessed at ``sealed_at``."""
    justification = _justification(level)
    receipt = ESCROW.deposit(
        agent_did=signer.get_did(),
        committed_digest=justification_digest(justification),
        deposited_at=sealed_at,
    )
    return sign_reasoned_action(
        signer,
        intent=INTENT,
        justification=justification,
        escrow_receipt=receipt,
        valid_from=exec_at,
        sealed_at=sealed_at,
    )


def _check(cred, tier, last_pulse, now):
    return verify_intent_freshness(
        cred,
        tier,
        last_pulse,
        escrow_public_key=ESCROW_PUB,
        escrow_mldsa_public_key=ESCROW_MLDSA,
        now=now,
    )


def _check_action(cred, kp, signer, now):
    return check_reasoned_action(
        cred,
        kp.public_key_jwk,
        escrow_public_key=ESCROW_PUB,
        mldsa_public_key=signer.public_key_mldsa_multikey(),
        escrow_mldsa_public_key=ESCROW_MLDSA,
        now=now,
    )


class TestPulseWindow:
    def test_inside_window(self):
        w = pulse_window(PULSE, INTERVAL, PULSE + timedelta(seconds=30))
        assert w.in_window and not w.in_gap

    def test_in_gap_past_boundary(self):
        w = pulse_window(PULSE, INTERVAL, PULSE + timedelta(seconds=120))
        assert w.in_gap and not w.in_window


class TestIntentFreshnessMatrix:
    def test_fresh_seal_in_window_accepts(self):
        kp, signer = _identity()
        cred = _sealed_action(
            signer, PULSE + timedelta(seconds=10), PULSE + timedelta(seconds=20), TIER_HIGH
        )
        now = PULSE + timedelta(seconds=20)
        assert _check(cred, TIER_HIGH, "2026-08-02T10:00:00Z", now) is None
        # signature and commitment still verify independently
        assert _check_action(cred, kp, signer, now) is None

    def test_stale_seal_in_gap_rejects(self):
        # attacker times the action: sealed before the pulse, executed after it
        _, signer = _identity()
        cred = _sealed_action(
            signer, PULSE - timedelta(seconds=10), PULSE + timedelta(seconds=20), TIER_HIGH
        )
        reason = _check(cred, TIER_HIGH, "2026-08-02T10:00:00Z", PULSE + timedelta(seconds=20))
        assert reason == (
            "intent_seal_stale:sealed_at=2026-08-02T09:59:50Z,last_pulse=2026-08-02T10:00:00Z"
        )
        assert reason.startswith(REASON_INTENT_SEAL_STALE)

    def test_fresh_reseal_in_gap_accepts(self):
        # executed deep in a later interval, but resealed at that moment
        kp, signer = _identity()
        now = datetime(2026, 8, 2, 10, 5, 0, tzinfo=timezone.utc)
        cred = reseal_intent(
            signer,
            intent=INTENT,
            anchors=[_anchor()],
            commitment_level=TIER_HIGH,
            now=now,
            escrow=ESCROW,
        )
        # last pulse advanced to 10:05:00
        assert _check(cred, TIER_HIGH, "2026-08-02T10:05:00Z", now) is None
        assert _check_action(cred, kp, signer, now) is None
        assert seal_timestamp(cred) == "2026-08-02T10:05:00Z"

    def test_non_sensitive_tier_ignores_stale_seal(self):
        _, signer = _identity()
        cred = _sealed_action(
            signer, PULSE - timedelta(seconds=10), PULSE + timedelta(seconds=20), TIER_ROUTINE
        )
        assert _check(cred, TIER_ROUTINE, "2026-08-02T10:00:00Z", PULSE) is None

    def test_sensitive_tier_without_seal_is_missing(self):
        _, signer = _identity()
        cred = sign_reasoned_action(
            signer,
            intent=INTENT,
            justification=_justification(TIER_HIGH),
            valid_from=PULSE + timedelta(seconds=20),
        )
        reason = _check(cred, TIER_HIGH, "2026-08-02T10:00:00Z", PULSE + timedelta(seconds=20))
        assert reason == f"{REASON_INTENT_SEAL_MISSING}:tier=3"

    def test_expired_within_window_rejects(self):
        # critical tier with the reference 60s max age; sealed within the
        # window but too old
        _, signer = _identity()
        pulse = datetime(2026, 8, 2, 10, 0, 0, tzinfo=timezone.utc)
        cred = _sealed_action(
            signer, pulse + timedelta(seconds=5), pulse + timedelta(seconds=90), TIER_CRITICAL
        )
        reason = verify_intent_freshness(
            cred,
            TIER_CRITICAL,
            "2026-08-02T10:00:00Z",
            requirement=reference_requirement(TIER_CRITICAL),
            escrow_public_key=ESCROW_PUB,
            escrow_mldsa_public_key=ESCROW_MLDSA,
            now=pulse + timedelta(seconds=90),
        )
        assert reason is not None and reason.startswith(REASON_INTENT_SEAL_EXPIRED)

    def test_a_max_age_applies_only_when_the_deployment_sets_one(self):
        _, signer = _identity()
        pulse = datetime(2026, 8, 2, 10, 0, 0, tzinfo=timezone.utc)
        cred = _sealed_action(
            signer, pulse + timedelta(seconds=5), pulse + timedelta(seconds=90), TIER_CRITICAL
        )
        assert (
            _check(cred, TIER_CRITICAL, "2026-08-02T10:00:00Z", pulse + timedelta(seconds=90))
            is None
        )


class TestAdversarialTiming:
    def test_action_timed_mid_interval_still_hits_the_seal(self):
        # A sophisticated actor seals a benign-looking intent at the start of an
        # interval, then waits and fires the sensitive action after the boundary,
        # hoping the heartbeat gap hides it. The recheck still rejects it.
        _, signer = _identity()
        for offset in range(65, 600, 45):  # sweep several gap positions
            sealed = PULSE - timedelta(seconds=5)
            exec_at = PULSE + timedelta(seconds=offset)
            # the last pulse boundary the attacker's clock has crossed by exec_at
            crossed = PULSE + timedelta(seconds=(offset // INTERVAL) * INTERVAL)
            cred = _sealed_action(signer, sealed, exec_at, TIER_HIGH)
            reason = _check(cred, TIER_HIGH, crossed.strftime("%Y-%m-%dT%H:%M:%SZ"), exec_at)
            assert reason is not None and reason.startswith(REASON_INTENT_SEAL_STALE)

    def test_policy_default_bands(self):
        assert not default_requirement(TIER_ROUTINE).require_fresh_seal
        assert default_requirement(TIER_HIGH).require_fresh_seal
        assert default_requirement(TIER_HIGH).max_age_seconds is None
        assert default_requirement(TIER_CRITICAL).require_fresh_seal
        assert default_requirement(TIER_CRITICAL).max_age_seconds is None
        assert reference_requirement(TIER_HIGH).max_age_seconds == 300
        assert reference_requirement(TIER_CRITICAL).max_age_seconds == 60
        assert reference_requirement(TIER_ROUTINE) == default_requirement(TIER_ROUTINE)


# ---- Wave 2 hardening -------------------------------------------------------
def _w2_setup():
    from datetime import datetime, timedelta, timezone

    from vouch import Signer, generate_identity
    from vouch.profiles.reasoning import (
        LocalEscrow,
        build_justification,
        evidence_anchor,
        justification_digest,
        sign_reasoned_action,
    )

    def ident(d):
        kp = generate_identity(domain=d)
        return kp, Signer.from_keypair(kp)

    ekp, es = ident("escrow.example.com")
    escrow = LocalEscrow(es)
    akp, agent = ident("agent.example.com")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    intent = {"action": "transfer_funds", "target": "account:9911", "resource": "/v1/xfer"}
    j = build_justification(
        intent,
        [evidence_anchor("asked", ref="m1", evidence={"t": "move"}, anchor_type="user_message")],
        commitment_level=4,
    )
    receipt = escrow.deposit(
        agent_did=agent.get_did(), committed_digest=justification_digest(j), deposited_at=now
    )
    creds = [
        sign_reasoned_action(
            agent,
            intent=intent,
            justification=j,
            escrow_receipt=receipt,
            valid_from=now + timedelta(seconds=s),
            sealed_at=now,
        )
        for s in (0, 20)
    ]
    pulse = (now - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ekp, es.public_key_mldsa_multikey(), creds, now, pulse


def test_l4_one_receipt_backs_two_executions_unless_consumed_set_given():
    from datetime import timedelta

    from vouch.heartbeat.intent import (
        REASON_INTENT_SEAL_REUSED,
        TIER_CRITICAL,
        verify_intent_freshness,
    )

    ekp, mldsa, creds, now, pulse = _w2_setup()
    key = ekp.public_key_jwk
    # documented default: reuse within max age passes
    assert (
        verify_intent_freshness(
            creds[0],
            TIER_CRITICAL,
            pulse,
            escrow_public_key=key,
            escrow_mldsa_public_key=mldsa,
            now=now,
        )
        is None
    )
    at20 = now + timedelta(seconds=20)
    assert (
        verify_intent_freshness(
            creds[1],
            TIER_CRITICAL,
            pulse,
            escrow_public_key=key,
            escrow_mldsa_public_key=mldsa,
            now=at20,
        )
        is None
    )
    # single-use mode
    used = set()
    assert (
        verify_intent_freshness(
            creds[0],
            TIER_CRITICAL,
            pulse,
            escrow_public_key=key,
            escrow_mldsa_public_key=mldsa,
            now=now,
            consumed_receipts=used,
        )
        is None
    )
    again = verify_intent_freshness(
        creds[1],
        TIER_CRITICAL,
        pulse,
        escrow_public_key=key,
        escrow_mldsa_public_key=mldsa,
        now=at20,
        consumed_receipts=used,
    )
    assert again and again.startswith(REASON_INTENT_SEAL_REUSED)


def test_l4_failed_check_does_not_consume_the_receipt():
    from vouch.heartbeat.intent import TIER_CRITICAL, verify_intent_freshness

    ekp, mldsa, creds, now, pulse = _w2_setup()
    used = set()
    stale_pulse = (now.replace(year=now.year + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert verify_intent_freshness(
        creds[0],
        TIER_CRITICAL,
        stale_pulse,
        escrow_public_key=ekp.public_key_jwk,
        escrow_mldsa_public_key=mldsa,
        now=now,
        consumed_receipts=used,
    )
    assert used == set()


def test_l4_bad_tier_is_refused_cleanly():
    import pytest

    from vouch.heartbeat.intent import default_requirement, verify_intent_freshness
    from vouch.profiles.reasoning import ReasonedActionError

    ekp, mldsa, creds, now, pulse = _w2_setup()
    for bad in ("4", 4.0, None, True, [4]):
        out = verify_intent_freshness(
            creds[0],
            bad,
            pulse,
            escrow_public_key=ekp.public_key_jwk,
            escrow_mldsa_public_key=mldsa,
            now=now,
        )
        assert out and out.startswith("intent_tier_invalid")
        with pytest.raises(ReasonedActionError):
            default_requirement(bad)
