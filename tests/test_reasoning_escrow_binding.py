"""The seal time is what the escrow witnessed, bound to the agent and the verifier's clock."""

from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.profiles import reasoning
from vouch.heartbeat.intent import (
    REASON_INTENT_EXECUTION_NOT_CURRENT,
    REASON_INTENT_SEAL_FUTURE,
    REASON_INTENT_SEAL_STALE,
    TIER_CRITICAL,
    TIER_HIGH,
    seal_timestamp,
    verify_intent_freshness,
)
from vouch.timefmt import ProtocolTimeError


def _identity(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer.from_keypair(kp)


AGENT_KP, AGENT = _identity("agent.example.com")
ESCROW_KP, ESCROW_SIGNER = _identity("escrow.example.com")
OTHER_KP, OTHER = _identity("other.example.com")
ESCROW_PUB = ESCROW_KP.public_key_jwk
ESCROW_MLDSA = ESCROW_SIGNER.public_key_mldsa_multikey()
# Both proofs on every record: the real post-quantum defaults.
pytestmark = pytest.mark.post_quantum_default

T = lambda h, m, s=0: datetime(2026, 4, 26, h, m, s, tzinfo=timezone.utc)  # noqa: E731
LAST_PULSE = "2026-04-26T10:00:00Z"
INTENT = {"action": "transfer", "target": "treasury", "resource": "https://bank.example/tx"}
ANCHOR = reasoning.evidence_anchor("ticket approved", "urn:ticket:1", evidence=b"ticket #1")
JUST = reasoning.build_justification(INTENT, [ANCHOR], commitment_level=4)
DIGEST = reasoning.justification_digest(JUST)


def _receipt(deposited_at, agent=AGENT, digest=DIGEST, escrow=ESCROW_SIGNER):
    return reasoning.build_escrow_receipt(
        escrow, agent_did=agent.get_did(), committed_digest=digest, deposited_at=deposited_at
    )


def _cred(valid_from, receipt=None, sealed_at=None, signer=AGENT):
    return reasoning.sign_reasoned_action(
        signer,
        intent=INTENT,
        justification=JUST,
        escrow_receipt=receipt,
        valid_from=valid_from,
        sealed_at=sealed_at,
    )


def _fresh(cred, now, tier=TIER_CRITICAL, escrow_pub=ESCROW_PUB):
    return verify_intent_freshness(
        cred,
        tier,
        LAST_PULSE,
        escrow_public_key=escrow_pub,
        escrow_mldsa_public_key=ESCROW_MLDSA,
        now=now,
    )


def _check(cred, now, signer_kp=AGENT_KP, signer=AGENT, **kw):
    return reasoning.check_reasoned_action(
        cred,
        signer_kp.public_key_jwk,
        escrow_public_key=ESCROW_PUB,
        mldsa_public_key=signer.public_key_mldsa_multikey(),
        escrow_mldsa_public_key=ESCROW_MLDSA,
        now=now,
        **kw,
    )


# ---------------------------------------------------------------------------
# The reviewer's scenarios
# ---------------------------------------------------------------------------


def test_honest_stale_commitment_is_stale():
    cred = _cred(T(10, 3), _receipt(T(9, 55)))
    reason = _fresh(cred, now=T(10, 3))
    assert reason == (
        f"{REASON_INTENT_SEAL_STALE}:sealed_at=2026-04-26T09:55:00Z,last_pulse={LAST_PULSE}"
    )


def test_agent_cannot_claim_a_later_seal_than_the_escrow_saw():
    # The agent writes sealedAt after the pulse; the escrow witnessed 09:55.
    cred = _cred(T(10, 3), _receipt(T(9, 55)), sealed_at=T(10, 2, 30))
    assert _fresh(cred, now=T(10, 3)) == reasoning.REASON_SEAL_AFTER_DEPOSIT
    assert _check(cred, now=T(10, 3)) == reasoning.REASON_SEAL_AFTER_DEPOSIT
    assert seal_timestamp(cred) == "2026-04-26T09:55:00Z"


def test_forward_dated_seal_is_refused():
    future = datetime(2099, 1, 1, tzinfo=timezone.utc)
    cred = _cred(future, _receipt(future), sealed_at=future)
    assert (
        _fresh(cred, now=T(10, 3)) == f"{REASON_INTENT_SEAL_FUTURE}:sealed_at=2099-01-01T00:00:00Z"
    )
    assert _check(cred, now=T(10, 3)) == reasoning.REASON_SEAL_IN_FUTURE


def test_seal_after_execution_is_refused():
    cred = _cred(T(10, 3), _receipt(T(10, 2)), sealed_at=T(10, 10))
    assert _fresh(cred, now=T(10, 3)) == reasoning.REASON_SEAL_AFTER_DEPOSIT
    assert _check(cred, now=T(10, 3)) == reasoning.REASON_SEAL_AFTER_EXECUTION


def test_deposit_after_execution_is_refused():
    cred = _cred(T(10, 3), _receipt(T(10, 4)))
    assert _fresh(cred, now=T(10, 4)) == reasoning.REASON_ESCROW_AFTER_EXECUTION
    assert _check(cred, now=T(10, 4)) == reasoning.REASON_ESCROW_AFTER_EXECUTION


def test_receipt_for_another_agent_is_refused():
    cred = _cred(T(10, 3), _receipt(T(10, 2)), signer=OTHER)
    assert _fresh(cred, now=T(10, 3)) == reasoning.REASON_ESCROW_AGENT_MISMATCH
    assert (
        _check(cred, now=T(10, 3), signer_kp=OTHER_KP, signer=OTHER)
        == reasoning.REASON_ESCROW_AGENT_MISMATCH
    )


def test_receipt_for_another_digest_is_refused():
    cred = _cred(T(10, 3), _receipt(T(10, 2), digest="uAAAA"))
    assert _fresh(cred, now=T(10, 3)) == reasoning.REASON_ESCROW_DIGEST_MISMATCH


def test_receipt_by_someone_else_or_without_a_key_is_refused():
    cred = _cred(T(10, 3), _receipt(T(10, 2), escrow=OTHER))
    assert _fresh(cred, now=T(10, 3)) == reasoning.REASON_ESCROW_INVALID
    good = _cred(T(10, 3), _receipt(T(10, 2)))
    assert _fresh(good, now=T(10, 3), escrow_pub=None) == reasoning.REASON_ESCROW_INVALID


@pytest.mark.parametrize("member", [0, 1], ids=["ed25519", "ml-dsa"])
def test_receipt_proof_bound_to_its_issuer(member):
    receipt = _receipt(T(10, 2))
    keys = {"escrow_mldsa_public_key": ESCROW_MLDSA}
    assert reasoning.verify_escrow_receipt(receipt, ESCROW_PUB, **keys)[0]
    receipt["proof"][member] = dict(receipt["proof"][member], proofPurpose="authentication")
    ok, _ = reasoning.verify_escrow_receipt(receipt, ESCROW_PUB, **keys)
    assert not ok


def test_sensitive_tier_needs_an_escrow_receipt():
    cred = _cred(T(10, 3), sealed_at=T(10, 2))
    assert _fresh(cred, now=T(10, 3)) == "intent_seal_missing:tier=4"


def test_execution_time_must_be_the_verifiers_now():
    cred = _cred(T(10, 3), _receipt(T(10, 2, 30)))
    assert _fresh(cred, now=T(10, 3, 30)) is None
    assert _fresh(cred, now=T(10, 4, 1)) == (
        f"{REASON_INTENT_EXECUTION_NOT_CURRENT}:valid_from=2026-04-26T10:03:00Z"
    )
    assert _fresh(cred, now=T(10, 2, 29)) == (
        f"{REASON_INTENT_EXECUTION_NOT_CURRENT}:valid_from=2026-04-26T10:03:00Z"
    )


def test_fresh_witnessed_seal_passes_both_checks():
    cred = _cred(T(10, 3), _receipt(T(10, 2, 30)), sealed_at=T(10, 2, 30))
    assert _fresh(cred, now=T(10, 3)) is None
    assert _check(cred, now=T(10, 3), require_escrow=True) is None


def test_naive_now_and_bad_skew_are_caller_errors():
    cred = _cred(T(10, 3), _receipt(T(10, 2)))
    with pytest.raises(ProtocolTimeError):
        _fresh(cred, now=datetime(2026, 4, 26, 10, 3))
    with pytest.raises(ProtocolTimeError):
        verify_intent_freshness(
            cred,
            TIER_HIGH,
            LAST_PULSE,
            escrow_public_key=ESCROW_PUB,
            escrow_mldsa_public_key=ESCROW_MLDSA,
            now=T(10, 3),
            clock_skew_seconds=500,
        )
    with pytest.raises(ProtocolTimeError):
        _check(cred, now=datetime(2026, 4, 26, 10, 3))


@pytest.mark.parametrize(
    "bad",
    ["2026-04-26 10:03:00Z", "2026-04-26T10:03:00", "2026-4-26T10:03:00Z", "٢026-04-26T10:03:00Z"],
)
def test_loose_time_formats_are_malformed(bad):
    cred = _cred(T(10, 3), _receipt(T(10, 2)))
    cred["validFrom"] = bad  # breaks the agent's proof too; the recheck checks times only
    assert _fresh(cred, now=T(10, 3)) == reasoning.REASON_MALFORMED_TIME


def test_check_reasoned_action_refuses_malformed_shapes():
    for broken in ([], "x", {"type": "ReasonedActionCredential"}):
        assert reasoning.check_reasoned_action(broken, AGENT_KP.public_key_jwk) in (
            reasoning.REASON_NOT_REASONED_ACTION,
            reasoning.REASON_INVALID_PROOF,
        )


def test_reseal_with_escrow_is_fresh():
    from vouch.profiles.reasoning import reseal_intent

    cred = reseal_intent(
        AGENT,
        intent=INTENT,
        anchors=[ANCHOR],
        commitment_level=4,
        now=T(10, 1),
        escrow=reasoning.LocalEscrow(ESCROW_SIGNER),
    )
    assert _fresh(cred, now=T(10, 1)) is None
