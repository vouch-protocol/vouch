"""Tests for reputation receipts and normalization (Phase 1)."""

import pytest

from vouch import Signer, generate_identity
from vouch.accountability.outcomes import attest_outcome, commit_outcome
from vouch.profiles.reputation.receipts import (
    COMPLIANCE,
    PERFORMANCE,
    RELIABILITY,
    SATISFACTION,
    build_penalty_receipt,
    build_state_receipt,
    normalize_receipt,
    receipt_subject,
    verify_penalty_receipt,
    verify_state_receipt,
)

AGENT = "did:web:agent.example.com"
SETTLEMENT = {"method": "oracle", "resolutionCriteria": "x"}


def _id(domain):
    kp = generate_identity(domain=domain)
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def test_state_receipt_success_and_sla():
    kp, rp = _id("relying-party.example.com")
    r = build_state_receipt(
        rp, agent=AGENT, interaction_id="s1", action="charge", result="success", sla_met=True
    )
    ok, subj = verify_state_receipt(r, kp.public_key_jwk)
    assert ok is True
    assert subj["result"] == "success"
    assert receipt_subject(r) == AGENT

    sigs = {(s.dimension, s.value) for s in normalize_receipt(r)}
    assert (RELIABILITY, 1.0) in sigs
    assert (PERFORMANCE, 1.0) in sigs


def test_state_receipt_failure():
    _, rp = _id("relying-party.example.com")
    r = build_state_receipt(
        rp, agent=AGENT, interaction_id="s1", action="charge", result="failure", sla_met=False
    )
    sigs = {(s.dimension, s.value) for s in normalize_receipt(r)}
    assert (RELIABILITY, -1.0) in sigs
    assert (PERFORMANCE, -1.0) in sigs


def test_state_receipt_wrong_key_fails():
    _, rp = _id("relying-party.example.com")
    other, _ = _id("other.example.com")
    r = build_state_receipt(rp, agent=AGENT, interaction_id="s1", action="a", result="success")
    ok, _ = verify_state_receipt(r, other.public_key_jwk)
    assert ok is False


def test_penalty_receipt():
    kp, authority = _id("validator.example.com")
    r = build_penalty_receipt(
        authority, agent=AGENT, interaction_id="s1", kind="policy-violation", severity=0.8
    )
    ok, subj = verify_penalty_receipt(r, kp.public_key_jwk)
    assert ok is True
    assert subj["kind"] == "policy-violation"

    sigs = normalize_receipt(r)
    assert len(sigs) == 1
    assert sigs[0].dimension == COMPLIANCE
    assert sigs[0].value == -0.8


def test_outcome_attestation_normalizes_positive():
    kp, agent = _id("agent.example.com")
    commitment, secret = commit_outcome(agent, claim={"x": 1}, settlement=SETTLEMENT, private=True)
    att = attest_outcome(
        agent, commitment=commitment, outcome={"result": "x"}, secret=secret, matches=True
    )
    sigs = normalize_receipt(att)
    assert len(sigs) == 1
    assert sigs[0].dimension == RELIABILITY
    assert sigs[0].value == 1.0


def test_outcome_attestation_normalizes_negative():
    _, agent = _id("agent.example.com")
    commitment, secret = commit_outcome(agent, claim={"x": 1}, settlement=SETTLEMENT, private=True)
    att = attest_outcome(
        agent, commitment=commitment, outcome={"result": "y"}, secret=secret, matches=False
    )
    sigs = normalize_receipt(att)
    assert sigs[0].value == -1.0


def test_review_normalizes():
    review = {
        "@context": [
            "https://www.w3.org/ns/credentials/v2",
            "https://vouch-protocol.com/contexts/v1",
        ],
        "type": ["VerifiableCredential", "ReviewCredential"],
        "id": "urn:uuid:1",
        "issuer": "did:web:rater.example.com",
        "validFrom": "2026-06-17T00:00:00Z",
        "credentialSubject": {
            "id": AGENT,
            "rater": "did:web:rater.example.com",
            "interactionId": "s1",
            "ratings": {"performance": 5, "satisfaction": 1, "vibe": 3},
        },
    }
    bydim = {(s.dimension, s.value) for s in normalize_receipt(review)}
    assert (PERFORMANCE, 1.0) in bydim
    assert (SATISFACTION, -1.0) in bydim
    assert (SATISFACTION, 0.0) in bydim  # unknown "vibe" maps to satisfaction


def test_unknown_type_yields_no_signal():
    cred = {"type": ["VerifiableCredential", "VouchCredential"], "credentialSubject": {"id": AGENT}}
    assert normalize_receipt(cred) == []


def _both(domain):
    """An issuer that signs with both keys, and its two public keys."""
    from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair

    kp = generate_identity(domain=domain)
    pair = generate_mldsa_keypair()
    signer = Signer(private_key=kp.private_key_jwk, did=kp.did, mldsa_keypair=pair)
    return kp, signer, signer.public_key_mldsa_multikey()


def _swapped(receipt, stranger):
    """The receipt with its ML-DSA proof made by another key, under the
    name of the right one."""
    from vouch.crypto.record_proofs import sign_record

    body = {k: v for k, v in receipt.items() if k != "proof"}
    other = sign_record(stranger, body)["proof"][1]
    other["verificationMethod"] = receipt["proof"][1]["verificationMethod"]
    return dict(receipt, proof=[receipt["proof"][0], other])


@pytest.mark.post_quantum_default
def test_a_refused_receipt_says_why_in_the_words_of_the_other_languages():
    from vouch.profiles.reputation.receipts import (
        REPUTATION_MLDSA_KEY_MISSING,
        REPUTATION_POST_QUANTUM_REQUIRED,
    )

    kp, rp, mldsa = _both("relying-party.example.com")
    for build, verify in (
        (
            lambda **o: build_state_receipt(
                rp, agent=AGENT, interaction_id="s1", action="a", result="success", **o
            ),
            verify_state_receipt,
        ),
        (
            lambda **o: build_penalty_receipt(
                rp, agent=AGENT, interaction_id="p1", kind="slash", **o
            ),
            verify_penalty_receipt,
        ),
    ):
        two, one = build(), build(post_quantum=False)
        checked = verify(two, kp.public_key_jwk, mldsa_public_key=mldsa)
        assert checked[0] is True and checked.reason is None
        assert verify(one, kp.public_key_jwk, mldsa_public_key=mldsa).reason == (
            REPUTATION_POST_QUANTUM_REQUIRED
        )
        assert verify(two, kp.public_key_jwk).reason == REPUTATION_MLDSA_KEY_MISSING
        ok, subject = verify(one, kp.public_key_jwk)
        assert (ok, subject) == (False, None)


@pytest.mark.post_quantum_default
def test_one_signature_enough_still_checks_an_ml_dsa_proof_that_is_there():
    """``require_post_quantum=False`` with the issuer's ML-DSA key known: an
    ML-DSA proof made by another key, or broken, refuses the receipt."""
    kp, rp, mldsa = _both("relying-party.example.com")
    _, stranger, _ = _both("stranger.example.com")
    receipt = build_state_receipt(
        rp, agent=AGENT, interaction_id="s1", action="a", result="success"
    )
    broken = dict(
        receipt, proof=[receipt["proof"][0], dict(receipt["proof"][1], proofValue="zAAAA")]
    )
    for bad in (_swapped(receipt, stranger), broken):
        checked = verify_state_receipt(
            bad, kp.public_key_jwk, mldsa_public_key=mldsa, require_post_quantum=False
        )
        assert checked[0] is False, checked.reason
        assert checked.reason == "reputation_proof_invalid"
    alone = dict(receipt, proof=receipt["proof"][0])
    assert verify_state_receipt(
        alone, kp.public_key_jwk, mldsa_public_key=mldsa, require_post_quantum=False
    )[0]
