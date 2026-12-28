"""The Amnesia bridge signs with the current Signer API (classical and dual-proof)."""

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity
from vouch.integrations.amnesia import attest_decision

DECISION = {
    "workspace": "w",
    "decided_at": "2026-12-01T00:00:00Z",
    "diff_hash": "d" * 64,
    "policy_hash": "p" * 64,
    "overall": "block",
    "block_reason": "secret in diff",
    "rule_decisions": [{"rule": "no-secrets", "matched": True}],
}


def _signer(post_quantum=False):
    keys = generate_identity(domain="agent.example.com", post_quantum=post_quantum)
    return Signer.from_keypair(keys)


def test_classical_attestation_verifies():
    signer = _signer()
    result = attest_decision(DECISION, signer)
    assert result.decision_overall == "block" and result.rule_count == 1
    proof = result.credential["proof"]
    assert proof["cryptosuite"] == "eddsa-jcs-2022"
    assert data_integrity.verify_proof(result.credential, signer._raw_priv.public_key())


def test_hybrid_attestation_carries_two_proofs():
    pytest.importorskip("pqcrypto")
    result = attest_decision(DECISION, _signer(post_quantum=True), cryptosuite="mldsa44-jcs-2024")
    suites = {p["cryptosuite"] for p in result.credential["proof"]}
    assert suites == {"eddsa-jcs-2022", "mldsa44-jcs-2024"}


def test_unknown_cryptosuite_is_refused():
    with pytest.raises(ValueError):
        attest_decision(DECISION, _signer(), cryptosuite="rsa")
    # The earlier composite identifier is not a choice any more.
    with pytest.raises(ValueError, match="unsupported cryptosuite"):
        attest_decision(DECISION, _signer(), cryptosuite="hybrid-eddsa-mldsa44-jcs-2026")


def test_attestation_is_vc2_with_valid_from_and_no_issuance_date():
    signer = _signer()
    credential = attest_decision(DECISION, signer).credential
    assert "issuanceDate" not in credential
    assert "validUntil" not in credential
    assert credential["validFrom"].endswith("Z") and len(credential["validFrom"]) == 20
    assert data_integrity.verify_proof(credential, signer._raw_priv.public_key())


def test_valid_seconds_sets_valid_until_under_the_proof():
    from datetime import datetime

    signer = _signer()
    credential = attest_decision(DECISION, signer, valid_seconds=3600).credential

    def at(text):
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")

    assert (at(credential["validUntil"]) - at(credential["validFrom"])).total_seconds() == 3600
    public = signer._raw_priv.public_key()
    assert data_integrity.verify_proof(credential, public)
    moved = dict(credential, validUntil="2999-01-01T00:00:00Z")
    assert not data_integrity.verify_proof(moved, public)


@pytest.mark.parametrize("bad", [0, -5, 1.5, True, "60", float("inf")])
def test_bad_valid_seconds_is_refused(bad):
    with pytest.raises(ValueError, match="valid_seconds"):
        attest_decision(DECISION, _signer(), valid_seconds=bad)


def test_mldsa44_suite_attaches_the_proof_set():
    pytest.importorskip("pqcrypto")
    result = attest_decision(DECISION, _signer(post_quantum=True), cryptosuite="mldsa44-jcs-2024")
    suites = sorted(p["cryptosuite"] for p in result.credential["proof"])
    assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    assert "issuanceDate" not in result.credential


@pytest.mark.parametrize("suite", ["rsa", "", "EDDSA-JCS-2022", "ecdsa-jcs-2019"])
def test_other_cryptosuites_are_refused(suite):
    with pytest.raises(ValueError, match="unsupported cryptosuite"):
        attest_decision(DECISION, _signer(), cryptosuite=suite)
