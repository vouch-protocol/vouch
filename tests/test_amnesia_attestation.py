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


def _signer():
    return Signer.from_keypair(generate_identity(domain="agent.example.com"))


def test_classical_attestation_verifies():
    signer = _signer()
    result = attest_decision(DECISION, signer)
    assert result.decision_overall == "block" and result.rule_count == 1
    proof = result.credential["proof"]
    assert proof["cryptosuite"] == "eddsa-jcs-2022"
    assert data_integrity.verify_proof(result.credential, signer._raw_priv.public_key())


def test_hybrid_attestation_carries_two_proofs():
    pytest.importorskip("pqcrypto")
    result = attest_decision(DECISION, _signer(), cryptosuite="hybrid-eddsa-mldsa44-jcs-2026")
    suites = {p["cryptosuite"] for p in result.credential["proof"]}
    assert suites == {"eddsa-jcs-2022", "mldsa44-jcs-2024"}


def test_unknown_cryptosuite_is_refused():
    with pytest.raises(ValueError):
        attest_decision(DECISION, _signer(), cryptosuite="rsa")
