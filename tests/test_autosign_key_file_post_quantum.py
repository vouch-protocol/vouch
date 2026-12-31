"""A key file named by VOUCH_KEY brings its ML-DSA key along, so the default
signer of autosign signs with both keys, Ed25519 and ML-DSA."""

from __future__ import annotations

import pytest

from vouch import autosign
from vouch.keys import generate_identity, keyfile


def _suites(credential):
    proof = credential["proof"]
    return sorted(p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof]))


@pytest.mark.post_quantum_default
def test_a_key_file_signs_with_both_keys(monkeypatch):
    identity = generate_identity(domain="billing.example")
    monkeypatch.setenv("VOUCH_KEY", keyfile.dumps(keyfile.from_key_pair(identity)))
    monkeypatch.delenv("VOUCH_DID", raising=False)
    autosign.reset_default_signer()
    try:
        signer = autosign.resolve_signer()
        assert signer is not None and signer.get_did() == identity.did
        assert signer.has_saved_mldsa_key()
        intent = {"action": "pay", "target": "bank", "resource": "invoices/1"}
        credential = signer.sign(intent, post_quantum=True)
        assert _suites(credential) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    finally:
        autosign.reset_default_signer()


@pytest.mark.post_quantum_default
def test_a_bare_key_holds_no_ml_dsa_key(monkeypatch):
    identity = generate_identity(domain="billing.example")
    monkeypatch.setenv("VOUCH_KEY", identity.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", identity.did)
    autosign.reset_default_signer()
    try:
        signer = autosign.resolve_signer()
        assert signer is not None and not signer.has_saved_mldsa_key()
    finally:
        autosign.reset_default_signer()
