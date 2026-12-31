"""vouch.verify handles post-quantum dual-proof credentials.

A dual-proof credential carries a proof set: an eddsa-jcs-2022 proof and an
mldsa44-jcs-2024 proof. Both must verify. The ML-DSA key comes from an
explicit `mldsa_public_key=` or the issuer's DID document; did:key encodes
only the Ed25519 key. Without an ML-DSA key the verifier says so clearly
instead of returning a bare False. These tests run with the real defaults:
sign adds both proofs and verify requires the post-quantum one.
"""

from __future__ import annotations

import copy

import pytest


import vouch  # noqa: E402
from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.did.web import DIDDocument  # noqa: E402
from vouch.verifier import MissingMLDSAKeyError, Verifier  # noqa: E402

pytestmark = pytest.mark.post_quantum_default

INTENT = {"action": "read", "target": "ledger", "resource": "https://bank.example.com/ledger"}


@pytest.fixture
def pq():
    ident = generate_identity(domain="pq-agent.example.com")
    signer = Signer.from_keypair(ident)
    cred = signer.sign(intent=INTENT, valid_seconds=300)
    assert isinstance(cred["proof"], list)
    return signer, cred


def test_valid_dual_proof_verifies(pq):
    signer, cred = pq
    ok, passport = Verifier.verify(
        cred,
        public_key=signer.get_public_key_multikey(),
        mldsa_public_key=signer.public_key_mldsa(),
    )
    assert ok is True
    assert passport.resource == INTENT["resource"]
    # The one-line helper, with the ML-DSA key as a Multikey string (the
    # same credential a second time, so replay protection is off).
    ok, _ = vouch.verify(
        cred,
        signer.get_public_key_multikey(),
        mldsa_public_key=signer.public_key_mldsa_multikey(),
        replay_store=False,
    )
    assert ok is True


def test_tampered_payload_fails(pq):
    signer, cred = pq
    bad = copy.deepcopy(cred)
    bad["credentialSubject"]["intent"]["resource"] = "https://bank.example.com/vault"
    ok, _ = Verifier.verify(
        bad,
        public_key=signer.get_public_key_multikey(),
        mldsa_public_key=signer.public_key_mldsa(),
    )
    assert ok is False


def test_tampered_mldsa_proof_fails(pq):
    signer, cred = pq
    bad = copy.deepcopy(cred)
    for proof in bad["proof"]:
        if proof["cryptosuite"].startswith("mldsa"):
            value = proof["proofValue"]
            proof["proofValue"] = value[:-4] + ("AAAA" if value[-4:] != "AAAA" else "BBBB")
    ok, _ = Verifier.verify(
        bad,
        public_key=signer.get_public_key_multikey(),
        mldsa_public_key=signer.public_key_mldsa(),
    )
    assert ok is False


def test_wrong_mldsa_key_fails(pq):
    signer, cred = pq
    other = Signer.from_keypair(generate_identity(domain="x.example.com"))
    ok, _ = Verifier.verify(
        cred,
        public_key=signer.get_public_key_multikey(),
        mldsa_public_key=other.public_key_mldsa(),
    )
    assert ok is False


def test_missing_mldsa_key_is_a_clear_error(pq):
    signer, cred = pq
    with pytest.raises(MissingMLDSAKeyError, match="ML-DSA post-quantum proof"):
        Verifier.verify(cred, public_key=signer.get_public_key_multikey())
    # The one-line verify refuses it instead, as AgentIdentity.verify and the
    # other languages do.
    outcome = vouch.verify(cred, signer.get_public_key_multikey())
    assert outcome == (False, None)
    assert outcome.reason == "no ML-DSA key to check the post-quantum proof with"


def test_stripped_proof_set_fails(pq):
    """Dropping the ML-DSA proof from the set must not leave a valid credential."""
    signer, cred = pq
    stripped = copy.deepcopy(cred)
    stripped["proof"] = [p for p in stripped["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"]
    ok, _ = Verifier.verify(
        stripped,
        public_key=signer.get_public_key_multikey(),
        mldsa_public_key=signer.public_key_mldsa(),
    )
    assert ok is False


def test_classical_credential_refused_when_post_quantum_is_required(pq):
    signer, _ = pq
    classical = signer.sign(intent=INTENT, post_quantum=False)
    assert classical["proof"]["cryptosuite"] == "eddsa-jcs-2022"
    # Required by default, with or without the ML-DSA key handed over.
    ok, _ = Verifier.verify(
        classical,
        public_key=signer.get_public_key_multikey(),
        mldsa_public_key=signer.public_key_mldsa(),
    )
    assert ok is False
    ok, _ = Verifier.verify(classical, public_key=signer.get_public_key_multikey())
    assert ok is False
    # On the opt-out, a known ML-DSA key still needs its proof.
    ok, _ = Verifier.verify(
        classical,
        public_key=signer.get_public_key_multikey(),
        mldsa_public_key=signer.public_key_mldsa(),
        require_post_quantum=False,
    )
    assert ok is False
    # On the opt-out with no ML-DSA key known, the Ed25519 proof is enough.
    ok, _ = Verifier.verify(
        classical, public_key=signer.get_public_key_multikey(), require_post_quantum=False
    )
    assert ok is True


def test_mldsa_key_resolves_from_did_document(pq, monkeypatch):
    signer, cred = pq
    doc = DIDDocument.from_json(
        {
            "id": signer.did,
            "verificationMethod": [
                {
                    "id": signer.verification_method_id(),
                    "type": "Multikey",
                    "controller": signer.did,
                    "publicKeyMultibase": signer.get_public_key_multikey(),
                },
                {
                    "id": signer.mldsa_verification_method_id(),
                    "type": "Multikey",
                    "controller": signer.did,
                    "publicKeyMultibase": signer.public_key_mldsa_multikey(),
                },
            ],
            "assertionMethod": [
                signer.verification_method_id(),
                signer.mldsa_verification_method_id(),
            ],
        }
    )
    assert multikey.decode(doc.get_mldsa_public_key_multibase())[0] == "ML-DSA-44"
    from vouch.did import web as did_web

    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda did, *a, **k: doc)
    ok, _ = Verifier(allow_did_resolution=True).check_vouch_credential(cred)
    assert ok is True
