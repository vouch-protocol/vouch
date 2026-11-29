"""The root's delegation scripts name the delegatee, so issuers can sign under
the grant and verifiers can follow the chain (the contributor script is
covered in test_mint_delegation.py)."""

import importlib.util
from pathlib import Path

from vouch import Signer, generate_identity
from vouch.verifier import verify_delegation_chain

ROOT = Path(__file__).resolve().parent.parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_adopter_delegation_names_the_adopter_issuer():
    bootstrap = _load("bootstrap_adopter_authority")
    root = generate_identity("vouch-protocol.example")
    grant = bootstrap.sign_delegation(root.private_key_jwk, root.did)
    assert grant["credentialSubject"]["intent"]["delegatee"] == bootstrap.ADOPTER_DID
    issuer_keys = generate_identity("adopters.example")
    issuer = Signer(private_key=issuer_keys.private_key_jwk, did=bootstrap.ADOPTER_DID)
    badge = issuer.sign(
        intent={
            "action": "delegate",
            "target": bootstrap.ADOPTER_DID,
            "resource": bootstrap.ADOPTER_RESOURCE,
        },
        parent_credential=grant,
    )
    roots = {root.did: root.public_key_jwk}
    assert verify_delegation_chain(badge, trusted_roots=roots) is None
