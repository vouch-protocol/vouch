"""The root's adopter delegation covers the badges the adopter issuer signs:
a real badge minted through scripts/mint_adopter_credential.py under the
grant from scripts/bootstrap_adopter_authority.py verifies to the root (the
contributor scripts are covered in test_mint_delegation.py)."""

import copy
import importlib.util
from pathlib import Path

import vouch
from vouch.did import web as did_web
from vouch import generate_identity
from vouch.crypto import multikey
from vouch.crypto.ed25519_check import raw_public_key
from vouch.verifier import _coerce_ed25519_public_key

ROOT = Path(__file__).resolve().parent.parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _doc(did, jwk_text):
    raw = raw_public_key(_coerce_ed25519_public_key(jwk_text))
    vm = did + "#key-1"
    return {
        "id": did,
        "verificationMethod": [
            {
                "id": vm,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_ed25519_public(raw),
            }
        ],
        "assertionMethod": [vm],
    }


def test_a_real_adopter_badge_under_the_root_grant_verifies_to_the_root(monkeypatch):
    bootstrap = _load("bootstrap_adopter_authority")
    badges = _load("mint_adopter_credential")
    root_did = "did:web:vouch-protocol.com"
    root = generate_identity("vouch-protocol.com")
    issuer = generate_identity("vouch-protocol.com:adopters")
    docs = {
        root_did: _doc(root_did, root.public_key_jwk),
        bootstrap.ADOPTER_DID: _doc(bootstrap.ADOPTER_DID, issuer.public_key_jwk),
    }
    monkeypatch.setattr(
        did_web,
        "resolve_did_web_sync",
        lambda did, timeout=10.0, verify_ssl=True: did_web.DIDDocument.from_json(
            copy.deepcopy(docs[did])
        ),
    )

    grant = bootstrap.sign_delegation(root.private_key_jwk, root_did)
    intent = grant["credentialSubject"]["intent"]
    assert intent["delegatee"] == bootstrap.ADOPTER_DID
    assert intent["action"] == ["attest"] and "target" not in intent

    badge = badges.mint_credential(
        slug="invinoveritas",
        name="invinoveritas",
        by="someone",
        focus="Outcome Evidence",
        live_surface="https://adopter.example/.well-known/agent-handshake",
        discussion="",
        private_key=issuer.private_key_jwk,
        did=bootstrap.ADOPTER_DID,
        parent_credential=grant,
    )
    outcome = vouch.verify(badge, trusted_roots=["vouch-protocol.com"])
    assert outcome[0] is True, outcome.reason
    assert outcome[1].delegation_chain[0].issuer == root_did
