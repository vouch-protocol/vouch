"""A delegation chain is checked from its trusted root down before the
credential issuer's own key is looked up: each DID in the chain, and the issuer
at its end, is resolved only after the grant naming it has verified.

The TypeScript SDK (packages/sdk-ts/tests/verifier-hardening.test.ts), the Go
sidecar (go-sidecar/signer/verify_order_test.go) and the Rust core
(core/vouch-core/tests/interop_delegation_chain.rs) carry the same cases.
"""

import base64
import copy
import json
from datetime import datetime
from pathlib import Path

import pytest

import vouch
from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.delegation.grants import chain_links
from vouch.verifier import REASON_NO_KEY, Verifier

INTENT = {"action": "read", "target": "calendar", "resource": "https://calendar.example.com/team"}
LEAF_DID = "did:web:agent.example"
VECTOR = (
    Path(__file__).resolve().parent.parent / "test-vectors" / "delegation-chain" / "vector.json"
)


def _did_key_signer():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    did = "did:key:" + multikey.encode_ed25519_public(raw)
    return Signer(private_key=kp.private_key_jwk, did=did)


@pytest.fixture
def did_web_docs(monkeypatch):
    """did:web documents served from a dict, with every DID fetched recorded."""
    import vouch.did.web as did_web
    from vouch.tools.onboard import _ed25519_did_document

    docs = {}
    fetched = []

    def fake_resolve(did, timeout=10.0, verify_ssl=True):
        fetched.append(did)
        if did not in docs:
            raise ValueError("no DID document")
        return did_web.DIDDocument.from_json(docs[did])

    monkeypatch.setattr(did_web, "resolve_did_web_sync", fake_resolve)

    def serve(did, public_key_jwk):
        docs[did] = _ed25519_did_document(did, public_key_jwk)

    return serve, fetched


def _chained(root, leaf, forged):
    """A did:web leaf under one root grant; forged breaks the grant's signature."""
    grant = root.sign(intent={**INTENT, "delegatee": leaf.did}, valid_seconds=3600)
    if forged:
        grant = copy.deepcopy(grant)
        grant["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000ff"
        with pytest.raises(ValueError, match="the parent grant's signature does not verify"):
            leaf.sign(intent=INTENT, parent_credential=grant)
        # Someone who skips the signer's check puts the links together alone.
        return leaf.sign(intent=INTENT, delegation_chain=chain_links([grant], INTENT))
    return leaf.sign(intent=INTENT, parent_credential=grant)


def _leaf():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=LEAF_DID), kp


def test_nothing_is_fetched_for_an_issuer_whose_root_grant_does_not_verify(did_web_docs):
    serve, fetched = did_web_docs
    root = _did_key_signer()
    leaf, leaf_kp = _leaf()
    serve(LEAF_DID, leaf_kp.public_key_jwk)
    cred = _chained(root, leaf, forged=True)
    resolved = []

    def resolver(did):
        resolved.append(did)
        return None

    outcome = Verifier.verify(
        cred,
        trusted_roots=[root.did],
        key_resolver=resolver,
        check_status=False,
        replay_store=False,
    )
    assert outcome[0] is False
    assert outcome.reason == "delegation_signature_invalid"
    assert vouch.verify(cred, trusted_roots=[root.did], replay_store=False).reason == (
        "delegation_signature_invalid"
    )
    assert fetched == []
    # Only the trusted root was looked up; the issuer it never signed for was not.
    assert set(resolved) == {root.did}


def test_the_issuer_is_resolved_once_its_root_grant_has_verified(did_web_docs):
    serve, fetched = did_web_docs
    root = _did_key_signer()
    leaf, leaf_kp = _leaf()
    serve(LEAF_DID, leaf_kp.public_key_jwk)
    cred = _chained(root, leaf, forged=False)
    resolved = []

    def resolver(did):
        resolved.append(did)
        return None

    ok, _ = Verifier.verify(
        cred,
        trusted_roots=[root.did],
        key_resolver=resolver,
        check_status=False,
        replay_store=False,
    )
    assert ok is True
    assert resolved == [root.did, LEAF_DID]
    assert fetched == [LEAF_DID]


def test_a_broken_chain_under_an_issuer_with_no_key_gives_the_chain_reason(did_web_docs):
    _, fetched = did_web_docs
    root = _did_key_signer()
    leaf, _ = _leaf()
    cred = _chained(root, leaf, forged=True)
    outcome = Verifier.verify(
        cred, trusted_roots=[root.did], check_status=False, replay_store=False
    )
    assert outcome.reason == "delegation_signature_invalid"
    assert outcome.reason != REASON_NO_KEY
    assert fetched == []


def test_a_broken_chain_and_a_broken_issuer_proof_give_the_chain_reason():
    cases = {c["name"]: c for c in json.loads(VECTOR.read_text())["cases"]}
    base = cases["forged_grant_signature"]
    both = copy.deepcopy(base["credential"])
    # The issuer's own proof no longer matches either.
    both["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000ff"
    issuer = both["issuer"]
    now = datetime.fromisoformat(base["now"].replace("Z", "+00:00"))
    common = dict(now=now, trusted_roots=base["trustedRoots"], replay_store=False)
    explicit = issuer[len("did:key:") :]  # its Multikey
    assert Verifier.verify(both, public_key=explicit, **common).reason == (
        "delegation_signature_invalid"
    )
    assert Verifier.verify(both, **common).reason == "delegation_signature_invalid"

    # The issuer's proof alone broken: the issuer's reason.
    only_proof = copy.deepcopy(cases["valid_two_hop"]["credential"])
    only_proof["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000fe"
    assert Verifier.verify(only_proof, **common).reason == "the signature does not verify"
