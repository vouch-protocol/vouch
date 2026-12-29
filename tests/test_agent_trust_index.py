"""The Agent Trust Index scanner counts an identity only when it resolves."""

import base64
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa44_keypair
from vouch.profiles.reputation import grade as g

INDEX_DIR = Path(__file__).resolve().parent.parent / "agent-trust-index"
if str(INDEX_DIR) not in sys.path:
    sys.path.insert(0, str(INDEX_DIR))

from ati import core  # noqa: E402

_PUBLIC = (
    Ed25519PrivateKey.generate()
    .public_key()
    .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
)
JWK = {
    "kty": "OKP",
    "crv": "Ed25519",
    "x": base64.urlsafe_b64encode(_PUBLIC).rstrip(b"=").decode(),
}


def _document(did, key=True):
    doc = {"id": did, "verificationMethod": []}
    if key:
        doc["verificationMethod"].append(
            {
                "id": f"{did}#key-1",
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": JWK,
            }
        )
    return doc


def _serve(monkeypatch, documents):
    """Stand in for the network: `documents` maps a DID to the document its
    URL returns, or to the raw body (bytes) it serves."""

    def fetch(did, timeout=5):
        served = documents.get(did)
        return g.parse_json(served) if isinstance(served, bytes) else served

    monkeypatch.setattr(g, "fetch_did_document", fetch)


def test_declared_path_did_counts_when_its_document_names_it(monkeypatch):
    did = "did:web:agents.example:team:one"
    _serve(monkeypatch, {did: _document(did)})
    sig = g.empty_signals()
    core._resolve_declared_did(did, sig)
    assert sig["has_did"] and sig["has_verification_method"]
    assert sig["did"] == did
    assert sig["method"] == "did:web (path), Ed25519 (JWK)"
    assert sig["reasons"]["has_did"] == f"agent card declares {did}"


def test_declared_path_did_with_only_a_post_quantum_key_counts(monkeypatch):
    did = "did:web:agents.example:team:one"
    public, _ = generate_mldsa44_keypair()
    doc = {
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_mldsa44_public(public),
            }
        ],
    }
    _serve(monkeypatch, {did: doc})
    sig = g.empty_signals()
    core._resolve_declared_did(did, sig)
    assert core.score(sig)["score"] == 100
    assert sig["method"] == "did:web (path), ML-DSA-44 (Multikey)"
    # The same document at a bare domain earns the same points from the grader.
    assert g.identity_signals(did, doc)["method"] == "did:web, ML-DSA-44 (Multikey)"


def test_declared_path_did_with_a_malformed_method_list_is_not_counted(monkeypatch):
    did = "did:web:agents.example:team:one"
    doc = _document(did)
    doc["verificationMethod"].append("#key-1")
    _serve(monkeypatch, {did: doc})
    sig = g.empty_signals()
    core._resolve_declared_did(did, sig)
    assert sig == g.empty_signals()


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_declared_path_did_whose_document_is_not_strict_json_is_not_counted(monkeypatch, constant):
    did = "did:web:agents.example:team:one"
    body = json.dumps(_document(did))[:-1] + f', "weight": {constant}}}'
    _serve(monkeypatch, {did: body.encode()})
    sig = g.empty_signals()
    core._resolve_declared_did(did, sig)
    assert sig == g.empty_signals()


def test_a_domain_whose_document_is_not_strict_json_scores_zero(monkeypatch):
    did = "did:web:agents.example"
    body = json.dumps(_document(did))[:-1] + ', "weight": NaN}'
    real = g.inspect_domain

    def inspect(domain, timeout=5):
        url = f"https://{domain}/.well-known/did.json"
        fetch = {url: g.parse_json(body.encode())}.get
        return real(domain, timeout, fetch=fetch)

    monkeypatch.setattr(g, "inspect_domain", inspect)
    _serve(monkeypatch, {})
    sig = core.resolve_domain("agents.example")
    assert core.score(sig)["score"] == 0
    assert sig["reasons"]["has_did"] == "DID document is not valid JSON"


def test_declared_did_key_counts_only_when_its_key_decodes():
    good = "did:key:" + multikey.encode_ed25519_public(_PUBLIC)
    sig = g.empty_signals()
    core._resolve_declared_did(good, sig)
    assert core.score(sig)["score"] == 100
    assert sig["method"] == "did:key, Ed25519"

    sig = g.empty_signals()
    core._resolve_declared_did("did:key:z6MkNotAKey", sig)
    assert sig == g.empty_signals()


def test_declared_did_key_reads_every_key_type_the_grader_reads():
    from cryptography.hazmat.primitives.asymmetric import ec

    point = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    )
    did = "did:key:z" + multikey._b58encode(bytes([0x80, 0x24]) + point)
    sig = g.empty_signals()
    core._resolve_declared_did(did, sig)
    assert core.score(sig)["score"] == 100
    assert sig["method"] == "did:key, P-256"


@pytest.mark.parametrize(
    "served_id",
    [
        "did:web:other.example",
        "did:web:agents.example",
        "did:web:agents.example:team:two",
        "did:web:Agents.Example:team:one",
        "",
    ],
)
def test_declared_did_with_another_documents_id_is_not_counted(monkeypatch, served_id):
    did = "did:web:agents.example:team:one"
    _serve(monkeypatch, {did: _document(served_id)})
    sig = g.empty_signals()
    core._resolve_declared_did(did, sig)
    assert sig == g.empty_signals()


def test_declared_did_without_a_key_keeps_only_the_did(monkeypatch):
    did = "did:web:agents.example:team:one"
    _serve(monkeypatch, {did: _document(did, key=False)})
    sig = g.empty_signals()
    core._resolve_declared_did(did, sig)
    assert sig["has_did"] is True
    assert sig["has_verification_method"] is False
    assert core.score(sig)["score"] == 60


def test_domain_serving_another_domains_document_scores_zero(monkeypatch):
    other = _document("did:web:other.example")
    real = g.inspect_domain

    def inspect(domain, timeout=5):
        fetch = {f"https://{domain}/.well-known/did.json": other}.get
        return real(domain, timeout, fetch=fetch)

    monkeypatch.setattr(g, "inspect_domain", inspect)
    _serve(monkeypatch, {})
    sig = core.resolve_domain("agents.example")
    assert core.score(sig) == {
        "score": 0,
        "grade": "F",
        "breakdown": {"resolvable_did": 0, "valid_verification_method": 0},
    }
    assert sig["did"] is None
    assert sig["reasons"]["has_did"] == (
        "DID document id is did:web:other.example, not did:web:agents.example"
    )


def test_run_carries_the_identity_reason_into_each_record(monkeypatch):
    def signals(domain):
        doc_id = "did:web:good.example" if domain == "good.example" else "did:web:other.example"
        fetch = {f"https://{domain}/.well-known/did.json": _document(doc_id)}.get
        return g.inspect_domain(domain, fetch=fetch)[0]

    records = [
        core.AgentRecord("copy", "", "", domains=["copy.example"]),
        core.AgentRecord("good", "", "", domains=["copy.example", "good.example"]),
    ]
    monkeypatch.setattr(core, "fetch_servers", lambda max_servers: records)
    monkeypatch.setattr(core, "resolve_domain", signals)
    by_name = {r["name"]: r for r in core.run(workers=2)}

    copy = by_name["copy"]
    assert (copy["score"], copy["grade"]) == (0, "F")
    assert copy["signals"]["has_did"] is False
    assert copy["signals"]["reasons"]["has_did"] == (
        "DID document id is did:web:other.example, not did:web:copy.example"
    )

    good = by_name["good"]
    assert (good["score"], good["grade"]) == (100, "A")
    assert good["signals"]["did"] == "did:web:good.example"
    assert good["signals"]["reasons"]["has_did"] == "DID document id is did:web:good.example"
    assert good["signals"]["reasons"]["has_verification_method"] == "verification method #key-1"
