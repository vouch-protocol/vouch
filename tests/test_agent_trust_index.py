"""The Agent Trust Index scanner counts an identity only when it resolves."""

import base64
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair
from vouch.profiles.reputation import grade as g

INDEX_DIR = Path(__file__).resolve().parent.parent / "agent-trust-index"
if str(INDEX_DIR) not in sys.path:
    sys.path.insert(0, str(INDEX_DIR))

from ati import core  # noqa: E402

DOMAIN = "agents.example"
NOW = g.datetime(2026, 11, 11, tzinfo=g.timezone.utc)


def _declare(did, sig, cards=()):
    """Run the Index's declared-DID check for DOMAIN; the reason it refused."""
    return core._resolve_declared_did(did, sig, DOMAIN, list(cards), NOW)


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
    _declare(did, sig)
    assert sig["has_did"] and sig["has_verification_method"]
    assert sig["did"] == did
    assert sig["method"] == "did:web (path), Ed25519 (JWK)"
    assert sig["reasons"]["has_did"] == f"agent card declares {did}"


def test_declared_path_did_with_only_a_post_quantum_key_counts(monkeypatch):
    did = "did:web:agents.example:team:one"
    public, _ = generate_mldsa_keypair()
    doc = {
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_mldsa_public(public),
            }
        ],
    }
    _serve(monkeypatch, {did: doc})
    sig = g.empty_signals()
    _declare(did, sig)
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
    _declare(did, sig)
    assert sig == g.empty_signals()


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_declared_path_did_whose_document_is_not_strict_json_is_not_counted(monkeypatch, constant):
    did = "did:web:agents.example:team:one"
    body = json.dumps(_document(did))[:-1] + f', "weight": {constant}}}'
    _serve(monkeypatch, {did: body.encode()})
    sig = g.empty_signals()
    _declare(did, sig)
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


_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
_KEY_DID = "did:key:" + multikey.encode_ed25519_public(
    _KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
)


def _signed_card(url=f"https://{DOMAIN}/a2a", key=_KEY, issuer=_KEY_DID, subject=None):
    """An agent card whose vouchCredential `key` signed, bound to `url`,
    about `subject` (the issuer unless given)."""
    from vouch.crypto import data_integrity
    from vouch.guard._cards import read_card

    card = {"name": "Agent", "url": url}
    cred = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential", "VouchCredential"],
        "issuer": issuer,
        "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {
            "id": subject or issuer,
            "intent": {
                "action": "operate",
                "target": url,
                "cardDigest": read_card(card)["digest"],
            },
        },
    }
    vm = f"{issuer}#{issuer[len('did:key:') :]}"
    cred["proof"] = data_integrity.build_proof(cred, key, vm)
    return {**card, "vouchCredential": cred}


def test_declared_did_key_counts_only_when_it_signed_the_card():
    sig = g.empty_signals()
    assert _declare(_KEY_DID, sig, [_signed_card()]) == ""
    assert core.score(sig)["score"] == 100
    assert sig["method"] == "did:key, Ed25519"
    assert sig["did"] == _KEY_DID


def test_a_did_key_the_card_only_mentions_earns_nothing():
    sig = g.empty_signals()
    why = _declare(_KEY_DID, sig, [{"name": "Agent", "description": f"we love {_KEY_DID}"}])
    assert why == (
        f"agent card names {_KEY_DID}, but no agent card of {DOMAIN} carries a "
        "vouchCredential it signed"
    )
    assert sig == g.empty_signals()


@pytest.mark.parametrize(
    "card",
    [
        lambda: _signed_card(url="https://other.example/a2a"),
        lambda: _signed_card(url=f"http://{DOMAIN}/a2a"),
        lambda: _signed_card(key=Ed25519PrivateKey.generate()),
        lambda: dict(_signed_card(), url=f"https://{DOMAIN}/other"),
    ],
    ids=["other-host", "plain-http", "wrong-key", "bound-to-another-url"],
)
def test_a_did_key_card_not_tied_to_the_domain_earns_nothing(card):
    sig = g.empty_signals()
    assert _declare(_KEY_DID, sig, [card()]) != ""
    assert sig == g.empty_signals()


@pytest.mark.parametrize(
    "subject, counts",
    [
        ("did:web:other.example", False),
        ("did:key:z6MkOther", False),
        (f"did:web:{DOMAIN}", False),
        (_KEY_DID, True),
    ],
)
def test_a_did_key_counts_only_for_a_credential_about_itself(subject, counts):
    sig = g.empty_signals()
    why = _declare(_KEY_DID, sig, [_signed_card(subject=subject)])
    assert (why == "") is counts
    assert sig["has_verification_method"] is counts


def test_a_did_key_whose_key_is_unreadable_earns_nothing():
    sig = g.empty_signals()
    why = _declare("did:key:z6MkNotAKey", sig)
    assert why == "agent card names did:key:z6MkNotAKey, whose key the grader can't read"
    assert sig == g.empty_signals()


def test_a_did_key_that_cannot_sign_the_card_earns_nothing():
    from cryptography.hazmat.primitives.asymmetric import ec

    point = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    )
    did = "did:key:z" + multikey._b58encode(bytes([0x80, 0x24]) + point)
    sig = g.empty_signals()
    assert _declare(did, sig, [_signed_card()]) != ""
    assert sig == g.empty_signals()


@pytest.mark.parametrize(
    "did",
    ["did:web:other.example", "did:web:other.example:agents:one", "did:web:agents.example.evil"],
)
def test_a_did_web_on_another_host_is_never_fetched(monkeypatch, did):
    asked = []
    monkeypatch.setattr(g, "fetch_did_document", lambda d, timeout=5: asked.append(d))
    sig = g.empty_signals()
    assert _declare(did, sig) == f"agent card names {did}, which is not on {DOMAIN}"
    assert sig == g.empty_signals()
    assert asked == []


def test_a_card_mentioning_a_did_key_does_not_raise_the_grade(monkeypatch):
    """The Index gives the same F as `vouch grade` to a domain whose card only
    mentions a did:key."""
    real = g.inspect_domain
    card = {"name": "Agent", "description": f"we love {_KEY_DID}"}

    def inspect(domain, timeout=5):
        fetch = {f"https://{domain}/.well-known/agent-card.json": card}.get
        return real(domain, timeout, fetch=fetch)

    monkeypatch.setattr(g, "inspect_domain", inspect)
    sig = core.resolve_domain(DOMAIN)
    assert core.score(sig)["score"] == 0
    assert sig["reasons"]["has_did"] == (
        f"no DID document; agent card names {_KEY_DID}, but no agent card of {DOMAIN} "
        "carries a vouchCredential it signed"
    )


def test_a_card_a_did_key_signed_counts_in_the_index(monkeypatch):
    real = g.inspect_domain
    card = _signed_card()

    def inspect(domain, timeout=5):
        fetch = {f"https://{domain}/.well-known/agent-card.json": card}.get
        return real(domain, timeout, fetch=fetch)

    monkeypatch.setattr(g, "inspect_domain", inspect)
    sig = core.resolve_domain(DOMAIN)
    assert core.score(sig)["score"] == 100
    assert sig["method"] == "did:key, Ed25519"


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
    _declare(did, sig)
    assert sig == g.empty_signals()


def test_declared_did_without_a_key_keeps_only_the_did(monkeypatch):
    did = "did:web:agents.example:team:one"
    _serve(monkeypatch, {did: _document(did, key=False)})
    sig = g.empty_signals()
    _declare(did, sig)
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
