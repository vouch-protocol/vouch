"""The conformance badge's post-quantum key: worked out from the secret and
checked against the key the conformance DID document publishes."""

import base64
import importlib.util
import json
from pathlib import Path

import pytest

from vouch import generate_identity
from vouch.crypto import multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa44_keypair

pytest.importorskip("pqcrypto")

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "mint_conformance_credential", ROOT / "scripts" / "mint_conformance_credential.py"
)
mint = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mint)

DID = "did:web:vouch-protocol.com:conformance"


def _did_document(tmp_path, public):
    doc = {
        "id": DID,
        "verificationMethod": [
            {
                "id": DID + "#key-2",
                "type": "Multikey",
                "controller": DID,
                "publicKeyMultibase": multikey.encode_mldsa44_public(public),
            }
        ],
    }
    path = tmp_path / "did.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


@pytest.fixture
def env(monkeypatch, tmp_path):
    identity = generate_identity()
    monkeypatch.setenv("VOUCH_CONFORMANCE_PRIVATE_KEY", identity.private_key_jwk)
    monkeypatch.setenv("VOUCH_CONFORMANCE_DID", DID)
    # A public key left over in the old encoding is no longer read.
    monkeypatch.setenv("MLDSA_PUBLIC_MULTIKEY", "z-not-read")
    return tmp_path


def _run(tmp_path, *extra):
    out = tmp_path / "badge.json"
    code = mint.main(
        ["--subject", "owner/repo", "--level", "L3", "--commit", "abc", "--out", str(out), *extra]
    )
    return code, out


def test_the_secret_alone_makes_a_hybrid_badge(env, monkeypatch):
    public, secret = generate_mldsa44_keypair()
    monkeypatch.setattr(mint, "DID_DOCUMENT", _did_document(env, public))
    monkeypatch.setenv("VOUCH_CONFORMANCE_MLDSA_SECRET", base64.b64encode(secret).decode())
    code, out = _run(env)
    assert code == 0
    proofs = json.loads(out.read_text(encoding="utf-8"))["proof"]
    assert sorted(p["cryptosuite"] for p in proofs) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def test_a_secret_that_is_not_the_published_key_is_refused(env, monkeypatch, capsys):
    published, _ = generate_mldsa44_keypair()
    _, secret = generate_mldsa44_keypair()
    monkeypatch.setattr(mint, "DID_DOCUMENT", _did_document(env, published))
    monkeypatch.setenv("VOUCH_CONFORMANCE_MLDSA_SECRET", base64.b64encode(secret).decode())
    code, out = _run(env)
    assert code == 1 and not out.exists()
    assert "does not match the ML-DSA-44 key" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["not base64!", base64.b64encode(b"\x00" * 32).decode()])
def test_a_secret_that_is_not_an_ml_dsa_44_key_is_refused(env, monkeypatch, capsys, value):
    monkeypatch.setenv("VOUCH_CONFORMANCE_MLDSA_SECRET", value)
    code, _ = _run(env)
    assert code == 1
    assert "is not an ML-DSA-44 secret key" in capsys.readouterr().err


def test_the_published_conformance_key_is_found():
    assert mint.published_mldsa_key() is not None
