"""Tests for C2PA signing in the audio library (AudioSigner.sign_c2pa).

A signed result means the output carries an embedded manifest the C2PA
reader validates. Without a certificate chain or key, signing raises.
"""

import base64
import io
import json
import math
import struct

import pytest

c2pa = pytest.importorskip("c2pa")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch import Signer, generate_identity  # noqa: E402
from vouch.profiles.media.audio import AudioSigner, MockWatermarker  # noqa: E402
from vouch.profiles.media.c2pa import generate_self_signed_certificate  # noqa: E402


def _wav(path, seconds=0.25, rate=16000):
    n = int(rate * seconds)
    buf = io.BytesIO()
    buf.write(b"RIFF" + struct.pack("<I", 36 + n * 2) + b"WAVE")
    buf.write(b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16))
    buf.write(b"data" + struct.pack("<I", n * 2))
    for i in range(n):
        buf.write(struct.pack("<h", int(math.sin(i / 7.0) * 9000)))
    path.write_bytes(buf.getvalue())
    return path


def _verifier(chain):
    """A verifier that trusts the throwaway test CA that issued ``chain``.

    Current c2pa releases report a manifest signed under an unknown CA as
    untrusted, so the test CA (the last certificate in the chain) is given
    as a trust anchor, the way a local test is meant to.
    """
    from cryptography import x509

    from vouch.profiles.media.audio import AudioVerifier

    ca = x509.load_pem_x509_certificates(chain)[-1].public_bytes(serialization.Encoding.PEM)
    return AudioVerifier(MockWatermarker(), allow_did_resolution=False, trust_anchors=ca)


def _key_and_chain():
    key = Ed25519PrivateKey.generate()
    return key, generate_self_signed_certificate(key, "audio signer")


def test_signing_without_a_certificate_raises_and_writes_nothing(tmp_path):
    src = _wav(tmp_path / "a.wav")
    out = tmp_path / "out.wav"
    signer = AudioSigner(did="did:web:voice.example", private_key=Ed25519PrivateKey.generate())
    with pytest.raises(ValueError):
        signer.sign_c2pa(src, out)
    assert not out.exists()


def test_signing_without_a_key_raises(tmp_path):
    _key, chain = _key_and_chain()
    signer = AudioSigner(did="did:web:voice.example", certificate_chain=chain)
    with pytest.raises(ValueError):
        signer.sign_c2pa(_wav(tmp_path / "a.wav"), tmp_path / "out.wav")


def test_a_signed_file_carries_a_manifest_that_validates(tmp_path):
    key, chain = _key_and_chain()
    signer = AudioSigner(
        did="did:web:voice.example", private_key=key, certificate_chain=chain, display_name="V"
    )
    result = signer.sign_c2pa(_wav(tmp_path / "a.wav"), tmp_path / "out.wav", title="Take 1")
    assert result.success is True, result.error
    info = _verifier(chain).verify(result.output_path)
    assert info.has_c2pa is True
    assert info.validation_status == "valid"
    # No credential from the DID: the identity is only a claim.
    assert info.identity_verified is False
    assert info.signer_did is None
    assert info.claimed_did == "did:web:voice.example"


@pytest.mark.parametrize("form", ["object", "pem", "raw"])
def test_the_identity_verifies_with_a_credential_from_the_did(tmp_path, form):
    kp = generate_identity()
    key, chain = _key_and_chain()
    if form == "pem":
        key = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    elif form == "raw":
        key = key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    signer = AudioSigner(
        did=kp.did,
        private_key=key,
        certificate_chain=chain,
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
    )
    result = signer.sign_c2pa(_wav(tmp_path / "a.wav"), tmp_path / "out.wav")
    assert result.success is True, result.error
    info = _verifier(chain).verify(result.output_path)
    assert info.identity_verified is True
    assert info.signer_did == kp.did


def test_a_key_that_is_not_the_certificates_key_never_reports_success(tmp_path):
    _key, chain = _key_and_chain()
    signer = AudioSigner(
        did="did:web:voice.example",
        private_key=Ed25519PrivateKey.generate(),
        certificate_chain=chain,
    )
    out = tmp_path / "out.wav"
    result = signer.sign_c2pa(_wav(tmp_path / "a.wav"), out)
    assert result.success is False
    assert result.error
    assert not out.exists()


def test_a_manifest_that_does_not_validate_is_not_success(tmp_path, monkeypatch):
    import vouch.profiles.media.c2pa as media

    real = media.read_embedded_manifest

    def failing(data, mime_type):
        store = real(data, mime_type)
        store["validation_state"] = "Invalid"
        return store

    monkeypatch.setattr(media, "read_embedded_manifest", failing)
    key, chain = _key_and_chain()
    signer = AudioSigner(did="did:web:voice.example", private_key=key, certificate_chain=chain)
    out = tmp_path / "out.wav"
    result = signer.sign_c2pa(_wav(tmp_path / "a.wav"), out)
    assert result.success is False
    assert not out.exists()


def test_a_did_key_signer_from_a_jwk(tmp_path):
    """The Vouch Protocol key and the C2PA key can be the same Ed25519 key."""
    kp = generate_identity()
    key = Ed25519PrivateKey.from_private_bytes(
        base64.urlsafe_b64decode(jwk.JWK.from_json(kp.private_key_jwk).d + "==")
    )
    chain = generate_self_signed_certificate(key, kp.did)
    signer = AudioSigner(
        did=kp.did,
        private_key=key,
        certificate_chain=chain,
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
    )
    result = signer.sign_c2pa(_wav(tmp_path / "a.wav"), tmp_path / "out.wav")
    assert result.success is True, result.error
    assert json.loads(json.dumps(result.manifest_hash)) != "unsigned-no-cert"
    assert _verifier(chain).verify(result.output_path).signer_did == kp.did
