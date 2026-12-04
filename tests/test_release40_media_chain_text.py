"""Signer certificate chains are parsed, never read as ASCII.

A PEM chain exported by common tools can carry text around the certificates
("Bag Attributes", a friendly name in any language). The fingerprint and the
audio signer used to decode the chain as ASCII and failed on such a chain.
They now parse it and write the certificates back out, the way trust anchors
are read.
"""

import io
import math
import struct

import pytest

pytest.importorskip("c2pa")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from vouch import Signer, generate_identity  # noqa: E402
from vouch.profiles.media.c2pa import (  # noqa: E402
    certificate_chain_pem,
    certificate_fingerprint,
    generate_self_signed_certificate,
)


def _with_text_around(chain: bytes) -> bytes:
    out = []
    for cert in x509.load_pem_x509_certificates(chain):
        out.append("Bag Attributes\n    friendlyName: Zoë Studio – Ünïcode\n".encode("utf-8"))
        out.append(cert.public_bytes(serialization.Encoding.PEM))
    return b"".join(out)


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


def test_the_fingerprint_reads_a_chain_with_text_around_it():
    chain = generate_self_signed_certificate(Ed25519PrivateKey.generate(), "fp")
    noisy = _with_text_around(chain)
    assert certificate_fingerprint(noisy) == certificate_fingerprint(chain)
    assert certificate_fingerprint(noisy.decode("utf-8")) == certificate_fingerprint(chain)


def test_the_chain_is_written_back_as_the_certificates_alone():
    chain = generate_self_signed_certificate(Ed25519PrivateKey.generate(), "pem")
    clean = certificate_chain_pem(_with_text_around(chain))
    assert clean == chain.decode("ascii")
    assert "Bag Attributes" not in clean


@pytest.mark.parametrize("bad", [b"", b"no certificate here", "Zoë".encode("utf-8"), 42])
def test_a_chain_without_a_certificate_is_a_value_error(bad):
    with pytest.raises(ValueError):
        certificate_fingerprint(bad)
    with pytest.raises(ValueError):
        certificate_chain_pem(bad)


def test_the_audio_signer_signs_with_a_chain_with_text_around_it(tmp_path):
    from vouch.profiles.media.audio import AudioSigner, AudioVerifier, MockWatermarker

    kp = generate_identity()
    key = Ed25519PrivateKey.generate()
    chain = generate_self_signed_certificate(key, kp.did)
    signer = AudioSigner(
        did=kp.did,
        private_key=key,
        certificate_chain=_with_text_around(chain),
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
    )
    result = signer.sign_c2pa(_wav(tmp_path / "a.wav"), tmp_path / "out.wav")
    assert result.success is True, result.error
    ca = x509.load_pem_x509_certificates(chain)[-1].public_bytes(serialization.Encoding.PEM)
    info = AudioVerifier(MockWatermarker(), allow_did_resolution=False, trust_anchors=ca).verify(
        result.output_path
    )
    assert info.identity_verified is True
    assert info.signer_did == kp.did
