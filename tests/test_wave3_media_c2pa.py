"""Adversarial tests for C2PA media verification.

A manifest counts only when the C2PA reader validates it, and a DID or name
counts only when a Vouch Protocol credential from that DID ties it to the
image. Anyone can write any DID into a manifest they sign themselves.
"""

import argparse
import base64
import io
import json
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

import pytest

c2pa = pytest.importorskip("c2pa")
Image = pytest.importorskip("PIL.Image")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch import Signer, generate_identity  # noqa: E402
from vouch.profiles.media.c2pa import DIGITAL_SOURCE_TYPE, MediaVerifier, VouchIdentity  # noqa: E402

# Current c2pa releases report a manifest signed under a CA nobody trusts as
# untrusted, and then never read its identity. These tests are about the
# identity, so every throwaway CA a test makes (the attacker's too) is kept
# here and given to the verifier as a trust anchor.
_TEST_CAS = []


@pytest.fixture(autouse=True)
def _fresh_test_cas():
    _TEST_CAS.clear()
    yield
    _TEST_CAS.clear()
    # c2pa releases without a Context keep one settings object per thread,
    # so anchors given to one read stay for the next raw c2pa.Reader. Clear
    # them so each test starts from the defaults.
    if not hasattr(getattr(c2pa, "Context", None), "from_dict"):
        from vouch.profiles.media.c2pa import _legacy_load_settings

        _legacy_load_settings(None)


def _trust(chain_pem):
    ca = x509.load_pem_x509_certificates(chain_pem)[-1]
    _TEST_CAS.append(ca.public_bytes(serialization.Encoding.PEM))


def _verifier():
    return MediaVerifier(trust_anchors=b"".join(_TEST_CAS) or None)


def _name(cn):
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Attacker"),
        ]
    )


def _cert(subject_key, subject_cn, issuer_key, issuer_cn, ca):
    now = datetime.now(timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(subject_cn))
        .issuer_name(_name(issuer_cn))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), critical=False
        )
    )
    if ca:
        b = b.add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            critical=True,
        )
    else:
        b = b.add_extension(
            x509.KeyUsage(True, True, False, False, False, False, False, False, False),
            critical=True,
        )
        b = b.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False
        )
        b = b.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    return b.sign(issuer_key, algorithm=None).public_bytes(serialization.Encoding.PEM)


def _attacker_signer():
    """A throwaway key and certificate chain nobody vouches for."""
    ca = Ed25519PrivateKey.generate()
    key = Ed25519PrivateKey.generate()
    chain = _cert(key, "anyone", ca, "Attacker Root", False) + _cert(
        ca, "Attacker Root", ca, "Attacker Root", True
    )
    _trust(chain)
    return c2pa.Signer.from_callback(
        lambda data: key.sign(data), c2pa.C2paSigningAlg.ED25519, chain.decode(), None
    )


def _manifest(identity_data):
    return {
        "claim_generator": "Test/1.0",
        "claim_generator_info": [{"name": "Test", "version": "1.0"}],
        "title": "photo.jpg",
        "assertions": [
            {
                "label": "c2pa.actions",
                "data": {
                    "actions": [
                        {"action": "c2pa.created", "digitalSourceType": DIGITAL_SOURCE_TYPE}
                    ]
                },
            },
            {"label": "vouch.identity", "data": identity_data},
        ],
    }


def _image(path, color=(200, 30, 30), size=(64, 64)):
    Image.new("RGB", size, color).save(str(path), "JPEG", quality=95)
    return path


def _sign_manifest(src, dest, identity_data):
    c2pa.Builder(json.dumps(_manifest(identity_data))).sign_file(
        source_path=str(src), dest_path=str(dest), signer=_attacker_signer()
    )
    return dest


def _ed25519(kp):
    key = jwk.JWK.from_json(kp.private_key_jwk)
    return Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(key.d + "=="))


def _signed_with_identity(tmp_path, name="Real Signer", color=(10, 20, 30)):
    """An image signed the supported way: the DID's own credential ties the
    identity to the pixels."""
    from vouch.profiles.media.c2pa import MediaSigner, generate_self_signed_certificate

    kp = generate_identity()
    priv = _ed25519(kp)
    src = _image(tmp_path / f"src-{name.replace(' ', '')}.jpg", color=color)
    out = tmp_path / f"signed-{name.replace(' ', '')}.jpg"
    chain = generate_self_signed_certificate(priv, kp.did)
    _trust(chain)
    signer = MediaSigner(
        priv,
        chain,
        VouchIdentity(did=kp.did, display_name=name, email="me@example.com"),
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
        tsa_url=None,
    )
    result = signer.sign_image(src, out)
    assert result.success, result.error
    return kp, out


def _identity_data(path):
    with open(path, "rb") as f:
        manifest = json.loads(c2pa.Reader("image/jpeg", f).json())
    active = manifest["manifests"][manifest["active_manifest"]]
    return next(a["data"] for a in active["assertions"] if a["label"] == "vouch.identity")


# --- H3: the reader's validation result decides ------------------------------


def test_changed_pixels_make_the_manifest_invalid(tmp_path):
    out = _sign_manifest(
        _image(tmp_path / "a.jpg"),
        tmp_path / "signed.jpg",
        {"did": "did:web:example.com", "display_name": "Anyone"},
    )
    data = bytearray(out.read_bytes())
    for i in range(len(data) - 40, len(data) - 8):
        data[i] ^= 0x55
    tampered = tmp_path / "tampered.jpg"
    tampered.write_bytes(bytes(data))
    result = _verifier().verify_image(tampered)
    assert result.is_valid is False
    assert result.signer_identity is None


def test_a_self_made_manifest_does_not_prove_the_did_it_names(tmp_path):
    out = _sign_manifest(
        _image(tmp_path / "a.jpg"),
        tmp_path / "signed.jpg",
        {"did": "did:web:reuters.com", "display_name": "Reuters Photo Desk"},
    )
    result = _verifier().verify_image(out)
    assert result.signer_identity is None
    assert result.identity_verified is False
    assert result.claimed_identity.did == "did:web:reuters.com"


def test_an_identity_tied_by_the_dids_own_credential_verifies(tmp_path):
    kp, out = _signed_with_identity(tmp_path)
    result = _verifier().verify_image(out)
    assert result.is_valid is True
    assert result.validation_state in ("Valid", "Trusted")
    assert result.identity_verified is True
    assert result.signer_identity.did == kp.did
    assert result.signer_identity.display_name == "Real Signer"


def test_a_credential_copied_onto_other_pixels_does_not_verify(tmp_path):
    _kp, out = _signed_with_identity(tmp_path)
    stolen = _identity_data(out)
    forged = _sign_manifest(
        _image(tmp_path / "other.jpg", color=(0, 255, 0)), tmp_path / "forged.jpg", stolen
    )
    result = _verifier().verify_image(forged)
    assert result.is_valid is True
    assert result.identity_verified is False
    assert result.signer_identity is None


def test_a_changed_name_next_to_a_real_credential_does_not_verify(tmp_path):
    _kp, out = _signed_with_identity(tmp_path)
    stolen = dict(_identity_data(out))
    stolen["display_name"] = "Reuters Photo Desk"
    # The same pixels, re-signed by someone else with the name changed.
    same = _image(tmp_path / "plain.jpg", color=(10, 20, 30))
    forged = _sign_manifest(same, tmp_path / "f.jpg", stolen)
    result = _verifier().verify_image(forged)
    assert result.is_valid is True
    assert result.identity_verified is False
    # With the name left alone, a copy re-signed by someone else does not
    # verify either: the credential is tied to the manifest it was made for.
    copied = _sign_manifest(same, tmp_path / "h.jpg", _identity_data(out))
    assert _verifier().verify_image(copied).identity_verified is False


def test_two_identity_assertions_are_not_reported(tmp_path):
    _kp, out = _signed_with_identity(tmp_path)
    real = _identity_data(out)
    manifest = _manifest(real)
    manifest["assertions"].append(
        {"label": "vouch.identity", "data": {"did": "did:web:reuters.com", "display_name": "R"}}
    )
    forged = tmp_path / "two.jpg"
    c2pa.Builder(json.dumps(manifest)).sign_file(
        source_path=str(_image(tmp_path / "p.jpg", color=(10, 20, 30))),
        dest_path=str(forged),
        signer=_attacker_signer(),
    )
    result = _verifier().verify_image(forged)
    assert result.signer_identity is None


def test_the_cli_fails_an_unverified_identity_claim(tmp_path):
    from vouch.cli import _cmd_media_verify_c2pa

    out = _sign_manifest(
        _image(tmp_path / "a.jpg"),
        tmp_path / "signed.jpg",
        {"did": "did:web:reuters.com", "display_name": "Reuters Photo Desk"},
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        anchors = tmp_path / "test-ca.pem"
        anchors.write_bytes(b"".join(_TEST_CAS))
        code = _cmd_media_verify_c2pa(
            argparse.Namespace(image=str(out), json=True, trust_anchors=str(anchors))
        )
    report = json.loads(buf.getvalue())
    assert code == 1
    assert "signer" not in report
    assert report["identity_verified"] is False


# --- D3: the test certificate helper makes a chain c2pa accepts ---------------


def test_the_test_certificate_helper_signs(tmp_path):
    from vouch.profiles.media.c2pa import generate_self_signed_certificate

    key = Ed25519PrivateKey.generate()
    chain = generate_self_signed_certificate(key, "me")
    signer = c2pa.Signer.from_callback(
        lambda data: key.sign(data), c2pa.C2paSigningAlg.ED25519, chain.decode(), None
    )
    out = tmp_path / "b.jpg"
    c2pa.Builder(json.dumps(_manifest({"did": "did:web:me.example"}))).sign_file(
        source_path=str(_image(tmp_path / "a.jpg")), dest_path=str(out), signer=signer
    )
    with open(out, "rb") as f:
        assert json.loads(c2pa.Reader("image/jpeg", f).json())["validation_state"] == "Valid"
