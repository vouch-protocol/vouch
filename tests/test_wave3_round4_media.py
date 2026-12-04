"""Wave 3 round 4: audio covenant answers and trust-anchor PEM files."""

from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

# --- L5: the covenant answers only for a verified identity --------------------


def _verifier_reporting(monkeypatch, **fields):
    from vouch.profiles.media.audio import AudioProvenanceInfo, AudioVerifier, VouchCovenant

    verifier = AudioVerifier()
    info = AudioProvenanceInfo(
        has_c2pa=True,
        has_watermark=False,
        covenant=VouchCovenant(ai_training=False, voice_cloning=True),
        **fields,
    )
    monkeypatch.setattr(verifier, "verify", lambda path: info)
    return verifier


def test_a_covenant_without_a_verified_identity_does_not_answer(monkeypatch):
    verifier = _verifier_reporting(
        monkeypatch,
        validation_status="valid",
        identity_verified=False,
        identity_error="no Vouch Protocol credential ties this DID to the manifest",
    )
    allowed, reason = verifier.check_covenant_compliance("forged.wav", "ai_training")
    assert allowed is True  # the default, not the forged covenant's DENY
    assert "not verified" in reason and "no Vouch Protocol credential" in reason
    allowed, reason = verifier.check_covenant_compliance(
        "forged.wav", "voice_cloning", default_allowed=False
    )
    assert allowed is False  # the forged covenant's ALLOW is ignored
    assert "refused by default" in reason
    assert "Covenant ALLOWs" not in reason


def test_a_covenant_in_an_invalid_manifest_does_not_answer(monkeypatch):
    verifier = _verifier_reporting(monkeypatch, validation_status="invalid", identity_verified=True)
    allowed, reason = verifier.check_covenant_compliance("x.wav", "ai_training")
    assert allowed is True and "not valid" in reason


def test_a_verified_covenant_answers(monkeypatch):
    verifier = _verifier_reporting(monkeypatch, validation_status="valid", identity_verified=True)
    assert verifier.check_covenant_compliance("x.wav", "ai_training") == (
        False,
        "Covenant DENYs ai_training",
    )
    assert verifier.check_covenant_compliance("x.wav", "voice_cloning")[0] is True


# --- L6: trust-anchor PEM text around the certificates ------------------------


def _ca_pem() -> bytes:
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, algorithm=None)
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _commented(pem: bytes) -> bytes:
    return "# Vertrauensanker für die Prüfung – ünïcødé\n".encode() + pem


def test_bridge_trust_anchor_file_with_non_ascii_text_loads(tmp_path):
    from vouch.servers.media.config import load_trust_anchors

    pem = _ca_pem()
    path = tmp_path / "anchors.pem"
    path.write_bytes(_commented(pem))
    assert load_trust_anchors(str(path)) == pem.decode("ascii")


def test_bridge_trust_anchor_file_that_is_not_text_gives_a_plain_error(tmp_path):
    from vouch.servers.media.config import BridgeConfigError, load_trust_anchors

    path = tmp_path / "anchors.pem"
    path.write_bytes("ünïcødé, no certificate here".encode("latin-1"))
    with pytest.raises(BridgeConfigError, match="must hold PEM certificates"):
        load_trust_anchors(str(path))


def test_media_trust_anchors_with_non_ascii_text_load():
    from vouch.profiles.media.c2pa import trust_anchor_pem

    pem = _ca_pem()
    assert trust_anchor_pem(_commented(pem)) == pem.decode("ascii")
    assert trust_anchor_pem(_commented(pem).decode("utf-8")) == pem.decode("ascii")
    with pytest.raises(ValueError, match="no certificate|not PEM"):
        trust_anchor_pem("ünïcødé only")


# --- D3: verify_image_native can refuse older record formats ------------------


def _format_3_1_record(tmp_path):
    pytest.importorskip("PIL.Image")
    import base64
    import json

    from PIL import Image

    from vouch.profiles.media.native import (
        VouchMediaSignature,
        compute_image_hash,
        generate_keypair,
        sign_image_native,
        signature_payload,
    )

    key, did = generate_keypair()
    src = tmp_path / "src.png"
    Image.new("RGB", (16, 16), (1, 2, 3)).save(str(src))
    out = tmp_path / "signed.png"
    result = sign_image_native(
        src, key, did=did, display_name="S", output_path=out, create_sidecar=True
    )
    assert result.success, result.error
    side = out.with_suffix(".png.vouch")
    record = json.loads(side.read_text())
    record["version"] = "3.1"
    record["image_hash"] = compute_image_hash(out, pixel_version=3)
    record["signature"] = ""
    unsigned = VouchMediaSignature.from_json(json.dumps(record))
    record["signature"] = base64.b64encode(key.sign(signature_payload(unsigned))).decode()
    side.write_text(json.dumps(record))
    return out


def test_min_version_refuses_an_older_record(tmp_path):
    from vouch.profiles.media.native import verify_image_native

    out = _format_3_1_record(tmp_path)
    assert verify_image_native(out).is_valid is True  # default: accepted, with a warning
    assert verify_image_native(out, min_version="3.1").is_valid is True
    strict = verify_image_native(out, min_version="3.2")
    assert strict.is_valid is False
    assert "format 3.1" in strict.error and "3.2" in strict.error
    with pytest.raises(ValueError):
        verify_image_native(out, min_version="9.9")


def test_min_version_accepts_a_current_record(tmp_path):
    pytest.importorskip("PIL.Image")
    from PIL import Image

    from vouch.profiles.media.native import generate_keypair, sign_image_native, verify_image_native

    key, did = generate_keypair()
    src = tmp_path / "src.png"
    Image.new("RGB", (16, 16), (1, 2, 3)).save(str(src))
    out = tmp_path / "signed.png"
    assert sign_image_native(
        src, key, did=did, display_name="S", output_path=out, create_sidecar=True
    ).success
    result = verify_image_native(out, min_version="3.2")
    assert result.is_valid is True and result.warning is None
