"""Adversarial tests for native (sidecar) media signatures.

The key in a record must be the signer DID's key, and every field a verifier
shows must be inside the signature.
"""

import argparse
import base64
import io
import json
from contextlib import redirect_stdout

import pytest

Image = pytest.importorskip("PIL.Image")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from vouch.profiles.media.native import (  # noqa: E402
    generate_keypair,
    sign_image_native,
    verify_image_native,
)


def _image(path, color=(0, 128, 255), size=(32, 32)):
    Image.new("RGB", size, color).save(str(path))
    return path


def _sign(tmp_path, key, did, **kw):
    out = tmp_path / "signed.png"
    result = sign_image_native(
        _image(tmp_path / "src.png"),
        key,
        did=did,
        display_name=kw.pop("display_name", "Signer"),
        output_path=out,
        create_sidecar=True,
        **kw,
    )
    assert result.success, result.error
    return out, out.with_suffix(".png.vouch")


def _raw(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# --- H4: the key must be the DID's key ----------------------------------------


def test_a_did_web_signature_with_a_key_the_document_does_not_list_fails(tmp_path, monkeypatch):
    from vouch.did import web as did_web

    attacker = Ed25519PrivateKey.generate()
    out, _side = _sign(tmp_path, attacker, "did:web:reuters.com", display_name="Reuters")
    real = Ed25519PrivateKey.generate()
    doc = did_web.DIDDocument.from_json(_did_document("did:web:reuters.com", _raw(real)))
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda did, timeout=10.0: doc)
    result = verify_image_native(out)
    assert result.is_valid is False


def test_a_did_web_signature_offline_cannot_be_checked(tmp_path):
    attacker = Ed25519PrivateKey.generate()
    out, _side = _sign(tmp_path, attacker, "did:web:reuters.com")
    result = verify_image_native(out, allow_did_resolution=False)
    assert result.is_valid is False


def test_a_did_web_signature_with_the_listed_key_verifies(tmp_path, monkeypatch):
    from vouch.did import web as did_web

    key = Ed25519PrivateKey.generate()
    out, _side = _sign(tmp_path, key, "did:web:photos.example.com")
    doc = did_web.DIDDocument.from_json(_did_document("did:web:photos.example.com", _raw(key)))
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda did, timeout=10.0: doc)
    result = verify_image_native(out)
    assert result.is_valid is True
    assert result.key_source == "did:web"


def test_a_did_key_record_carrying_another_key_fails(tmp_path):
    victim_key, victim_did = generate_keypair()
    attacker = Ed25519PrivateKey.generate()
    # Signing refuses a did:key that is not the signing key's own.
    refused = sign_image_native(
        _image(tmp_path / "x.png"), attacker, did=victim_did, display_name="V", create_sidecar=True
    )
    assert refused.success is False
    # A record forged by hand fails too.
    out, side = _sign(tmp_path, attacker, _did_key(attacker))
    record = json.loads(side.read_text())
    record["did"] = victim_did
    side.write_text(json.dumps(record))
    assert verify_image_native(out).is_valid is False


def test_a_pinned_key_must_match(tmp_path):
    key = Ed25519PrivateKey.generate()
    out, _side = _sign(tmp_path, key, "did:web:photos.example.com")
    other = Ed25519PrivateKey.generate()
    assert verify_image_native(out, public_key=other.public_key()).is_valid is False
    assert verify_image_native(out, public_key=key.public_key()).is_valid is True


# --- H4: every field shown is signed ------------------------------------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("claim_type", "captured"),
        ("chain_depth", 3),
        ("chain_id", "vouch:chain:attacker"),
        ("parent_hash", "0" * 16),
        ("credentials", [{"issuer_name": "Reuters", "role": "Staff Photographer"}]),
        ("display_name", "Reuters Photo Desk"),
        ("email", "photos@reuters.com"),
        ("credential_type", "PRO"),
        ("timestamp", "2020-01-01T00:00:00+00:00"),
    ],
)
def test_editing_any_shown_field_breaks_the_signature(tmp_path, field, value):
    key, did = generate_keypair()
    out, side = _sign(tmp_path, key, did)
    assert verify_image_native(out).is_valid is True
    record = json.loads(side.read_text())
    record[field] = value
    side.write_text(json.dumps(record))
    assert verify_image_native(out).is_valid is False


def test_a_version_2_record_is_refused_with_a_reason(tmp_path):
    key, did = generate_keypair()
    out, side = _sign(tmp_path, key, did)
    record = json.loads(side.read_text())
    # A record signed the 2.0 way: only some fields, under the old payload.
    payload = {
        "version": "2.0",
        "image_hash": record["image_hash"],
        "did": did,
        "display_name": record["display_name"],
        "email": record["email"],
        "timestamp": record["timestamp"],
        "credential_type": record["credential_type"],
    }
    old = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    record["version"] = "2.0"
    record["signature"] = base64.b64encode(key.sign(old)).decode()
    record["claim_type"] = "captured"
    side.write_text(json.dumps(record))
    result = verify_image_native(out)
    assert result.is_valid is False
    assert "older" in result.error


def test_the_pixel_digest_covers_the_image_size(tmp_path):
    from vouch.profiles.media.native import compute_image_hash

    a = tmp_path / "a.png"
    b = tmp_path / "b.png"
    Image.frombytes("L", (4, 2), bytes(range(8))).save(str(a))
    Image.frombytes("L", (2, 4), bytes(range(8))).save(str(b))
    assert compute_image_hash(a) != compute_image_hash(b)


def test_the_cli_does_not_show_a_forged_record(tmp_path, monkeypatch):
    from vouch.did import web as did_web
    from vouch.cli import _cmd_media_verify_native

    def offline(did, timeout=10.0):
        raise OSError("no network in tests")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", offline)
    attacker = Ed25519PrivateKey.generate()
    out, side = _sign(tmp_path, attacker, "did:web:reuters.com", display_name="Reuters")
    record = json.loads(side.read_text())
    record["claim_type"] = "captured"
    record["credentials"] = [{"issuer_name": "Reuters", "role": "Staff Photographer"}]
    side.write_text(json.dumps(record))
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = _cmd_media_verify_native(argparse.Namespace(image=str(out), json=False))
    assert code == 1
    assert "CAPTURED" not in buf.getvalue()
    assert "Staff Photographer" not in buf.getvalue()


# --- helpers ------------------------------------------------------------------


def _did_key(key):
    from vouch.crypto import multikey

    return "did:key:" + multikey.encode_ed25519_public(_raw(key))


def _did_document(did, raw):
    from vouch.crypto import multikey

    vm = f"{did}#key-1"
    return {
        "@context": ["https://www.w3.org/ns/did/v1"],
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


# --- the record covers the whole file -------------------------------------------


def _exif_ifd(entries):
    """EXIF bytes (with the Exif header) holding the given IFD0 entries."""
    import struct

    body = b"II*\x00" + struct.pack("<I", 8) + struct.pack("<H", len(entries))
    for tag, kind, count, value in entries:
        body += struct.pack("<HHI", tag, kind, count) + value
    return b"Exif\x00\x00" + body + struct.pack("<I", 0)


def _with_app1(jpeg, app1):
    import struct

    return jpeg[:2] + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + jpeg[2:]


def _png_chunk(kind, data):
    import struct
    import zlib

    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def _signed_file(tmp_path, name, data):
    key, did = generate_keypair()
    src = tmp_path / ("src_" + name)
    src.write_bytes(data)
    out = tmp_path / name
    result = sign_image_native(src, key, did, "Signer", output_path=out, create_sidecar=True)
    assert result.success, result.error
    assert verify_image_native(out).is_valid is True
    return out


def _base_image():
    img = Image.new("RGB", (60, 20), (0, 0, 255))
    img.paste((255, 0, 0), (0, 0, 20, 20))
    return img


def _jpeg(img, app1=None):
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=95)
    data = buf.getvalue()
    return _with_app1(data, app1) if app1 else data


def _png(img):
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


def _edit_orientation_type(data):
    import struct

    short = struct.pack("<HHI", 0x0112, 3, 1) + struct.pack("<HH", 6, 0)
    long_ = struct.pack("<HHI", 0x0112, 4, 1) + struct.pack("<I", 6)
    return data.replace(short, long_, 1)


def _add_two_orientations(data):
    import struct

    entries = [
        (0x0112, 3, 1, struct.pack("<HH", 3, 0)),
        (0x0112, 3, 1, struct.pack("<HH", 1, 0)),
    ]
    return _with_app1(data, _exif_ifd(entries))


def _add_cicp(data):
    at = data.index(b"IDAT") - 4
    return data[:at] + _png_chunk(b"cICP", bytes([1, 8, 0, 1])) + data[at:]


def _move_exif_after_idat(data):
    import struct

    at = data.index(b"eXIf") - 4
    size = struct.unpack(">I", data[at : at + 4])[0]
    chunk = data[at : at + 12 + size]
    rest = data[:at] + data[at + 12 + size :]
    end = rest.index(b"IEND") - 4
    return rest[:end] + chunk + rest[end:]


def _png_with_exif():
    import struct

    data = _png(_base_image())
    exif = _exif_ifd([(0x0112, 3, 1, struct.pack("<HH", 6, 0))])[6:]
    at = data.index(b"IDAT") - 4
    return data[:at] + _png_chunk(b"eXIf", exif) + data[at:]


def _orientation_jpeg():
    import struct

    return _jpeg(_base_image(), _exif_ifd([(0x0112, 3, 1, struct.pack("<HH", 6, 0))]))


@pytest.mark.parametrize(
    "name,make,edit",
    [
        ("retyped.jpg", _orientation_jpeg, _edit_orientation_type),
        ("twice.jpg", lambda: _jpeg(_base_image()), _add_two_orientations),
        ("cicp.png", lambda: _png(_base_image()), _add_cicp),
        ("exif_late.png", _png_with_exif, _move_exif_after_idat),
        ("trailing.png", lambda: _png(_base_image()), lambda d: d + b"extra"),
    ],
)
def test_a_change_to_how_a_browser_shows_the_image_breaks_the_record(tmp_path, name, make, edit):
    out = _signed_file(tmp_path, name, make())
    edited = edit(out.read_bytes())
    assert edited != out.read_bytes()
    out.write_bytes(edited)
    result = verify_image_native(out)
    assert result.is_valid is False


def test_a_change_to_animation_timing_breaks_the_record(tmp_path):
    frames = [Image.new("P", (8, 8), i) for i in (1, 2)]
    buf = io.BytesIO()
    frames[0].save(buf, "GIF", save_all=True, append_images=frames[1:], duration=100, loop=0)
    out = _signed_file(tmp_path, "anim.gif", buf.getvalue())
    data = out.read_bytes()
    # The graphic control extension stores the delay in hundredths of a second.
    at = data.index(b"\x21\xf9\x04")
    edited = data[: at + 4] + b"\xc8\x00" + data[at + 6 :]
    assert edited != data
    out.write_bytes(edited)
    assert verify_image_native(out).is_valid is False


def test_a_current_record_carries_the_file_digest(tmp_path):
    from vouch.profiles.media.native import compute_file_digest

    key, did = generate_keypair()
    out, side = _sign(tmp_path, key, did)
    record = json.loads(side.read_text())
    assert record["version"] == "3.2"
    assert record["image_hash"] == compute_file_digest(out)
    with open(out, "rb") as f:
        assert compute_file_digest(f) == record["image_hash"]


def test_a_format_3_1_record_still_verifies_with_a_warning(tmp_path):
    from vouch.profiles.media.native import (
        VouchMediaSignature,
        WARNING_LISTED_SETTINGS_ONLY,
        compute_image_hash,
        signature_payload,
    )

    key, did = generate_keypair()
    out, side = _sign(tmp_path, key, did)
    record = json.loads(side.read_text())
    record["version"] = "3.1"
    record["image_hash"] = compute_image_hash(out, pixel_version=3)
    record["signature"] = ""
    unsigned = VouchMediaSignature.from_json(json.dumps(record))
    record["signature"] = base64.b64encode(key.sign(signature_payload(unsigned))).decode()
    side.write_text(json.dumps(record))
    result = verify_image_native(out)
    assert result.is_valid is True
    assert result.warning == WARNING_LISTED_SETTINGS_ONLY
    # A current record verifies with no warning.
    fresh_dir = tmp_path / "fresh"
    fresh_dir.mkdir()
    fresh, _ = _sign(fresh_dir, *generate_keypair())
    assert verify_image_native(fresh).warning is None


def test_a_record_cannot_be_moved_to_the_older_format(tmp_path):
    key, did = generate_keypair()
    out, side = _sign(tmp_path, key, did)
    record = json.loads(side.read_text())
    record["version"] = "3.1"
    side.write_text(json.dumps(record))
    assert verify_image_native(out).is_valid is False


def test_the_default_pixel_digest_is_unchanged(tmp_path):
    from vouch.profiles.media.native import PIXEL_DIGEST_VERSION, compute_image_hash

    path = _image(tmp_path / "p.png")
    assert PIXEL_DIGEST_VERSION == 3
    assert compute_image_hash(path) == compute_image_hash(path, pixel_version=3)
    assert compute_image_hash(path) != compute_image_hash(path, pixel_version=4)
