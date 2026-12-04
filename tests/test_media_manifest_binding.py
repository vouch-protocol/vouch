"""Tests for media verification: identities tied to their manifest, digests
that cover how an image is shown, embedded-only manifests, and audio checks.

- A Vouch Protocol identity in a C2PA manifest verifies only in the manifest
  it was made for: same signing certificate, title, claim generator and
  (for images) what the image shows.
- Older identities still verify, with the manifest fields next to them
  reported as unverified.
- The native pixel digest covers orientation and colour settings.
- Only manifests embedded in the file are read; nothing is fetched.
- Audio verification uses the same rules as images.
"""

import argparse
import base64
import http.server
import io
import json
import math
import struct
import threading
import zlib
from contextlib import redirect_stdout

import pytest

c2pa = pytest.importorskip("c2pa")
Image = pytest.importorskip("PIL.Image")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch import Signer, generate_identity  # noqa: E402
from vouch.profiles.media.c2pa import (  # noqa: E402
    DIGITAL_SOURCE_TYPE,
    MediaSigner,
    MediaVerifier,
    VouchIdentity,
    generate_self_signed_certificate,
)

TITLE = "Harbour at dawn"
VOUCH_CLAIM = {
    "claim_generator": "Vouch Protocol/1.0.0",
    "claim_generator_info": [{"name": "Vouch Protocol", "version": "1.0.0"}],
}


# --- helpers ------------------------------------------------------------------

# Current c2pa releases report a manifest signed under a CA nobody trusts as
# untrusted. Every throwaway test CA a test makes is kept here and given to
# the verifiers as a trust anchor, the way a local test is meant to.
_TEST_CAS = []


@pytest.fixture(autouse=True)
def _fresh_test_cas():
    _TEST_CAS.clear()
    yield
    _TEST_CAS.clear()


def _trust(chain_or_root_pem):
    """Trust the CA at the end of a PEM chain (or a lone root PEM)."""
    ca = x509.load_pem_x509_certificates(chain_or_root_pem)[-1]
    _TEST_CAS.append(ca.public_bytes(serialization.Encoding.PEM))


def _test_chain(key, name):
    chain = generate_self_signed_certificate(key, name)
    _trust(chain)
    return chain


def _anchors():
    return b"".join(_TEST_CAS) or None


def _verifier():
    return MediaVerifier(trust_anchors=_anchors())


def _anchors_file(tmp_path):
    path = tmp_path / "test-ca.pem"
    path.write_bytes(_anchors() or b"")
    return str(path)


def _ed25519(kp):
    key = jwk.JWK.from_json(kp.private_key_jwk)
    return Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(key.d + "=="))


def _image(path, color=(30, 120, 200), size=(64, 48)):
    img = Image.new("RGB", size, color)
    img.paste((240, 240, 20), (0, 0, size[0] // 2, size[1] // 2))
    img.save(str(path))
    return path


def _c2pa_signer(key, chain):
    return c2pa.Signer.from_callback(
        lambda data: key.sign(data), c2pa.C2paSigningAlg.ED25519, chain.decode(), None
    )


def _other_signer():
    key = Ed25519PrivateKey.generate()
    return _c2pa_signer(key, _test_chain(key, "someone else"))


def _signed(tmp_path, title=TITLE):
    """An image signed the supported way, plus what signed it."""
    kp = generate_identity()
    priv = _ed25519(kp)
    chain = _test_chain(priv, kp.did)
    src = _image(tmp_path / "src.png")
    out = tmp_path / "signed.png"
    result = MediaSigner(
        priv,
        chain,
        VouchIdentity(did=kp.did, display_name="Harbour Desk"),
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
        tsa_url=None,
    ).sign_image(src, out, title=title)
    assert result.success, result.error
    return kp, _c2pa_signer(priv, chain), src, out


def _identity_data(path, mime="image/png"):
    with open(path, "rb") as f:
        store = json.loads(c2pa.Reader(mime, f).json())
    active = store["manifests"][store["active_manifest"]]
    return next(a["data"] for a in active["assertions"] if a["label"] == "vouch.identity")


def _resign(src, dest, identity_data, signer, title=TITLE, claim=None, mime="image/png"):
    manifest = {
        **(claim or VOUCH_CLAIM),
        "title": title,
        "format": mime,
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
    c2pa.Builder(json.dumps(manifest)).sign_file(
        source_path=str(src), dest_path=str(dest), signer=signer
    )
    return dest


def _with_orientation(src, dest, orientation=6):
    img = Image.open(str(src))
    img.load()
    exif = Image.Exif()
    exif[0x0112] = orientation
    img.save(str(dest), exif=exif.tobytes())
    return dest


# --- identities are tied to their manifest ------------------------------------


def test_a_signed_image_reports_which_fields_the_identity_covers(tmp_path):
    kp, _signer, _src, out = _signed(tmp_path)
    result = _verifier().verify_image(out)
    assert result.identity_verified is True
    assert result.signer_identity.did == kp.did
    assert result.identity_version == 2
    assert result.title == TITLE
    assert result.claim_generator == "Vouch Protocol/1.0.0"
    assert result.unverified_fields == []  # no time stamp, so no signing time


def test_an_identity_copied_into_a_manifest_from_another_signer_is_unverified(tmp_path):
    kp, _signer, src, out = _signed(tmp_path)
    copied = _resign(src, tmp_path / "copy.png", _identity_data(out), _other_signer())
    result = _verifier().verify_image(copied)
    assert result.is_valid is True
    assert result.identity_verified is False
    assert result.signer_identity is None
    assert result.claimed_identity.did == kp.did
    assert result.unverified_fields == ["title", "claim_generator"]


def test_the_identity_covers_the_title(tmp_path):
    _kp, signer, src, out = _signed(tmp_path)
    data = _identity_data(out)
    same = _resign(src, tmp_path / "same.png", data, signer)
    assert _verifier().verify_image(same).identity_verified is True
    retitled = _resign(src, tmp_path / "retitled.png", data, signer, title="Riot at the harbour")
    assert _verifier().verify_image(retitled).identity_verified is False


def test_the_identity_covers_the_claim_generator(tmp_path):
    _kp, signer, src, out = _signed(tmp_path)
    other = {
        "claim_generator": "Other Tool/9.9",
        "claim_generator_info": [{"name": "Other Tool", "version": "9.9"}],
    }
    moved = _resign(src, tmp_path / "moved.png", _identity_data(out), signer, claim=other)
    result = _verifier().verify_image(moved)
    assert result.is_valid is True
    assert result.identity_verified is False


def test_the_identity_covers_how_the_image_is_shown(tmp_path):
    _kp, signer, src, out = _signed(tmp_path)
    turned = _with_orientation(src, tmp_path / "turned.png")
    moved = _resign(turned, tmp_path / "moved.png", _identity_data(out), signer)
    result = _verifier().verify_image(moved)
    assert result.is_valid is True
    assert result.identity_verified is False


@pytest.mark.parametrize("version", [None, 1, "2", 3, True])
def test_the_identity_format_version_cannot_be_changed(tmp_path, version):
    _kp, signer, src, out = _signed(tmp_path)
    data = dict(_identity_data(out))
    if version is None:
        del data["identity_version"]
    else:
        data["identity_version"] = version
    changed = _resign(src, tmp_path / "changed.png", data, signer)
    result = _verifier().verify_image(changed)
    assert result.is_valid is True
    assert result.identity_verified is False


def _older_identity(tmp_path):
    """An image whose identity is in the older format (DID and pixels only),
    re-signed by another signer under a title of their choosing."""
    from vouch.profiles.media.c2pa import identity_binding_resource
    from vouch.profiles.media.native import compute_image_hash

    kp = generate_identity()
    src = _image(tmp_path / "old.png")
    identity = VouchIdentity(did=kp.did, display_name="Old Desk")
    resource = identity_binding_resource(identity, compute_image_hash(src, pixel_version=2))
    credential = Signer(private_key=kp.private_key_jwk, did=kp.did).sign(
        intent={"action": "vouch-media", "target": "c2pa-asset", "resource": resource},
        valid_seconds=3600,
    )
    data = {
        "did": kp.did,
        "display_name": "Old Desk",
        "email": None,
        "credential": {"type": "FREE", "issued_at": "2026-01-01T00:00:00+00:00"},
        "vouch_credential": credential,
    }
    out = _resign(src, tmp_path / "old-signed.png", data, _other_signer(), title="Any title")
    return kp, out


def test_an_older_identity_still_verifies_but_not_the_fields_around_it(tmp_path):
    kp, out = _older_identity(tmp_path)
    result = _verifier().verify_image(out)
    assert result.identity_verified is True
    assert result.signer_identity.did == kp.did
    assert result.identity_version == 1
    assert result.unverified_fields == ["title", "claim_generator"]


def test_the_cli_marks_fields_an_older_identity_does_not_cover(tmp_path):
    from vouch.cli import _cmd_media_verify_c2pa

    _kp, out = _older_identity(tmp_path)
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = _cmd_media_verify_c2pa(
            argparse.Namespace(image=str(out), json=False, trust_anchors=_anchors_file(tmp_path))
        )
    assert code == 0
    assert "Title: Any title (not covered by the identity)" in buf.getvalue()
    assert "Claim Generator: Vouch Protocol/1.0.0 (not covered by the identity)" in buf.getvalue()
    buf = io.StringIO()
    with redirect_stdout(buf):
        _cmd_media_verify_c2pa(
            argparse.Namespace(image=str(out), json=True, trust_anchors=_anchors_file(tmp_path))
        )
    report = json.loads(buf.getvalue())
    assert report["identity_version"] == 1
    assert report["unverified_fields"] == ["title", "claim_generator"]


# --- only embedded manifests are read -----------------------------------------


@pytest.fixture
def remote(tmp_path):
    """A local server that records requests, and a JPEG whose metadata points
    to a manifest on it."""
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server API
            hits.append(self.path)
            self.send_response(404)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/manifest.c2pa"
    xmp = (
        '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
        'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:dcterms="http://purl.org/dc/terms/" '
        f'dcterms:provenance="{url}"/></rdf:RDF></x:xmpmeta>'
    )
    path = tmp_path / "remote.jpg"
    Image.new("RGB", (8, 8)).save(str(path), "JPEG", xmp=xmp.encode())
    yield path, hits
    server.shutdown()
    server.server_close()


def test_a_manifest_stored_elsewhere_is_refused_without_fetching(remote):
    path, hits = remote
    result = _verifier().verify_image(path)
    assert hits == []
    assert result.is_valid is False
    from vouch.profiles.media.c2pa import REASON_REMOTE_MANIFEST

    assert result.error == REASON_REMOTE_MANIFEST


def test_a_manifest_stored_elsewhere_is_not_fetched_from_a_new_thread(remote):
    path, hits = remote
    results = []
    worker = threading.Thread(target=lambda: results.append(_verifier().verify_image(path)))
    worker.start()
    worker.join()
    assert results[0].is_valid is False
    assert hits == []


def test_reading_an_embedded_manifest_refuses_a_remote_one(remote):
    from vouch.profiles.media.c2pa import RemoteManifestError, read_embedded_manifest

    path, hits = remote
    with pytest.raises(RemoteManifestError):
        read_embedded_manifest(path.read_bytes(), "image/jpeg")
    assert hits == []


def test_the_cli_does_not_fetch_a_remote_manifest(remote):
    from vouch.cli import _cmd_media_verify_c2pa

    path, hits = remote
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = _cmd_media_verify_c2pa(argparse.Namespace(image=str(path), json=True))
    assert code == 1
    assert json.loads(buf.getvalue())["is_valid"] is False
    assert hits == []


# --- the media bridge -----------------------------------------------------------

SECRET = "media-binding-secret"
AUTH = {"Authorization": f"Bearer {SECRET}"}


@pytest.fixture
def bridge(monkeypatch, tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    import vouch.servers.media.audio_routes as audio_mod
    import vouch.servers.media.server as bridge_mod

    held = generate_identity()
    monkeypatch.setenv("VOUCH_KEY", held.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", held.did)
    monkeypatch.setenv("VOUCH_MEDIA_TOKEN", SECRET)
    monkeypatch.delenv("VOUCH_MEDIA_HOST", raising=False)
    monkeypatch.setattr(bridge_mod, "_settings", None)
    monkeypatch.setattr(audio_mod, "_settings", None)

    # The bridge signs under a fresh one-off root each time. Trust each root
    # it makes, in this test's verifiers and in the bridge's own /verify.
    anchors = tmp_path / "bridge-trust.pem"
    real_chain = bridge_mod._generate_cert_chain_with_root

    def recorded_chain(common_name):
        key, chain_pem, root_pem = real_chain(common_name)
        _trust(root_pem)
        anchors.write_bytes(_anchors())
        from vouch.servers.media.config import configure

        configure(trust_anchors=str(anchors))
        bridge_mod._settings = None
        audio_mod._settings = None
        return key, chain_pem, root_pem

    monkeypatch.setattr(bridge_mod, "_generate_cert_chain_with_root", recorded_chain)
    return TestClient(bridge_mod.app), held


def test_the_bridge_does_not_fetch_a_remote_manifest(bridge, remote):
    client, _held = bridge
    path, hits = remote
    r = client.post(
        "/verify",
        json={"image_base64": base64.b64encode(path.read_bytes()).decode()},
        headers=AUTH,
    )
    assert r.status_code == 200
    assert r.json()["is_valid"] is False
    assert hits == []


def test_the_bridge_reports_which_fields_the_identity_covers(bridge):
    client, held = bridge
    buf = io.BytesIO()
    Image.new("RGB", (128, 128), (40, 90, 160)).save(buf, "PNG")
    signed = client.post(
        "/sign",
        json={
            "image_base64": base64.b64encode(buf.getvalue()).decode(),
            "did": held.did,
            "display_name": "Bridge Desk",
            "title": "Quay",
        },
        headers=AUTH,
    ).json()
    assert signed["success"] is True, signed
    report = client.post(
        "/verify", json={"image_base64": signed["signed_image_base64"]}, headers=AUTH
    ).json()
    assert report["identity_verified"] is True
    assert report["identity_version"] == 2
    assert report["title"] == "Quay"
    assert report["unverified_fields"] == []


# --- audio ---------------------------------------------------------------------


def _wav(seconds=0.5, rate=16000, freq=440.0):
    n = int(rate * seconds)
    buf = io.BytesIO()
    buf.write(b"RIFF" + struct.pack("<I", 36 + n * 2) + b"WAVE")
    buf.write(b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16))
    buf.write(b"data" + struct.pack("<I", n * 2))
    for i in range(n):
        buf.write(struct.pack("<h", int(math.sin(2 * math.pi * freq * i / rate) * 12000)))
    return buf.getvalue()


def _sign_audio(client, held, tmp_path, covenant=None):
    body = {
        "audio_base64": base64.b64encode(_wav()).decode(),
        "did": held.did,
        "display_name": "Voice Desk",
        "title": "Interview",
    }
    if covenant is not None:
        body["covenant"] = covenant
    data = client.post("/audio/sign", json=body, headers=AUTH).json()
    assert data["success"] is True, data
    out = tmp_path / "signed.wav"
    out.write_bytes(base64.b64decode(data["signed_audio_base64"]))
    return out


def _audio_verifier():
    from vouch.profiles.media.audio import AudioVerifier, MockWatermarker

    return AudioVerifier(MockWatermarker(), allow_did_resolution=False, trust_anchors=_anchors())


def test_audio_signed_by_the_bridge_names_its_signer(bridge, tmp_path):
    client, held = bridge
    signed = _sign_audio(client, held, tmp_path)
    info = _audio_verifier().verify(signed)
    assert info.has_c2pa is True
    assert info.validation_status == "valid"
    assert info.identity_verified is True
    assert info.signer_did == held.did
    assert info.claim_generator == "Vouch Protocol/1.0.0"


def test_an_audio_covenant_that_denies_is_read_as_deny(bridge, tmp_path):
    client, held = bridge
    out = _sign_audio(client, held, tmp_path, covenant={"ai_training": False})
    allowed, _reason = _audio_verifier().check_covenant_compliance(out, "ai_training")
    assert allowed is False


def test_an_audio_identity_nobody_vouched_for_is_unverified(tmp_path):
    src = tmp_path / "plain.wav"
    src.write_bytes(_wav())
    data = {"did": "did:web:broadcaster.example", "display_name": "Broadcaster"}
    out = _resign(src, tmp_path / "claimed.wav", data, _other_signer(), mime="audio/wav")
    info = _audio_verifier().verify(out)
    assert info.has_c2pa is True
    assert info.validation_status == "valid"
    assert info.identity_verified is False
    assert info.signer_did is None
    assert info.claimed_did == "did:web:broadcaster.example"
    assert info.identity_error


def test_an_audio_identity_copied_into_another_manifest_is_unverified(bridge, tmp_path):
    client, held = bridge
    signed = _sign_audio(client, held, tmp_path)
    src = tmp_path / "plain.wav"
    src.write_bytes(_wav())
    copied = _resign(
        src,
        tmp_path / "copied.wav",
        _identity_data(signed, mime="audio/wav"),
        _other_signer(),
        title="Interview",
        mime="audio/wav",
    )
    info = _audio_verifier().verify(copied)
    assert info.validation_status == "valid"
    assert info.identity_verified is False
    assert info.signer_did is None
    assert info.claimed_did == held.did


def test_changed_audio_is_reported_invalid(bridge, tmp_path):
    client, held = bridge
    signed = _sign_audio(client, held, tmp_path)
    data = bytearray(signed.read_bytes())
    samples = data.index(b"data") + 8
    for i in range(samples + 100, samples + 300):
        data[i] ^= 0x5A
    changed = tmp_path / "changed.wav"
    changed.write_bytes(bytes(data))
    info = _audio_verifier().verify(changed)
    assert info.has_c2pa is True
    assert info.validation_status == "invalid"
    assert info.signer_did is None
    assert info.identity_verified is False


def test_audio_verification_says_why_a_check_did_not_complete(tmp_path):
    from vouch.profiles.media.audio import NUMPY_AVAILABLE, AudioVerifier, AudioWatermarker

    plain = tmp_path / "plain.wav"
    plain.write_bytes(_wav())
    info = _audio_verifier().verify(plain)
    assert info.has_c2pa is False
    assert info.c2pa_error

    if not NUMPY_AVAILABLE:
        return

    class Broken(AudioWatermarker):
        def embed(self, audio, sample_rate, payload):
            return audio

        def detect(self, audio, sample_rate):
            raise RuntimeError("detector stopped")

        @property
        def name(self):
            return "broken"

        @property
        def robustness_level(self):
            return "none"

    info = AudioVerifier(Broken(), allow_did_resolution=False).verify(plain)
    assert info.has_watermark is False
    assert info.watermark_error


# --- the native digest covers how the image is shown --------------------------


def _native_signed(tmp_path):
    from vouch.profiles.media.native import generate_keypair, sign_image_native

    key, did = generate_keypair()
    out = tmp_path / "native.png"
    result = sign_image_native(
        _image(tmp_path / "n.png"), key, did, "Native", output_path=out, create_sidecar=True
    )
    assert result.success, result.error
    return key, out


def _resave(path, **kw):
    img = Image.open(str(path))
    img.load()
    tmp = path.with_name("resaved" + path.suffix)
    img.save(str(tmp), **kw)
    tmp.replace(path)


def test_an_orientation_added_after_native_signing_fails(tmp_path):
    from vouch.profiles.media.native import verify_image_native

    _key, out = _native_signed(tmp_path)
    assert verify_image_native(out).is_valid is True
    exif = Image.Exif()
    exif[0x0112] = 3
    _resave(out, exif=exif.tobytes())
    assert verify_image_native(out).is_valid is False


def test_a_colour_profile_added_after_native_signing_fails(tmp_path):
    ImageCms = pytest.importorskip("PIL.ImageCms")
    from vouch.profiles.media.native import verify_image_native

    _key, out = _native_signed(tmp_path)
    profile = ImageCms.ImageCmsProfile(ImageCms.createProfile("LAB")).tobytes()
    _resave(out, icc_profile=profile)
    assert verify_image_native(out).is_valid is False


def _png_with_chunk(data, kind, payload):
    """PNG bytes with one more chunk right after IHDR."""
    ihdr_end = 8 + 8 + 13 + 4
    chunk = struct.pack(">I", len(payload)) + kind + payload
    chunk += struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
    return data[:ihdr_end] + chunk + data[ihdr_end:]


def test_png_gamma_and_transparency_count_toward_the_digest(tmp_path):
    from vouch.profiles.media.native import compute_image_hash

    base = _image(tmp_path / "g.png").read_bytes()
    gamma = tmp_path / "gamma.png"
    gamma.write_bytes(_png_with_chunk(base, b"gAMA", struct.pack(">I", 10000)))
    clear = tmp_path / "clear.png"
    clear.write_bytes(_png_with_chunk(base, b"tRNS", struct.pack(">HHH", 30, 120, 200)))
    plain = tmp_path / "g.png"
    for changed in (gamma, clear):
        assert compute_image_hash(changed, pixel_version=2) == compute_image_hash(
            plain, pixel_version=2
        )
        assert compute_image_hash(changed) != compute_image_hash(plain)


def test_an_xmp_orientation_counts_toward_the_digest(tmp_path):
    from vouch.profiles.media.native import compute_image_hash

    img = Image.new("RGB", (32, 16), (200, 10, 10))
    xmp = (
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
        b'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description '
        b'rdf:about="" xmlns:tiff="http://ns.adobe.com/tiff/1.0/" tiff:Orientation="8"/>'
        b"</rdf:RDF></x:xmpmeta>"
    )
    plain = tmp_path / "plain.jpg"
    turned = tmp_path / "turned.jpg"
    img.save(str(plain), "JPEG", quality=90)
    img.save(str(turned), "JPEG", quality=90, xmp=xmp)
    assert compute_image_hash(turned, pixel_version=2) == compute_image_hash(plain, pixel_version=2)
    assert compute_image_hash(turned) != compute_image_hash(plain)


def _old_pixel_digest(path):
    """The pixel digest as format 3.0 records and older identities compute it."""
    import hashlib

    h = hashlib.sha256(b"vouch-protocol/media-pixels/v2\x00")
    with Image.open(str(path)) as img:
        frames = int(getattr(img, "n_frames", 1) or 1)
        h.update(struct.pack(">I", frames))
        for index in range(frames):
            img.seek(index)
            frame = img.convert("RGBA") if img.mode in ("P", "PA") else img
            mode = frame.mode.encode("ascii")
            pixels = frame.tobytes()
            h.update(struct.pack(">I", len(mode)) + mode)
            h.update(struct.pack(">II", *frame.size))
            h.update(struct.pack(">Q", len(pixels)) + pixels)
    return h.hexdigest()


def test_the_older_pixel_digest_is_unchanged(tmp_path):
    from vouch.profiles.media.native import compute_image_hash

    path = _image(tmp_path / "o.png")
    assert compute_image_hash(path, pixel_version=2) == _old_pixel_digest(path)


def test_a_format_3_0_record_still_verifies_with_a_warning(tmp_path):
    from vouch.profiles.media.native import signature_payload, verify_image_native

    key, out = _native_signed(tmp_path)
    side = out.with_suffix(".png.vouch")
    record = json.loads(side.read_text())
    record["version"] = "3.0"
    record["image_hash"] = _old_pixel_digest(out)
    record["signature"] = ""
    from vouch.profiles.media.native import VouchMediaSignature

    unsigned = VouchMediaSignature.from_json(json.dumps(record))
    record["signature"] = base64.b64encode(key.sign(signature_payload(unsigned))).decode()
    side.write_text(json.dumps(record))
    result = verify_image_native(out)
    assert result.is_valid is True
    assert result.warning
