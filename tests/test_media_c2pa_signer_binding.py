"""Tests for how a C2PA identity is tied to the certificate that signed its
manifest, for trusting a development certificate, and for the c2pa settings
and output handling around signing.

- The certificate an identity is checked against must be the one whose key
  made the manifest's COSE signature over the claim. Header labels another
  reader could take a different certificate chain from are refused, and the
  JUMBF boxes must have the C2PA types.
- The manifest store is read out of PNG, JPEG and WAV files the same way
  c2pa embeds it.
- A verifier can be given trust anchors (for example the throwaway test CA)
  so sign-then-verify works locally; nothing extra is trusted by default.
- Every c2pa.created action carries a digitalSourceType, the reader always
  gets settings that turn off remote manifests, and a failed signing leaves
  no output file behind.
- An identity in the older format carries a warning, and the CLI prints the
  manifest fields no identity covers, leaving out fields with no value.
"""

import argparse
import base64
import importlib.util
import io
import json
import math
import struct
import zlib
from contextlib import redirect_stdout
from pathlib import Path

import pytest

c2pa = pytest.importorskip("c2pa")
Image = pytest.importorskip("PIL.Image")

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402
from jwcrypto import jwk  # noqa: E402

from vouch import Signer, generate_identity  # noqa: E402
from vouch.profiles.media import _manifest_store as ms  # noqa: E402
from vouch.profiles.media.c2pa import (  # noqa: E402
    MediaSigner,
    MediaVerifier,
    VouchIdentity,
    generate_self_signed_certificate,
    read_embedded_manifest,
)

ROOT = Path(__file__).resolve().parents[1]
SOURCE_TYPE = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation"


# --- small helpers -------------------------------------------------------------


class _Map:
    """A CBOR map that keeps its key order."""

    def __init__(self, items):
        self.items = list(items)


class _Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | info]) + n.to_bytes(width, "big")
    raise ValueError(n)


def _cbor(v):
    if v is None:
        return b"\xf6"
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        raw = v.encode()
        return _head(3, len(raw)) + raw
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(_cbor(x) for x in v)
    if isinstance(v, _Map):
        return _head(5, len(v.items)) + b"".join(_cbor(k) + _cbor(x) for k, x in v.items)
    if isinstance(v, dict):
        return _cbor(_Map(v.items()))
    if isinstance(v, (_Tag, ms.CborTag)):
        return _head(6, v.tag) + _cbor(v.value)
    raise TypeError(type(v))


def _ed25519(kp):
    key = jwk.JWK.from_json(kp.private_key_jwk)
    return Ed25519PrivateKey.from_private_bytes(base64.urlsafe_b64decode(key.d + "=="))


def _image(path, color=(30, 120, 200), size=(64, 48)):
    img = Image.new("RGB", size, color)
    img.paste((240, 240, 20), (0, 0, size[0] // 2, size[1] // 2))
    img.save(str(path))
    return path


def _wav_bytes(seconds=0.3, rate=16000, freq=440.0):
    n = int(rate * seconds)
    buf = io.BytesIO()
    buf.write(b"RIFF" + struct.pack("<I", 36 + n * 2) + b"WAVE")
    buf.write(b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16))
    buf.write(b"data" + struct.pack("<I", n * 2))
    for i in range(n):
        buf.write(struct.pack("<h", int(math.sin(2 * math.pi * freq * i / rate) * 12000)))
    return buf.getvalue()


def _test_ca(chain_pem):
    return x509.load_pem_x509_certificates(chain_pem)[-1].public_bytes(serialization.Encoding.PEM)


def _store_span(data):
    """(start, end) of the manifest store in a PNG (caBX) or WAV (C2PA chunk)."""
    if data.startswith(b"\x89PNG"):
        pos = 8
        while pos < len(data):
            n, kind = struct.unpack(">I4s", data[pos : pos + 8])
            if kind == b"caBX":
                return pos + 8, pos + 8 + n
            pos += 12 + n
    else:
        pos = 12
        while pos < len(data):
            kind, n = struct.unpack("<4sI", data[pos : pos + 8])
            if kind == b"C2PA":
                return pos + 8, pos + 8 + n
            pos += 8 + n + (n & 1)
    raise ValueError("no manifest store")


def _replace_store(data, store):
    start, end = _store_span(data)
    assert len(store) == end - start
    out = data[:start] + store + data[end:]
    if out.startswith(b"\x89PNG"):
        kind = out[start - 4 : start]
        crc = struct.pack(">I", zlib.crc32(kind + store) & 0xFFFFFFFF)
        out = out[:end] + crc + out[end + 4 :]
    return out


def _manifest_parts(store, label):
    top = ms._boxes(store, 0, len(store))
    _l, manifests = ms._superbox(store, top[0])
    box = [b for b in manifests if ms._label_of(store, b) == label][0]
    return ms._superbox(store, box)[1]


def _inner_cbor(store, parts, prefix):
    for part in parts:
        name = ms._label_of(store, part)
        if name and name.startswith(prefix):
            _l, content = ms._superbox(store, part)
            box = [b for b in content if b[0] == b"cbor"][0]
            return box[1], box[2]
    raise ValueError(prefix)


def _active_label(data, mime):
    return read_embedded_manifest(data, mime)["active_manifest"]


def _rewrite_signature(data, label, protected_items, key, unprotected_extra=()):
    """Replace the active manifest's COSE signature, same length, with one
    whose signed header holds ``protected_items``, signed by ``key``."""
    start, end = _store_span(data)
    store = data[start:end]
    parts = _manifest_parts(store, label)
    c_start, c_end = _inner_cbor(store, parts, "c2pa.claim")
    s_start, s_end = _inner_cbor(store, parts, "c2pa.signature")
    claim = store[c_start:c_end]
    protected = _cbor(_Map(protected_items))
    signature = key.sign(_cbor(["Signature1", protected, b"", claim]))

    def build(n):
        unprotected = _Map(list(unprotected_extra) + [("pad", b"\0" * n)])
        return _cbor(_Tag(18, [protected, unprotected, None, signature]))

    n = s_end - s_start
    while len(build(n)) > s_end - s_start:
        n -= 1
    cose = build(n)
    assert len(cose) == s_end - s_start
    return _replace_store(data, store[:s_start] + cose + store[s_end:])


def _chain_der(chain_pem):
    return [
        c.public_bytes(serialization.Encoding.DER)
        for c in x509.load_pem_x509_certificates(chain_pem)
    ]


def _chain_with_serial(monkeypatch, key, serial):
    """A throwaway chain whose leaf has ``serial`` (the CA is made first)."""
    serials = iter([x509.random_serial_number(), serial])
    monkeypatch.setattr(x509, "random_serial_number", lambda: next(serials))
    chain = generate_self_signed_certificate(key, "someone else", organization="Elsewhere")
    monkeypatch.undo()
    return chain


def _action():
    return {"action": "c2pa.created", "digitalSourceType": SOURCE_TYPE}


def _sign_with(src, dest, manifest, key, chain):
    signer = c2pa.Signer.from_callback(
        lambda b: key.sign(b), c2pa.C2paSigningAlg.ED25519, chain.decode(), None
    )
    return c2pa.Builder(json.dumps(manifest)).sign_file(
        source_path=str(src), dest_path=str(dest), signer=signer
    )


# --- the certificate must be the one that made the signature -------------------


def _signed_image(tmp_path):
    kp = generate_identity()
    priv = _ed25519(kp)
    chain = generate_self_signed_certificate(priv, "original")
    src = _image(tmp_path / "src.png")
    out = tmp_path / "signed.png"
    result = MediaSigner(
        priv,
        chain,
        VouchIdentity(did=kp.did, display_name="Photo Desk"),
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
        tsa_url=None,
    ).sign_image(src, out, title="harbour.png")
    assert result.success, result.error
    return kp, priv, chain, src, out


def _copy_signed_by_another_key(monkeypatch, tmp_path, signed, mime, ext):
    """The same content and identity, signed by another key whose leaf
    certificate has the original leaf's serial number."""
    data = signed.read_bytes()
    report = read_embedded_manifest(data, mime)
    active = report["manifests"][report["active_manifest"]]
    start, end = _store_span(data)
    store = data[start:end]
    s_start, s_end = _inner_cbor(
        store, _manifest_parts(store, report["active_manifest"]), "c2pa.signature"
    )
    original_chain = ms.cbor_decode(ms.cbor_decode(store[s_start:s_end]).value[0])[33]
    serial = x509.load_der_x509_certificate(original_chain[0]).serial_number
    other_key = Ed25519PrivateKey.generate()
    other_chain = _chain_with_serial(monkeypatch, other_key, serial)
    identity = [a for a in active["assertions"] if a["label"].startswith("vouch.identity")][0]
    manifest = {
        "claim_generator": active.get("claim_generator", "Vouch Protocol/1.0.0"),
        "claim_generator_info": active["claim_generator_info"],
        "title": active["title"],
        "format": mime,
        "assertions": [
            {"label": "c2pa.actions", "data": {"actions": [_action()]}},
            {"label": "vouch.identity", "data": identity["data"]},
        ],
    }
    plain = tmp_path / f"plain{ext}"
    if ext == ".png":
        Image.open(str(signed)).save(str(plain))
    else:
        plain.write_bytes(_wav_bytes())
    copy = tmp_path / f"copy{ext}"
    _sign_with(plain, copy, manifest, other_key, other_chain)
    return copy, other_key, other_chain, original_chain


def test_an_identity_is_unverified_when_a_text_label_names_another_chain(monkeypatch, tmp_path):
    _kp, _priv, _chain, _src, signed = _signed_image(tmp_path)
    copy, other_key, other_chain, original_chain = _copy_signed_by_another_key(
        monkeypatch, tmp_path, signed, "image/png", ".png"
    )
    data = copy.read_bytes()
    label = _active_label(data, "image/png")
    rewritten = _rewrite_signature(
        data,
        label,
        [(1, -8), ("x5chain", _chain_der(other_chain)), (33, original_chain)],
        other_key,
    )
    path = tmp_path / "rewritten.png"
    path.write_bytes(rewritten)
    # Trust the other chain's CA so that a reader that takes the chain from
    # the text label accepts the manifest and the identity check runs.
    # (Current c2pa releases read label 33 and reject the manifest.)
    result = MediaVerifier(check_status=False, trust_anchors=_test_ca(other_chain)).verify_image(
        path
    )
    assert result.identity_verified is False
    assert result.signer_identity is None
    if result.is_valid:
        assert "could not be read" in result.identity_error


def test_audio_identity_is_unverified_when_a_text_label_names_another_chain(monkeypatch, tmp_path):
    from vouch.profiles.media.audio import (
        AudioSigner,
        AudioVerifier,
        MockWatermarker,
        VouchCovenant,
    )

    kp = generate_identity()
    priv = _ed25519(kp)
    chain = generate_self_signed_certificate(priv, "voice")
    src = tmp_path / "voice.wav"
    src.write_bytes(_wav_bytes())
    signed = tmp_path / "voice_signed.wav"
    result = AudioSigner(
        kp.did,
        private_key=priv,
        certificate_chain=chain,
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
    ).sign_c2pa(src, signed, VouchCovenant.no_ai_training(), title="voice")
    assert result.success, result.error
    copy, other_key, other_chain, original_chain = _copy_signed_by_another_key(
        monkeypatch, tmp_path, signed, "audio/wav", ".wav"
    )
    data = copy.read_bytes()
    label = _active_label(data, "audio/wav")
    path = tmp_path / "rewritten.wav"
    path.write_bytes(
        _rewrite_signature(
            data,
            label,
            [(1, -8), ("x5chain", _chain_der(other_chain)), (33, original_chain)],
            other_key,
        )
    )
    info = AudioVerifier(
        MockWatermarker(), check_status=False, trust_anchors=_test_ca(other_chain)
    ).verify(path)
    assert info.identity_verified is False
    assert info.signer_did is None


def _real_store(tmp_path):
    _kp, priv, chain, _src, signed = _signed_image(tmp_path)
    data = signed.read_bytes()
    label = _active_label(data, "image/png")
    start, end = _store_span(data)
    return data, data[start:end], label, priv, chain


def _cose_of(store, label):
    s_start, s_end = _inner_cbor(store, _manifest_parts(store, label), "c2pa.signature")
    return ms.cbor_decode(store[s_start:s_end]).value


def test_the_signer_certificate_is_the_leaf_whose_key_signed(tmp_path):
    _data, store, label, _priv, chain = _real_store(tmp_path)
    assert ms.claim_signer_certificate(store, label) == _chain_der(chain)[0]


def _with_signature(data, label, protected_items, key, unprotected_extra=()):
    rewritten = _rewrite_signature(data, label, protected_items, key, unprotected_extra)
    start, end = _store_span(rewritten)
    return rewritten[start:end]


def test_a_certificate_whose_key_did_not_sign_is_refused(tmp_path):
    data, _store, label, _priv, chain = _real_store(tmp_path)
    store = _with_signature(
        data, label, [(1, -8), (33, _chain_der(chain))], Ed25519PrivateKey.generate()
    )
    with pytest.raises(ValueError, match="does not check out"):
        ms.claim_signer_certificate(store, label)


def test_the_genuine_signature_still_checks_out_after_a_rewrite(tmp_path):
    data, _store, label, priv, chain = _real_store(tmp_path)
    store = _with_signature(data, label, [(1, -8), (33, _chain_der(chain))], priv)
    assert ms.claim_signer_certificate(store, label) == _chain_der(chain)[0]


@pytest.mark.parametrize(
    "protected_extra, unprotected_extra",
    [
        ([("x5chain", [b"\x30"])], []),
        ([("kid", b"x")], []),
        ([], [("x5chain", [b"\x30"])]),
        ([], [(33, [b"\x30"])]),
        ([], [("other", 1)]),
    ],
)
def test_unexpected_header_labels_are_refused(tmp_path, protected_extra, unprotected_extra):
    data, _store, label, priv, chain = _real_store(tmp_path)
    store = _with_signature(
        data, label, [(1, -8), (33, _chain_der(chain))] + protected_extra, priv, unprotected_extra
    )
    with pytest.raises(ValueError):
        ms.claim_signer_certificate(store, label)


def test_an_algorithm_the_verifier_does_not_support_is_refused(tmp_path):
    data, _store, label, priv, chain = _real_store(tmp_path)
    store = _with_signature(data, label, [(1, -257), (33, _chain_der(chain))], priv)
    with pytest.raises(ValueError, match="algorithm"):
        ms.claim_signer_certificate(store, label)


def test_a_box_with_the_wrong_type_is_refused(tmp_path):
    _data, store, label, _priv, _chain = _real_store(tmp_path)
    parts = _manifest_parts(store, label)
    for part in parts:
        if (ms._label_of(store, part) or "").startswith("c2pa.claim"):
            jumd_payload = ms._boxes(store, part[1], part[2])[0][1]
            break
    assert store[jumd_payload : jumd_payload + 4] == b"c2cl"
    changed = store[:jumd_payload] + b"c2cs" + store[jumd_payload + 4 :]
    with pytest.raises(ValueError, match="wrong type"):
        ms.claim_signer_certificate(changed, label)


def _cert_for(public_key, signing_key, hash_alg):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    import datetime

    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(signing_key, hash_alg)
        .public_bytes(serialization.Encoding.DER)
    )


def test_ecdsa_and_rsa_pss_signatures_are_checked():
    data = b"to be signed"
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_cert = _cert_for(ec_key.public_key(), ec_key, hashes.SHA256())
    r, s = decode_dss_signature(ec_key.sign(data, ec.ECDSA(hashes.SHA256())))
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    ms._check_signature(ec_cert, -7, raw, data)
    with pytest.raises(ValueError):
        ms._check_signature(ec_cert, -7, raw, data + b"!")
    with pytest.raises(ValueError):
        ms._check_signature(ec_cert, -35, raw, data)  # key does not fit ES384

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_cert = _cert_for(rsa_key.public_key(), rsa_key, hashes.SHA256())
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    sig = rsa_key.sign(data, pss, hashes.SHA256())
    ms._check_signature(rsa_cert, -37, sig, data)
    with pytest.raises(ValueError):
        ms._check_signature(rsa_cert, -37, sig, data + b"!")
    with pytest.raises(ValueError):
        ms._check_signature(rsa_cert, -8, sig, data)


def test_an_identity_is_unverified_when_the_store_found_is_not_the_one_checked(
    monkeypatch, tmp_path
):
    _kp, _priv, chain, _src, signed = _signed_image(tmp_path)
    second = tmp_path / "second"
    second.mkdir()
    _kp2, _priv2, _chain2, _src2, other = _signed_image(second)
    other_store = other.read_bytes()[slice(*_store_span(other.read_bytes()))]
    monkeypatch.setattr(ms, "extract_manifest_store", lambda data, mime: other_store)
    result = MediaVerifier(check_status=False, trust_anchors=_test_ca(chain)).verify_image(signed)
    assert result.is_valid is True
    assert result.identity_verified is False


# --- reading the store out of the file -----------------------------------------


def _signed_bytes(tmp_path, src, mime):
    key = Ed25519PrivateKey.generate()
    chain = generate_self_signed_certificate(key, "fmt")
    manifest = {
        "claim_generator_info": [{"name": "test", "version": "1"}],
        "title": src.name,
        "format": mime,
        "assertions": [{"label": "c2pa.actions", "data": {"actions": [_action()]}}],
    }
    out = tmp_path / f"signed{src.suffix}"
    returned = _sign_with(src, out, manifest, key, chain)
    return out.read_bytes(), returned


@pytest.mark.parametrize("ext, mime", [(".png", "image/png"), (".jpg", "image/jpeg")])
def test_the_store_is_read_out_of_an_image(tmp_path, ext, mime):
    src = tmp_path / f"src{ext}"
    Image.new("RGB", (400, 300), (10, 20, 30)).save(str(src))
    data, returned = _signed_bytes(tmp_path, src, mime)
    assert ms.extract_manifest_store(data, mime) == returned


def test_the_store_is_read_out_of_a_wav_file(tmp_path):
    src = tmp_path / "src.wav"
    src.write_bytes(_wav_bytes())
    data, returned = _signed_bytes(tmp_path, src, "audio/wav")
    assert ms.extract_manifest_store(data, "audio/wav") == returned


def test_a_jpeg_store_split_over_several_segments_is_joined(tmp_path):
    from vouch.profiles.media.c2pa import verify_c2pa_bytes

    # A large thumbnail makes the store larger than one 64 KiB segment.
    src = tmp_path / "src.jpg"
    noise = Image.frombytes("RGB", (900, 900), bytes((i * 7919) % 251 for i in range(900 * 2700)))
    noise.save(str(src), quality=95)
    data, returned = _signed_bytes(tmp_path, src, "image/jpeg")
    assert len(returned) > 65535  # needs more than one APP11 segment
    assert ms.extract_manifest_store(data, "image/jpeg") == returned
    assert verify_c2pa_bytes(data, "image/jpeg", suffix=".jpg").validation_state is not None


def test_a_file_with_two_stores_is_refused(tmp_path):
    src = tmp_path / "src.png"
    Image.new("RGB", (32, 32), (10, 20, 30)).save(str(src))
    data, returned = _signed_bytes(tmp_path, src, "image/png")
    start, end = _store_span(data)
    chunk = data[start - 8 : end + 4]
    doubled = data[: end + 4] + chunk + data[end + 4 :]
    with pytest.raises(ValueError, match="more than one"):
        ms.extract_manifest_store(doubled, "image/png")


def test_a_file_type_not_read_here_returns_none():
    assert ms.extract_manifest_store(b"GIF89a", "image/gif") is None


# --- trusting a development certificate ----------------------------------------


def test_sign_then_verify_works_with_the_test_ca_as_trust_anchor(tmp_path):
    kp, _priv, chain, _src, signed = _signed_image(tmp_path)
    result = MediaVerifier(check_status=False, trust_anchors=_test_ca(chain)).verify_image(signed)
    assert result.is_valid is True, result.error
    assert result.validation_state == "Trusted"
    assert result.identity_verified is True
    assert result.signer_identity.did == kp.did


def test_a_ca_that_is_not_an_anchor_is_not_trusted(tmp_path):
    _kp, _priv, _chain, _src, signed = _signed_image(tmp_path)
    other = generate_self_signed_certificate(Ed25519PrivateKey.generate(), "other")
    result = MediaVerifier(check_status=False, trust_anchors=_test_ca(other)).verify_image(signed)
    assert result.is_valid is False
    assert "signingCredential.untrusted" in result.failure_codes


def test_trust_anchors_must_be_pem_certificates():
    with pytest.raises(ValueError):
        MediaVerifier(trust_anchors=b"not a certificate")
    from vouch.profiles.media.audio import AudioVerifier

    with pytest.raises(ValueError):
        AudioVerifier(trust_anchors="not a certificate")


def test_audio_sign_then_verify_works_with_the_test_ca(tmp_path):
    from vouch.profiles.media.audio import AudioSigner, AudioVerifier, MockWatermarker

    kp = generate_identity()
    priv = _ed25519(kp)
    chain = generate_self_signed_certificate(priv, "voice")
    src = tmp_path / "voice.wav"
    src.write_bytes(_wav_bytes())
    out = tmp_path / "voice_signed.wav"
    result = AudioSigner(
        kp.did,
        private_key=priv,
        certificate_chain=chain,
        vouch_signer=Signer(private_key=kp.private_key_jwk, did=kp.did),
    ).sign_c2pa(src, out, title="voice")
    assert result.success, result.error
    info = AudioVerifier(
        MockWatermarker(), check_status=False, trust_anchors=_test_ca(chain)
    ).verify(out)
    assert info.validation_status == "valid", info.c2pa_error
    assert info.identity_verified is True
    assert info.signer_did == kp.did


def test_a_signer_self_check_does_not_need_a_trust_anchor():
    from vouch.profiles.media.c2pa import signer_self_check_problem

    def report(state, codes):
        return {
            "active_manifest": "m",
            "manifests": {"m": {"title": "t"}},
            "validation_state": state,
            "validation_results": {"activeManifest": {"failure": [{"code": c} for c in codes]}},
        }

    assert signer_self_check_problem(report("Valid", [])) is None
    assert signer_self_check_problem(report("Valid", ["signingCredential.untrusted"])) is None
    assert signer_self_check_problem(report("Valid", ["assertion.dataHash.mismatch"]))
    assert signer_self_check_problem(report("Invalid", []))


def test_the_bridge_reads_its_trust_anchors_file(monkeypatch, tmp_path):
    pytest.importorskip("fastapi")
    from vouch.servers.media.config import BridgeConfigError, BridgeSettings, configure

    pem = _test_ca(generate_self_signed_certificate(Ed25519PrivateKey.generate(), "x"))
    good = tmp_path / "ca.pem"
    good.write_bytes(pem)
    configure(trust_anchors=str(good))
    assert BridgeSettings().trust_anchors == pem.decode()
    bad = tmp_path / "bad.pem"
    bad.write_text("nothing here")
    configure(trust_anchors=str(bad))
    with pytest.raises(BridgeConfigError):
        BridgeSettings()
    configure()
    assert BridgeSettings().trust_anchors == ""


# --- c2pa settings, actions and output handling --------------------------------


def test_reads_pass_settings_through_a_context_when_c2pa_has_one(monkeypatch):
    import vouch.profiles.media.c2pa as media

    seen = {}

    class FakeContext:
        @classmethod
        def from_dict(cls, settings):
            seen["settings"] = settings
            return "context"

    class FakeReader:
        def __init__(self, *args):
            seen["args"] = args

        def is_embedded(self):
            return True

        def json(self):
            return "{}"

    fake = type("fake_c2pa", (), {"Context": FakeContext, "Reader": FakeReader})
    monkeypatch.setattr(media, "c2pa", fake)
    monkeypatch.setattr(media, "C2PA_AVAILABLE", True)
    media.read_embedded_manifest(b"data", "image/png")
    assert seen["settings"]["verify"]["remote_manifest_fetch"] is False
    assert "trust" not in seen["settings"]
    assert seen["args"][-1] == "context"
    pem = _test_ca(generate_self_signed_certificate(Ed25519PrivateKey.generate(), "x"))
    media.read_embedded_manifest(b"data", "image/png", trust_anchors=pem)
    assert seen["settings"]["trust"]["trust_anchors"] == pem.decode()
    assert seen["settings"]["verify"]["verify_trust"] is True


def _actions(path, mime):
    report = read_embedded_manifest(Path(path).read_bytes(), mime)
    active = report["manifests"][report["active_manifest"]]
    found = [a for a in active["assertions"] if a["label"].startswith("c2pa.actions")]
    return found[0]["data"]["actions"]


def test_every_created_action_names_its_digital_source_type(tmp_path):
    from vouch.profiles.media.audio import AudioSigner

    _kp, _priv, _chain, _src, signed = _signed_image(tmp_path)
    assert _actions(signed, "image/png")[0]["digitalSourceType"] == SOURCE_TYPE

    key = Ed25519PrivateKey.generate()
    src = tmp_path / "a.wav"
    src.write_bytes(_wav_bytes())
    out = tmp_path / "a_signed.wav"
    signer = AudioSigner(
        "did:web:a.example",
        private_key=key,
        certificate_chain=generate_self_signed_certificate(key, "a"),
    )
    assert signer.sign_c2pa(src, out).success
    assert _actions(out, "audio/wav")[0]["digitalSourceType"] == SOURCE_TYPE


def test_the_bridge_audio_manifest_names_its_digital_source_type(monkeypatch, tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    held = generate_identity()
    monkeypatch.setenv("VOUCH_MEDIA_TOKEN", "s3cret")
    monkeypatch.setenv("VOUCH_KEY", held.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", held.did)
    import vouch.servers.media.server as server

    monkeypatch.setattr(server, "_settings", None)
    client = TestClient(server.app)
    body = {
        "audio_base64": base64.b64encode(_wav_bytes()).decode(),
        "did": held.did,
        "display_name": "Voice Desk",
    }
    data = client.post("/audio/sign", json=body, headers={"Authorization": "Bearer s3cret"}).json()
    assert data["success"] is True, data
    out = tmp_path / "bridge.wav"
    out.write_bytes(base64.b64decode(data["signed_audio_base64"]))
    assert _actions(out, "audio/wav")[0]["digitalSourceType"] == SOURCE_TYPE
    monkeypatch.setattr(server, "_settings", None)


def test_a_failed_signing_leaves_no_output_file(monkeypatch, tmp_path):
    kp = generate_identity()
    priv = _ed25519(kp)
    chain = generate_self_signed_certificate(priv, "x")
    src = _image(tmp_path / "src.png")
    out = tmp_path / "out.png"

    def half_written(self, source_path, dest_path, signer):
        Path(dest_path).write_bytes(b"partial")
        raise RuntimeError("signing failed half way")

    monkeypatch.setattr(c2pa.Builder, "sign_file", half_written)
    result = MediaSigner(priv, chain, VouchIdentity(did=kp.did, display_name="x")).sign_image(
        src, out
    )
    assert result.success is False
    assert not out.exists()


@pytest.fixture
def empty_keystore(tmp_path, monkeypatch):
    """No saved identity and no key in the environment, so `vouch media sign`
    signs with a throwaway identity whatever the real keystore holds."""
    from vouch.keys import KeyManager

    directory = tmp_path / "keys"
    directory.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(directory): orig_init(self, str(directory))
    )
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    return directory


def _sign_args(src, out, **extra):
    return argparse.Namespace(
        image=str(src),
        output=str(out),
        name="Desk",
        email=None,
        key=None,
        did=None,
        title="t",
        pro=False,
        c2pa=True,
        **extra,
    )


def test_the_cli_removes_its_output_when_signing_fails(monkeypatch, tmp_path, empty_keystore):
    from vouch.cli import _cmd_media_sign_c2pa

    src = _image(tmp_path / "src.png")
    out = tmp_path / "out.png"

    def half_written(self, source_path, dest_path, signer):
        Path(dest_path).write_bytes(b"partial")
        raise RuntimeError("c2pa.created action must have a digitalSourceType")

    monkeypatch.setattr(c2pa.Builder, "sign_file", half_written)
    assert _cmd_media_sign_c2pa(_sign_args(src, out)) == 1
    assert not out.exists()


def test_the_cli_removes_its_output_when_the_signed_file_does_not_validate(
    monkeypatch, tmp_path, empty_keystore
):
    import vouch.profiles.media.c2pa as media
    from vouch.cli import _cmd_media_sign_c2pa

    src = _image(tmp_path / "src.png")
    out = tmp_path / "out.png"
    monkeypatch.setattr(
        media.MediaVerifier,
        "verify_image",
        lambda self, path: media.VerificationResult(is_valid=False, error="did not validate"),
    )
    assert _cmd_media_sign_c2pa(_sign_args(src, out)) == 1
    assert not out.exists()


def test_the_cli_signs_and_verifies_with_its_saved_test_ca(tmp_path, empty_keystore):
    from vouch.cli import _cmd_media_sign_c2pa, _cmd_media_verify_c2pa

    src = _image(tmp_path / "src.png")
    out = tmp_path / "out.png"
    ca = tmp_path / "ca.pem"
    assert _cmd_media_sign_c2pa(_sign_args(src, out, save_test_ca=str(ca))) == 0
    assert out.exists() and ca.exists()
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = _cmd_media_verify_c2pa(
            argparse.Namespace(image=str(out), json=True, trust_anchors=str(ca))
        )
    report = json.loads(buf.getvalue())
    assert code == 0, report
    assert report["validation_state"] == "Trusted"
    assert report["identity_verified"] is True


# --- older identities and what the CLI prints ----------------------------------


def _older_identity(tmp_path):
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
    key = Ed25519PrivateKey.generate()
    chain = generate_self_signed_certificate(key, "older")
    manifest = {
        "claim_generator": "Vouch Protocol/1.0.0",
        "claim_generator_info": [{"name": "Vouch Protocol", "version": "1.0.0"}],
        "title": "Any title",
        "format": "image/png",
        "assertions": [
            {"label": "c2pa.actions", "data": {"actions": [_action()]}},
            {"label": "vouch.identity", "data": data},
        ],
    }
    out = tmp_path / "old-signed.png"
    _sign_with(src, out, manifest, key, chain)
    return kp, out, _test_ca(chain)


def test_an_older_identity_carries_a_warning_about_orientation_and_colour(tmp_path):
    from vouch.profiles.media.c2pa import WARNING_OLDER_IDENTITY

    kp, out, ca = _older_identity(tmp_path)
    result = MediaVerifier(check_status=False, trust_anchors=ca).verify_image(out)
    assert result.identity_verified is True
    assert result.identity_version == 1
    assert result.warnings == [WARNING_OLDER_IDENTITY]
    assert "orientation" in WARNING_OLDER_IDENTITY and "colour" in WARNING_OLDER_IDENTITY


def test_a_current_identity_carries_no_warning(tmp_path):
    _kp, _priv, chain, _src, signed = _signed_image(tmp_path)
    result = MediaVerifier(check_status=False, trust_anchors=_test_ca(chain)).verify_image(signed)
    assert result.identity_version == 2
    assert result.warnings == []


def test_the_cli_prints_uncovered_fields_and_leaves_out_empty_ones(tmp_path):
    from vouch.cli import _cmd_media_verify_c2pa

    _kp, out, ca = _older_identity(tmp_path)
    anchors = tmp_path / "ca.pem"
    anchors.write_bytes(ca)
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = _cmd_media_verify_c2pa(
            argparse.Namespace(image=str(out), json=False, trust_anchors=str(anchors))
        )
    text = buf.getvalue()
    assert code == 0, text
    assert "Not covered by a verified identity: title, claim_generator" in text
    assert "signed_at" not in text  # no time stamp, so no signing time
    assert "orientation" in text
    buf = io.StringIO()
    with redirect_stdout(buf):
        _cmd_media_verify_c2pa(
            argparse.Namespace(image=str(out), json=True, trust_anchors=str(anchors))
        )
    report = json.loads(buf.getvalue())
    assert report["unverified_fields"] == ["title", "claim_generator"]
    assert report["warnings"]


# --- the example -----------------------------------------------------------------


def test_the_c2pa_example_verifies_by_the_media_verifier_rules(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "c2pa_signing_example", ROOT / "examples" / "c2pa" / "c2pa_signing_example.py"
    )
    example = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example)
    kp, _priv, chain, _src, signed = _signed_image(tmp_path)
    report = example.verify_image(signed, _test_ca(chain))
    assert report["is_valid"] is True, report
    assert report["identity_verified"] is True
    assert report["identity"]["did"] == kp.did
    untrusted = example.verify_image(
        signed, _test_ca(generate_self_signed_certificate(Ed25519PrivateKey.generate(), "o"))
    )
    assert untrusted["is_valid"] is False
