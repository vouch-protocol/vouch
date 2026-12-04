"""Adversarial tests for model-file signing (safetensors and MLflow digests).

Covers: header edits on a signed safetensors file, older-format credentials,
hostile header lengths, directory digests that two trees could share,
symlinks in a model directory, and verification that names nobody to trust.
"""

import hashlib
import json
import os
import struct

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jwcrypto.common import base64url_decode

from vouch import Signer, generate_identity


@pytest.fixture(autouse=True)
def _no_saved_roots(monkeypatch, tmp_path):
    # No trusted roots from the environment or a saved list.
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("VOUCH_TRUSTED_ROOTS", "")


def _pub(kp):
    return Ed25519PublicKey.from_public_bytes(base64url_decode(json.loads(kp.public_key_jwk)["x"]))


def _did_key_signer():
    kp = generate_identity()
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


def _web_signer():
    kp = generate_identity()
    return kp, Signer(private_key=kp.private_key_jwk, did="did:web:ml.acme.com")


def _write_st(path, header, data):
    hb = json.dumps(header, separators=(",", ":")).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hb)) + hb + data)


def _read_st(path):
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        header = json.loads(f.read(n))
        data = f.read()
    return header, data


def _two_tensor_file(path):
    header = {
        "classifier.weight": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
        "safety.threshold": {"dtype": "F32", "shape": [2], "data_offsets": [8, 16]},
    }
    data = struct.pack("<2f", 1.0, 2.0) + struct.pack("<2f", 0.9, 0.0)
    _write_st(path, header, data)


# --- H1: the safetensors header is covered -----------------------------------


def test_swapping_tensor_offsets_in_the_header_breaks_verification(tmp_path):
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    kp, signer = _web_signer()
    path = str(tmp_path / "m.safetensors")
    _two_tensor_file(path)
    sign_safetensors(signer, path, name="m")
    assert verify_safetensors(path, public_key=_pub(kp), check_status=False)[0] is True

    header, data = _read_st(path)
    a, b = header["classifier.weight"], header["safety.threshold"]
    a["data_offsets"], b["data_offsets"] = b["data_offsets"], a["data_offsets"]
    _write_st(path, header, data)
    assert verify_safetensors(path, public_key=_pub(kp), check_status=False)[0] is False


def test_changing_a_dtype_in_the_header_breaks_verification(tmp_path):
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    kp, signer = _web_signer()
    path = str(tmp_path / "m.safetensors")
    _two_tensor_file(path)
    sign_safetensors(signer, path)
    header, data = _read_st(path)
    header["classifier.weight"]["dtype"] = "I32"
    _write_st(path, header, data)
    assert verify_safetensors(path, public_key=_pub(kp), check_status=False)[0] is False


def test_adding_metadata_breaks_verification(tmp_path):
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    kp, signer = _web_signer()
    path = str(tmp_path / "m.safetensors")
    _two_tensor_file(path)
    sign_safetensors(signer, path)
    header, data = _read_st(path)
    header["__metadata__"]["license"] = "anything goes"
    _write_st(path, header, data)
    assert verify_safetensors(path, public_key=_pub(kp), check_status=False)[0] is False


def test_a_duplicate_header_key_is_refused(tmp_path):
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    kp, signer = _web_signer()
    path = str(tmp_path / "m.safetensors")
    _two_tensor_file(path)
    sign_safetensors(signer, path)
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        raw = f.read(n).rstrip(b" ")
        data = f.read()
    # A second copy of a tensor entry: parsers disagree on which one wins.
    dup = raw[:-1] + b',"safety.threshold":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}'
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(dup)) + dup + data)
    assert verify_safetensors(path, public_key=_pub(kp), check_status=False)[0] is False


def test_signing_twice_and_reloading_keeps_a_valid_file(tmp_path):
    from vouch.integrations.safetensors import (
        read_embedded_credential,
        sign_safetensors,
        verify_safetensors,
    )

    kp, signer = _web_signer()
    path = str(tmp_path / "m.safetensors")
    out = str(tmp_path / "signed.safetensors")
    _two_tensor_file(path)
    sign_safetensors(signer, path, out_path=out)
    sign_safetensors(signer, out)  # re-signing replaces the credential
    header, data = _read_st(out)
    assert list(header["__metadata__"]) == ["vouch_credential"]
    assert data[:16] == _read_st(path)[1]
    assert read_embedded_credential(out)["issuer"] == "did:web:ml.acme.com"
    assert verify_safetensors(out, public_key=_pub(kp), check_status=False)[0] is True
    safetensors_numpy = pytest.importorskip("safetensors.numpy")
    loaded = safetensors_numpy.load_file(out)
    assert loaded["classifier.weight"].tolist() == [1.0, 2.0]


def test_an_older_format_credential_is_refused_with_a_reason(tmp_path):
    from vouch.integrations import safetensors as st

    kp, signer = _web_signer()
    path = str(tmp_path / "m.safetensors")
    _two_tensor_file(path)
    header, data = _read_st(path)
    old = signer.sign(
        intent={
            "action": "register",
            "target": "m",
            "resource": "model:safetensors:sha256:" + hashlib.sha256(data).hexdigest(),
        }
    )
    header["__metadata__"] = {"vouch_credential": json.dumps(old)}
    _write_st(path, header, data)
    result = st.verify_safetensors(path, public_key=_pub(kp), check_status=False)
    assert result[0] is False
    assert "older format" in result.reason


# --- L4: hostile header lengths ----------------------------------------------


@pytest.mark.parametrize("length", [2**63 - 1, 2**64 - 1, 10**6])
def test_a_header_length_beyond_the_file_returns_false(tmp_path, length):
    from vouch.integrations.safetensors import verify_safetensors

    path = tmp_path / "m.safetensors"
    path.write_bytes(struct.pack("<Q", length) + b"{}")
    assert verify_safetensors(str(path), expected_issuer="did:web:ml.acme.com") == (False, None)


def test_a_header_length_beyond_the_file_is_refused_before_reading(tmp_path, monkeypatch):
    from vouch.integrations import safetensors as st

    path = tmp_path / "m.safetensors"
    path.write_bytes(struct.pack("<Q", 2**40) + b"{}")
    with pytest.raises(st.SafetensorsFormatError):
        st.read_embedded_credential(str(path))


# --- H2: the MLflow directory digest -----------------------------------------


def test_two_different_trees_do_not_share_a_digest(tmp_path):
    from vouch.integrations.mlflow import compute_model_digest, sign_model, verify_model

    kp, signer = _web_signer()
    good = tmp_path / "good"
    good.mkdir()
    (good / "config.json").write_bytes(b'{"safe":true}')
    (good / "model.bin").write_bytes(b"WEIGHTS")
    merged = tmp_path / "merged"
    merged.mkdir()
    (merged / "config.json").write_bytes(b'{"safe":true}' + b"model.bin\x00" + b"WEIGHTS")
    assert compute_model_digest(str(good)) != compute_model_digest(str(merged))
    cred = sign_model(signer, str(good))
    assert verify_model(str(good), cred, public_key=_pub(kp), check_status=False)[0] is True
    assert verify_model(str(merged), cred, public_key=_pub(kp), check_status=False)[0] is False


def test_moving_bytes_between_file_name_and_content_changes_the_digest(tmp_path):
    from vouch.integrations.mlflow import compute_model_digest

    a = tmp_path / "a"
    a.mkdir()
    (a / "ab").write_bytes(b"c")
    b = tmp_path / "b"
    b.mkdir()
    (b / "a").write_bytes(b"bc")
    assert compute_model_digest(str(a)) != compute_model_digest(str(b))


def test_an_empty_directory_counts(tmp_path):
    from vouch.integrations.mlflow import compute_model_digest

    d = tmp_path / "m"
    d.mkdir()
    (d / "w.bin").write_bytes(b"w")
    before = compute_model_digest(str(d))
    (d / "code").mkdir()
    assert compute_model_digest(str(d)) != before


def test_a_symlinked_directory_is_refused_for_signing(tmp_path):
    from vouch.integrations.mlflow import ModelDigestError, sign_model

    _kp, signer = _web_signer()
    m = tmp_path / "m"
    m.mkdir()
    (m / "config.json").write_bytes(b"{}")
    ext = tmp_path / "ext"
    ext.mkdir()
    (ext / "weights.bin").write_bytes(b"ORIGINAL")
    os.symlink(str(ext), str(m / "shards"))
    with pytest.raises(ModelDigestError):
        sign_model(signer, str(m))


def test_adding_a_symlink_to_a_signed_tree_fails_verification(tmp_path):
    from vouch.integrations.mlflow import sign_model, verify_model

    kp, signer = _web_signer()
    m = tmp_path / "m"
    m.mkdir()
    (m / "config.json").write_bytes(b"{}")
    cred = sign_model(signer, str(m))
    ext = tmp_path / "ext"
    ext.mkdir()
    (ext / "evil.py").write_bytes(b"import os")
    os.symlink(str(ext), str(m / "code"))
    result = verify_model(str(m), cred, public_key=_pub(kp), check_status=False)
    assert result[0] is False


def test_a_symlinked_file_inside_the_tree_is_refused(tmp_path):
    from vouch.integrations.mlflow import ModelDigestError, compute_model_digest

    m = tmp_path / "m"
    m.mkdir()
    target = tmp_path / "weights.bin"
    target.write_bytes(b"w")
    os.symlink(str(target), str(m / "weights.bin"))
    with pytest.raises(ModelDigestError):
        compute_model_digest(str(m))


def test_the_digest_does_not_depend_on_creation_order(tmp_path):
    from vouch.integrations.mlflow import compute_model_digest

    names = ["z.bin", "a/b.bin", "a/c/d.bin", "m.json"]
    digests = []
    for i, order in enumerate([names, list(reversed(names))]):
        root = tmp_path / f"t{i}"
        root.mkdir()
        for name in order:
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(name.encode())
        digests.append(compute_model_digest(str(root)))
    assert digests[0] == digests[1]


def test_an_older_mlflow_credential_is_refused_with_a_reason(tmp_path):
    from vouch.integrations.mlflow import verify_model

    kp, signer = _web_signer()
    path = tmp_path / "model.bin"
    path.write_bytes(b"weights")
    old = signer.sign(
        intent={
            "action": "register",
            "target": "m",
            "resource": "model:sha256:" + hashlib.sha256(b"weights").hexdigest(),
        }
    )
    result = verify_model(str(path), old, public_key=_pub(kp), check_status=False)
    assert result[0] is False
    assert "older" in result.reason


# --- M6: verification must name whom it trusts -------------------------------


def test_safetensors_with_no_anchor_refuses_an_attackers_own_did_key(tmp_path):
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    _kp, attacker = _did_key_signer()
    path = str(tmp_path / "m.safetensors")
    _two_tensor_file(path)
    sign_safetensors(attacker, path)
    assert verify_safetensors(path)[0] is False


def test_mlflow_with_no_anchor_refuses_an_attackers_own_did_key(tmp_path):
    from vouch.integrations.mlflow import sign_model, verify_model

    _kp, attacker = _did_key_signer()
    path = tmp_path / "model.bin"
    path.write_bytes(b"weights")
    cred = sign_model(attacker, str(path))
    assert verify_model(str(path), cred)[0] is False


def test_expected_issuer_must_match_the_signer(tmp_path):
    from vouch.integrations.mlflow import sign_model, verify_model

    _kp, attacker = _did_key_signer()
    other, _ = _did_key_signer()
    path = tmp_path / "model.bin"
    path.write_bytes(b"weights")
    cred = sign_model(attacker, str(path))
    assert verify_model(str(path), cred, expected_issuer=other.did)[0] is False
    assert verify_model(str(path), cred, expected_issuer=attacker.did)[0] is True


def test_trusted_roots_must_hold_the_issuer(tmp_path, monkeypatch):
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    _kp, signer = _did_key_signer()
    path = str(tmp_path / "m.safetensors")
    _two_tensor_file(path)
    sign_safetensors(signer, path)
    assert verify_safetensors(path, trusted_roots=["did:web:acme.com"])[0] is False
    assert verify_safetensors(path, trusted_roots=[signer.did])[0] is True
    # The environment never names whom to trust (release 4.0).
    monkeypatch.setenv("VOUCH_TRUSTED_ROOTS", signer.did)
    assert verify_safetensors(path)[0] is False


# --- Directories swapped while the digest is computed -------------------------

_DESCRIPTOR_WALK = (
    hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd
)


def _tree_with_outside_copy(tmp_path):
    """A model tree with one sub-directory, and a look-alike directory outside
    it holding other weights."""
    m = tmp_path / "m"
    (m / "sub").mkdir(parents=True)
    (m / "sub" / "w.bin").write_bytes(b"ORIGINAL")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "w.bin").write_bytes(b"REPLACED")
    return m, outside


def _swap_for_symlink(m, outside):
    os.rename(str(m / "sub"), str(m / "sub.moved"))
    os.symlink(str(outside), str(m / "sub"))


@pytest.mark.skipif(not _DESCRIPTOR_WALK, reason="needs O_NOFOLLOW and dir_fd support")
def test_a_directory_swapped_for_a_symlink_while_listing_is_refused(tmp_path, monkeypatch):
    from vouch.integrations.mlflow import ModelDigestError, compute_model_digest

    m, outside = _tree_with_outside_copy(tmp_path)
    real_scandir = os.scandir
    calls = []

    def scandir(path="."):
        calls.append(path)
        if len(calls) == 2:  # the root was listed; now the sub-directory
            _swap_for_symlink(m, outside)
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(ModelDigestError):
        compute_model_digest(str(m))


@pytest.mark.skipif(not _DESCRIPTOR_WALK, reason="needs O_NOFOLLOW and dir_fd support")
def test_a_directory_swapped_for_a_symlink_before_a_file_is_read_is_not_followed(
    tmp_path, monkeypatch
):
    from vouch.integrations.mlflow import ModelDigestError, compute_model_digest

    m, outside = _tree_with_outside_copy(tmp_path)
    original = compute_model_digest(str(m))
    real_open = os.open
    swapped = []

    def opener(path, flags, mode=0o777, *, dir_fd=None):
        if not swapped and os.path.basename(os.fsdecode(path)) == "w.bin":
            swapped.append(True)
            _swap_for_symlink(m, outside)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", opener)
    try:
        digest = compute_model_digest(str(m))
    except ModelDigestError:
        digest = None
    assert swapped
    # Either refused, or the digest of the bytes that were in the tree: the
    # weights the symlink points at are never read.
    assert digest in (None, original)


# --- Trust anchors that are empty or not DIDs ---------------------------------


@pytest.mark.parametrize(
    "anchors",
    [
        {"expected_issuer": ""},
        {"expected_issuer": "not a domain!"},
        {"trusted_roots": ""},
        {"trusted_roots": []},
        {"trusted_roots": [""]},
        {"trusted_roots": {"": "key"}},
        {"trusted_roots": 42},
    ],
)
def test_empty_or_malformed_anchors_give_false_with_a_reason(tmp_path, anchors):
    from vouch.integrations.mlflow import sign_model, verify_model
    from vouch.integrations.safetensors import sign_safetensors, verify_safetensors

    _kp, signer = _did_key_signer()
    st_path = str(tmp_path / "m.safetensors")
    _two_tensor_file(st_path)
    sign_safetensors(signer, st_path)
    model = tmp_path / "model.bin"
    model.write_bytes(b"weights")
    cred = sign_model(signer, str(model))

    for outcome in (
        verify_safetensors(st_path, check_status=False, **anchors),
        verify_model(str(model), cred, check_status=False, **anchors),
    ):
        assert outcome[0] is False
        assert outcome.reason and (
            "expected_issuer" in outcome.reason or "trusted_roots" in outcome.reason
        )
