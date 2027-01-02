"""A badge issuer's post-quantum key: worked out from the secret, checked
against the key the issuer's DID document lists at #key-2, and required once
the document lists one. The same rule holds for all three badge issuers."""

import base64
import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

import pytest

from vouch import generate_identity
from vouch.crypto import multikey
from vouch.crypto.data_integrity_hybrid import generate_mldsa_keypair


ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# kind, mint script, Ed25519 key variable, ML-DSA-44 secret variable, arguments
ISSUERS = [
    (
        "contributors",
        "mint_contributor_credential",
        "VOUCH_KEY",
        "VOUCH_CONTRIBUTOR_MLDSA_SECRET",
        [
            "--subject",
            "someone",
            "--pr-url",
            "https://github.com/vouch-protocol/vouch/pull/1",
            "--pr-number",
            "1",
            "--repo",
            "vouch-protocol/vouch",
        ],
    ),
    (
        "adopters",
        "mint_adopter_credential",
        "VOUCH_ADOPTER_PRIVATE_KEY",
        "VOUCH_ADOPTER_MLDSA_SECRET",
        ["--slug", "acme", "--name", "Acme", "--focus", "A test integration"],
    ),
    (
        "conformance",
        "mint_conformance_credential",
        "VOUCH_CONFORMANCE_PRIVATE_KEY",
        "VOUCH_CONFORMANCE_MLDSA_SECRET",
        ["--subject", "owner/repo", "--level", "L3", "--commit", "abc"],
    ),
]


def _write_document(repo, did, kind, public):
    """The issuer's .org DID document in a throwaway repository, listing
    ``public`` at #key-2 (or no #key-2 when it is None)."""
    methods = [
        {
            "id": did + "#key-1",
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        }
    ]
    if public is not None:
        methods.append(
            {
                "id": did + "#key-2",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey.encode_mldsa_public(public),
            }
        )
    doc = {
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": methods,
        "assertionMethod": [vm["id"] for vm in methods],
    }
    path = repo / "website" / "public" / kind / "did.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


@pytest.fixture(params=ISSUERS, ids=[i[0] for i in ISSUERS])
def issuer(request, monkeypatch, tmp_path):
    kind, script, key_env, secret_env, args = request.param
    mint = _load(script)
    monkeypatch.setattr(mint, "REPO", str(tmp_path))
    monkeypatch.setenv(key_env, generate_identity().private_key_jwk)
    monkeypatch.delenv(secret_env, raising=False)
    did = "did:web:vouch-protocol.org:" + kind

    def run(public, secret=None):
        _write_document(tmp_path, did, kind, public)
        if secret is not None:
            monkeypatch.setenv(secret_env, secret)
        out = tmp_path / "badge.json"
        if out.exists():
            out.unlink()
        return mint.main([*args, "--out", str(out)]), out

    return run


def _suites(out):
    proof = json.loads(out.read_text(encoding="utf-8"))["proof"]
    return sorted(p["cryptosuite"] for p in (proof if isinstance(proof, list) else [proof]))


def test_the_secret_makes_a_badge_with_both_proofs(issuer):
    public, secret = generate_mldsa_keypair()
    code, out = issuer(public, base64.b64encode(secret).decode())
    assert code == 0
    assert _suites(out) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


def test_a_listed_key_without_its_secret_is_refused(issuer, capsys):
    public, _ = generate_mldsa_keypair()
    code, out = issuer(public)
    assert code != 0 and not out.exists()
    assert "lists an ML-DSA-44 key at #key-2" in capsys.readouterr().err


def test_a_secret_that_is_not_the_listed_key_is_refused(issuer, capsys):
    listed, _ = generate_mldsa_keypair()
    _, secret = generate_mldsa_keypair()
    code, out = issuer(listed, base64.b64encode(secret).decode())
    assert code != 0 and not out.exists()
    assert "does not match the ML-DSA-44 key" in capsys.readouterr().err


def test_a_secret_set_before_the_key_is_listed_is_not_used(issuer):
    """The secret may be stored before the key is published: until the
    document lists #key-2 the badge carries the Ed25519 proof alone."""
    _, secret = generate_mldsa_keypair()
    code, out = issuer(None, base64.b64encode(secret).decode())
    assert code == 0
    assert _suites(out) == ["eddsa-jcs-2022"]


def test_the_same_secret_is_used_once_its_key_is_listed(issuer):
    """The other order: the key is published, and the secret set earlier now
    signs the second proof."""
    public, secret = generate_mldsa_keypair()
    encoded = base64.b64encode(secret).decode()
    assert issuer(None, encoded)[0] == 0
    code, out = issuer(public, encoded)
    assert code == 0
    assert _suites(out) == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]


@pytest.mark.parametrize("value", ["not base64!", base64.b64encode(b"\x00" * 32).decode()])
def test_a_secret_that_is_not_an_ml_dsa_44_key_is_refused(issuer, capsys, value):
    public, _ = generate_mldsa_keypair()
    code, _ = issuer(public, value)
    assert code != 0
    assert "is not an ML-DSA-44 secret key" in capsys.readouterr().err


def test_a_document_with_no_listed_key_signs_with_ed25519_alone(issuer):
    code, out = issuer(None)
    assert code == 0
    assert _suites(out) == ["eddsa-jcs-2022"]


def test_the_published_conformance_issuer_lists_its_key():
    import verify_root_chain as checks

    did = "did:web:vouch-protocol.org:conformance"
    document = checks.load_json(checks.did_document_path(str(ROOT), did))
    assert checks.lists_post_quantum_key(document, did)


# ---------------------------------------------------------------------------
# scripts/add_issuer_mldsa_key.py
# ---------------------------------------------------------------------------


def _run_key_script(tmp_path, *args):
    add = _load("add_issuer_mldsa_key")
    return add, add.main([*args, "--repo", str(tmp_path)])


def test_the_key_script_does_both_issuers_in_one_run(tmp_path, capsys):
    from vouch.crypto.mldsa_check import mldsa_public_from_secret
    from vouch.did import web as did_web

    for kind in ("contributors", "adopters"):
        _write_document(tmp_path, "did:web:vouch-protocol.org:" + kind, kind, None)
    keys = tmp_path / "keys"
    keys.mkdir()
    add, code = _run_key_script(tmp_path, "--secret-dir", str(keys))
    assert code == 0
    printed = capsys.readouterr().out
    for kind in ("contributors", "adopters"):
        did = "did:web:vouch-protocol.org:" + kind
        secret_file = keys / f"{kind}-mldsa.key"
        assert stat.S_IMODE(os.stat(secret_file).st_mode) == 0o600
        secret = base64.b64decode(secret_file.read_text(encoding="ascii").strip())
        doc = json.loads((tmp_path / "website/public" / kind / "did.json").read_text())
        listed = did_web.DIDDocument.from_json(doc).assertion_key(did, did + "#key-2", "ML-DSA")
        assert listed == mldsa_public_from_secret(secret)
        assert doc["verificationMethod"][-1]["publicKeyMultibase"].startswith("u")
        assert f"gh secret set {add.SECRET_NAMES[kind]} < {secret_file}" in printed
        assert secret_file.read_text(encoding="ascii").strip() not in printed
    assert not list((tmp_path / "website/public/adopters").glob(".did-*"))

    # A second run never replaces a key, nor a saved secret.
    again = tmp_path / "again"
    again.mkdir()
    assert _run_key_script(tmp_path, "--secret-dir", str(again))[1] == 1
    assert not list(again.iterdir())
    assert _run_key_script(tmp_path, "adopters", "--secret-dir", str(keys))[1] == 1


def test_the_key_script_checks_everything_before_it_writes(tmp_path, capsys):
    """One issuer already has #key-2: nothing is written for the other one."""
    _write_document(tmp_path, "did:web:vouch-protocol.org:contributors", "contributors", None)
    listed, _ = generate_mldsa_keypair()
    _write_document(tmp_path, "did:web:vouch-protocol.org:adopters", "adopters", listed)
    before = (tmp_path / "website/public/contributors/did.json").read_bytes()
    keys = tmp_path / "keys"
    keys.mkdir()
    assert _run_key_script(tmp_path, "--secret-dir", str(keys))[1] == 1
    assert "Nothing was written" in capsys.readouterr().err
    assert (tmp_path / "website/public/contributors/did.json").read_bytes() == before
    assert not list(keys.iterdir())


def test_the_key_script_refuses_a_dangling_link_where_a_secret_goes(tmp_path, capsys):
    _write_document(tmp_path, "did:web:vouch-protocol.org:adopters", "adopters", None)
    keys = tmp_path / "keys"
    keys.mkdir()
    (keys / "adopters-mldsa.key").symlink_to(tmp_path / "nowhere")
    assert _run_key_script(tmp_path, "adopters", "--secret-dir", str(keys))[1] == 1
    assert "already exists" in capsys.readouterr().err
    assert not (tmp_path / "nowhere").exists()


def test_the_key_script_makes_a_missing_secret_folder_private(tmp_path):
    for kind in ("contributors", "adopters"):
        _write_document(tmp_path, "did:web:vouch-protocol.org:" + kind, kind, None)
    keys = tmp_path / "new" / "keys"
    assert _run_key_script(tmp_path, "--secret-dir", str(keys))[1] == 0
    assert stat.S_IMODE(os.stat(keys).st_mode) == 0o700


def test_the_key_script_leaves_an_existing_folder_mode_alone(tmp_path):
    _write_document(tmp_path, "did:web:vouch-protocol.org:adopters", "adopters", None)
    keys = tmp_path / "keys"
    keys.mkdir()
    os.chmod(keys, 0o750)
    assert _run_key_script(tmp_path, "adopters", "--secret-dir", str(keys))[1] == 0
    assert stat.S_IMODE(os.stat(keys).st_mode) == 0o750
