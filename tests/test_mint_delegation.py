"""scripts/mint_delegation.py: the root's delegation, classical or with a proof set."""

import base64
import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest

from vouch import data_integrity_hybrid as H
from vouch import generate_identity, multikey

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "mint_delegation", ROOT / "scripts" / "mint_delegation.py"
)
mint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mint)

pytest.importorskip("pqcrypto.sign.ml_dsa_44", reason="post-quantum package not installed")


@pytest.fixture
def root(tmp_path, monkeypatch):
    ident = generate_identity("vouch-protocol.example")
    monkeypatch.setenv("VOUCH_PRIVATE_KEY", ident.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", ident.did)
    monkeypatch.delenv("VOUCH_MLDSA44_SECRET_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    return ident


def _verify_set(delegation, ed_jwk, ml_public):
    from vouch.verifier import _coerce_ed25519_public_key

    return H.verify_dual(
        delegation,
        ed25519_public_key=_coerce_ed25519_public_key(ed_jwk),
        mldsa44_public_key=ml_public,
    )


def test_post_quantum_mode_makes_a_key_saves_it_privately_and_signs_a_proof_set(
    root, tmp_path, capsys
):
    secret_path = tmp_path / "root-mldsa44.key"
    assert mint.main(["--post-quantum", "--mldsa44-secret-out", str(secret_path)]) == 0
    out = capsys.readouterr().out
    if os.name == "posix":
        assert stat.S_IMODE(secret_path.stat().st_mode) == 0o600
    entry = json.loads(out[out.index("{") : out.rindex("}") + 1])
    vm = entry["verificationMethod"]
    assert vm["id"] == root.did + "#key-2" and entry["assertionMethod"] == vm["id"]
    alg, ml_public = multikey.decode(vm["publicKeyMultibase"])
    assert alg == "ML-DSA-44" and vm["publicKeyMultibase"].startswith("z4sd")  # 0x1210

    delegation = json.loads((tmp_path / "delegation.json").read_text())
    suites = sorted(p["cryptosuite"] for p in delegation["proof"])
    assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    ml_vm = next(p for p in delegation["proof"] if p["cryptosuite"] == "mldsa44-jcs-2024")
    assert ml_vm["verificationMethod"] == vm["id"]
    assert _verify_set(delegation, root.public_key_jwk, ml_public) is True

    # A second run reads the saved secret and signs with the same key.
    secret = secret_path.read_text().strip()
    os.environ["VOUCH_MLDSA44_SECRET_KEY"] = secret
    try:
        assert mint.main(["--post-quantum", "--out", "again.json"]) == 0
    finally:
        del os.environ["VOUCH_MLDSA44_SECRET_KEY"]
    again = json.loads((tmp_path / "again.json").read_text())
    assert _verify_set(again, root.public_key_jwk, ml_public) is True
    assert base64.b64decode(secret)


def test_post_quantum_mode_never_overwrites_or_guesses(root, tmp_path, capsys):
    taken = tmp_path / "taken.key"
    taken.write_text("keep me")
    assert mint.main(["--post-quantum", "--mldsa44-secret-out", str(taken)]) == 1
    assert taken.read_text() == "keep me"
    assert mint.main(["--post-quantum"]) == 1
    os.environ["VOUCH_MLDSA44_SECRET_KEY"] = base64.b64encode(b"\x00" * 2560).decode()
    try:
        assert mint.main(["--post-quantum"]) == 1
    finally:
        del os.environ["VOUCH_MLDSA44_SECRET_KEY"]
    assert "not an ML-DSA-44 secret key" in capsys.readouterr().err


def test_the_everyday_run_is_unchanged(root, tmp_path):
    assert mint.main([]) == 0
    delegation = json.loads((tmp_path / "delegation.json").read_text())
    assert delegation["proof"]["cryptosuite"] == "eddsa-jcs-2022"


def test_the_grant_names_the_contributor_issuer_so_it_can_sign_under_it(root, tmp_path):
    import vouch
    from vouch import Signer

    assert mint.main([]) == 0
    grant = json.loads((tmp_path / "delegation.json").read_text())
    assert grant["credentialSubject"]["intent"]["delegatee"] == mint.CONTRIBUTOR_DID
    issuer_keys = generate_identity("contributors.example")
    issuer = Signer(private_key=issuer_keys.private_key_jwk, did=mint.CONTRIBUTOR_DID)
    badge = issuer.sign(
        intent={
            "action": "delegate",
            "target": mint.CONTRIBUTOR_DID,
            "resource": mint.REPO_RESOURCE,
        },
        parent_credential=grant,
    )
    outcome = vouch.verify(
        badge,
        public_key=issuer.get_public_key_multikey(),
        trusted_roots={root.did: root.public_key_jwk},
    )
    assert outcome[0] is True, outcome.reason
