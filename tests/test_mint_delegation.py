"""scripts/mint_delegation.py: the root's delegation, classical or with a proof set."""

import base64
import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest

from vouch.crypto import data_integrity_hybrid as H
from vouch import generate_identity
from vouch.crypto import multikey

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
    monkeypatch.setenv("VOUCH_KEY", ident.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", ident.did)
    monkeypatch.delenv("VOUCH_MLDSA_SECRET_KEY", raising=False)
    monkeypatch.chdir(tmp_path)
    return ident


def _verify_set(delegation, ed_jwk, ml_public):
    from vouch.verifier import _coerce_ed25519_public_key

    return H.verify_dual(
        delegation,
        ed25519_public_key=_coerce_ed25519_public_key(ed_jwk),
        mldsa_public_key=ml_public,
    )


def test_post_quantum_mode_makes_a_key_saves_it_privately_and_signs_a_proof_set(
    root, tmp_path, capsys
):
    secret_path = tmp_path / "root-mldsa.key"
    assert mint.main(["--post-quantum", "--mldsa-secret-out", str(secret_path)]) == 0
    out = capsys.readouterr().out
    if os.name == "posix":
        assert stat.S_IMODE(secret_path.stat().st_mode) == 0o600
    entry = json.loads(out[out.index("{") : out.rindex("}") + 1])
    vm = entry["verificationMethod"]
    assert vm["id"] == root.did + "#key-2" and entry["assertionMethod"] == vm["id"]
    alg, ml_public = multikey.decode(vm["publicKeyMultibase"])
    assert alg == "ML-DSA-44" and vm["publicKeyMultibase"].startswith(
        "u"
    )  # base64url, as in the W3C draft

    delegation = json.loads((tmp_path / "delegation.json").read_text())
    suites = sorted(p["cryptosuite"] for p in delegation["proof"])
    assert suites == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    ml_vm = next(p for p in delegation["proof"] if p["cryptosuite"] == "mldsa44-jcs-2024")
    assert ml_vm["verificationMethod"] == vm["id"]
    assert _verify_set(delegation, root.public_key_jwk, ml_public) is True

    # A second run reads the saved secret and signs with the same key.
    secret = secret_path.read_text().strip()
    os.environ["VOUCH_MLDSA_SECRET_KEY"] = secret
    try:
        assert mint.main(["--post-quantum", "--out", "again.json"]) == 0
    finally:
        del os.environ["VOUCH_MLDSA_SECRET_KEY"]
    again = json.loads((tmp_path / "again.json").read_text())
    assert _verify_set(again, root.public_key_jwk, ml_public) is True
    assert base64.b64decode(secret)


def test_post_quantum_mode_never_overwrites_or_guesses(root, tmp_path, capsys):
    taken = tmp_path / "taken.key"
    taken.write_text("keep me")
    assert mint.main(["--post-quantum", "--mldsa-secret-out", str(taken)]) == 1
    assert taken.read_text() == "keep me"
    assert mint.main(["--post-quantum"]) == 1
    os.environ["VOUCH_MLDSA_SECRET_KEY"] = base64.b64encode(b"\x00" * 2560).decode()
    try:
        assert mint.main(["--post-quantum"]) == 1
    finally:
        del os.environ["VOUCH_MLDSA_SECRET_KEY"]
    assert "not an ML-DSA-44 secret key" in capsys.readouterr().err


def test_the_everyday_run_is_unchanged(root, tmp_path):
    assert mint.main([]) == 0
    delegation = json.loads((tmp_path / "delegation.json").read_text())
    assert delegation["proof"]["cryptosuite"] == "eddsa-jcs-2022"


def test_a_real_badge_under_the_reminted_grant_verifies_to_the_root(tmp_path, monkeypatch):
    """The contributor badge workflow, end to end: the root re-mints its grant,
    the contributor issuer mints a badge through the real script with
    --parent, and vouch.verify follows the chain to the root."""
    import copy

    import vouch
    from vouch.did import web as did_web
    from vouch.crypto import multikey
    from vouch.crypto.ed25519_check import raw_public_key
    from vouch.verifier import _coerce_ed25519_public_key

    root_keys = generate_identity("vouch-protocol.com")
    issuer_keys = generate_identity("vouch-protocol.com:contributors")
    root_did, issuer_did = "did:web:vouch-protocol.com", mint.CONTRIBUTOR_DID

    def doc(did, jwk_text):
        raw = raw_public_key(_coerce_ed25519_public_key(jwk_text))
        vm = did + "#key-1"
        return {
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

    docs = {
        root_did: doc(root_did, root_keys.public_key_jwk),
        issuer_did: doc(issuer_did, issuer_keys.public_key_jwk),
    }
    monkeypatch.setattr(
        did_web,
        "resolve_did_web_sync",
        lambda did, timeout=10.0, verify_ssl=True: did_web.DIDDocument.from_json(
            copy.deepcopy(docs[did])
        ),
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VOUCH_KEY", root_keys.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", root_did)
    assert mint.main([]) == 0
    grant = json.loads((tmp_path / "delegation.json").read_text())
    intent = grant["credentialSubject"]["intent"]
    assert intent["delegatee"] == issuer_did
    assert intent["action"] == ["attest"] and "target" not in intent

    spec = importlib.util.spec_from_file_location(
        "mint_contributor_credential", ROOT / "scripts" / "mint_contributor_credential.py"
    )
    badge_script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(badge_script)
    badge = badge_script.mint_credential(
        subject="someone",
        pr_url="https://github.com/vouch-protocol/vouch/pull/123",
        pr_number="123",
        repo="vouch-protocol/vouch",
        private_key=issuer_keys.private_key_jwk,
        did=issuer_did,
        parent_credential=grant,
    )
    outcome = vouch.verify(badge, trusted_root=["vouch-protocol.com"])
    assert outcome[0] is True, outcome.reason
    assert outcome[1].delegation_chain[0].issuer == root_did
    # A badge is shown many times: it is long-lived, so it is not single use.
    assert vouch.verify(badge, trusted_root=["vouch-protocol.com"])[0] is True
    # And it starts nowhere else.
    assert vouch.verify(badge, trusted_root=["other.example"])[0] is False
