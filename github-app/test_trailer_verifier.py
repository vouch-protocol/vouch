"""The Gatekeeper's trailer mode binds a Vouch-DID to the key that signed the
commit (vouch.tools.git_verify.verify_commit_from_github_api): a full did:key
trailer must be that key; an older short did:vouch: trailer is legacy and
never verified."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("yaml", reason="the GitHub App's dependencies are not installed")
pytest.importorskip("fastapi", reason="the GitHub App's dependencies are not installed")

HERE = Path(__file__).parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import main  # noqa: E402
from vouch.tools import git_verify as verification

needs_ssh = pytest.mark.skipif(
    not shutil.which("ssh-keygen") or not shutil.which("git"), reason="needs git and ssh-keygen"
)
OTHER_KEY_DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"


class _GitHub:
    async def is_org_member(self, org: str, username: str) -> bool:
        return True


def _git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)


@pytest.fixture
def signer_repo(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    for k, v in [
        ("user.name", "Dev"),
        ("user.email", "dev@example.com"),
        ("gpg.format", "ssh"),
        ("user.signingkey", str(key)),
        ("commit.gpgsign", "true"),
    ]:
        _git(repo, "config", k, v)
    monkeypatch.chdir(repo)
    did = verification.derive_did_from_ssh_pubkey(str(tmp_path / "id_ed25519.pub"))
    return repo, did


def _signed_commit(repo, trailer):
    (repo / "f.txt").write_text(os.urandom(8).hex())
    _git(repo, "add", "f.txt")
    _git(repo, "commit", "-q", "-m", f"work\n\nVouch-DID: {trailer}")
    oid = _git(repo, "rev-parse", "HEAD").stdout.strip()
    return oid, verification.commit_signature(oid)


def _github_commit(oid, message, signature, verified=True):
    return {
        "sha": oid,
        "author": {"login": "dev"},
        "commit": {
            "message": message,
            "author": {"email": "dev@example.com"},
            "verification": {"verified": verified, "signature": signature, "reason": "valid"},
        },
    }


def _verify(commit):
    verifier = main.VouchTrailerVerifier(_GitHub(), registry=None)
    return asyncio.run(verifier.verify_identity(commit, "org"))


@needs_ssh
def test_a_did_key_trailer_naming_the_signing_key_is_verified(signer_repo):
    repo, did = signer_repo
    oid, signature = _signed_commit(repo, did)
    identity = _verify(_github_commit(oid, f"work\n\nVouch-DID: {did}", signature))
    assert identity.verified is True and identity.source == "vouch_trailer"


@needs_ssh
def test_a_trailer_naming_another_key_is_not_verified(signer_repo):
    repo, _did = signer_repo
    oid, signature = _signed_commit(repo, OTHER_KEY_DID)
    identity = _verify(_github_commit(oid, f"work\n\nVouch-DID: {OTHER_KEY_DID}", signature))
    assert identity.verified is False and "mismatch" in identity.error


@needs_ssh
def test_a_legacy_short_trailer_is_treated_like_no_trailer(signer_repo):
    repo, _did = signer_repo
    legacy = "did:vouch:be434c6279c0"
    oid, signature = _signed_commit(repo, legacy)
    commit = _github_commit(oid, f"work\n\nVouch-DID: {legacy}", signature)
    identity = _verify(commit)
    # The same as a verified commit by an org member with no trailer: the
    # fallback, never a trailer verification, and marked as legacy.
    assert identity.source == "github_verified_fallback"
    assert identity.verified is True and identity.legacy_trailer is True
    assert identity.vouch_did is None
    no_trailer = _verify(_github_commit(oid, "work", signature))
    assert no_trailer.source == identity.source and no_trailer.verified is identity.verified
    # Unverified by GitHub, it fails like a commit without a trailer, and
    # still says the trailer was a legacy one.
    unverified = _verify(_github_commit(oid, f"work\n\nVouch-DID: {legacy}", signature, False))
    assert unverified.verified is False and unverified.source == "none"
    assert unverified.legacy_trailer is True


def test_a_gpg_signed_commit_with_a_trailer_cannot_be_bound():
    pgp = "-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----"
    identity = _verify(_github_commit("0" * 40, "work\n\nVouch-DID: " + OTHER_KEY_DID, pgp))
    assert identity.verified is False


def test_unsigned_or_unverified_commits_are_refused():
    message = "work\n\nVouch-DID: " + OTHER_KEY_DID
    assert _verify(_github_commit("0" * 40, message, "")).verified is False
    assert _verify(_github_commit("0" * 40, message, "sig", verified=False)).verified is False
