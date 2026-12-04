"""Commit verification (vouch.tools.git_verify): git's exit code decides, and the
Vouch-DID trailer must be the DID of the key that signed the commit."""

import base64
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from vouch.tools import git_verify as verification


class _Run:
    def __init__(self, rc, err="", out=""):
        self.returncode, self.stderr, self.stdout = rc, err, out


@pytest.mark.parametrize(
    "stderr",
    [
        "[GNUPG:] BADSIG 0123456789ABCDEF Good signature <attacker@example>",
        "[GNUPG:] REVKEYSIG 0123456789ABCDEF Good signature <attacker@example>",
        "[GNUPG:] EXPKEYSIG 0123456789ABCDEF Mallory (good signature) <m@example>",
        'Good "git" signature for x with ED25519 key SHA256:' + "A" * 43,
    ],
)
def test_git_text_never_overrides_a_failed_exit_code(monkeypatch, stderr):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Run(1, stderr))
    info = verification.verify_git_signature("deadbeef")
    assert info["verified"] is False
    assert info["key_fingerprint"] is None


def test_the_trailer_must_be_a_line_of_its_own_and_unambiguous():
    assert verification.extract_vouch_did_from_message("x\n\nVouch-DID: did:vouch:aaa\n") == (
        "did:vouch:aaa"
    )
    assert verification.extract_vouch_did_from_message("see Vouch-DID: did:vouch:aaa") is None
    two = "x\n\nVouch-DID: did:vouch:aaa\nVouch-DID: did:vouch:bbb\n"
    assert verification.extract_vouch_did_from_message(two) is None


def _github_commit(signature, did, verified=True):
    return {
        "sha": "0123456789abcdef",
        "author": {"login": "someone"},
        "commit": {
            "message": f"change\n\nVouch-DID: {did}\n",
            "verification": {"verified": verified, "signature": signature, "reason": "valid"},
        },
    }


def test_github_commit_needs_a_trailer_naming_the_signing_key():
    pgp = "-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----"
    result = verification.verify_commit_from_github_api(_github_commit(pgp, "did:vouch:x"), "o")
    assert result.verified is False
    assert "bind" in result.error


needs_ssh = pytest.mark.skipif(
    not shutil.which("ssh-keygen") or not shutil.which("git"), reason="needs git and ssh-keygen"
)


def _git(repo, *args, env=None):
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, check=True, env=env
    )


@pytest.fixture
def signed_repo(tmp_path, monkeypatch):
    """A repository whose commits are SSH-signed by a fresh Ed25519 key that
    git trusts through a repository-local allowed_signers file."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    public = (tmp_path / "id_ed25519.pub").read_text().strip()
    repo = tmp_path / "repo"
    repo.mkdir()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f"dev@example.com {public}\n")
    _git(repo, "init", "-q")
    for k, v in [
        ("user.name", "Dev"),
        ("user.email", "dev@example.com"),
        ("gpg.format", "ssh"),
        ("user.signingkey", str(key)),
        ("gpg.ssh.allowedSignersFile", str(allowed)),
        ("commit.gpgsign", "true"),
    ]:
        _git(repo, "config", k, v)
    monkeypatch.chdir(repo)
    did = verification.derive_did_from_ssh_pubkey(str(tmp_path / "id_ed25519.pub"))
    return repo, did, tmp_path


def _commit(repo, message):
    (repo / "f.txt").write_text(os.urandom(8).hex())
    _git(repo, "add", "f.txt")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


@needs_ssh
def test_a_commit_signed_by_the_trailer_key_verifies(signed_repo):
    repo, did, _ = signed_repo
    commit = _commit(repo, f"work\n\nVouch-DID: {did}")
    result = verification.verify_commit_vouch_signature(commit)
    assert result.verified is True, result.error
    assert result.derived_did == did


OTHER_KEY_DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"


@needs_ssh
def test_a_trailer_naming_another_key_is_refused(signed_repo):
    repo, did, _ = signed_repo
    commit = _commit(repo, f"work\n\nVouch-DID: {OTHER_KEY_DID}")
    result = verification.verify_commit_vouch_signature(commit)
    assert result.verified is False
    assert "mismatch" in result.error
    assert verification.verify_commit_signature_self_contained(commit).verified is False


@needs_ssh
def test_a_legacy_short_trailer_is_reported_and_never_verified(signed_repo):
    repo, did, tmp_path = signed_repo
    raw = verification.ed25519_public_key_from_ssh_blob(
        base64.b64decode((tmp_path / "id_ed25519.pub").read_text().split()[1])
    )
    legacy = verification.legacy_did_from_public_key_bytes(raw)
    commit = _commit(repo, f"work\n\nVouch-DID: {legacy}")
    for result in (
        verification.verify_commit_vouch_signature(commit),
        verification.verify_commit_signature_self_contained(commit),
    ):
        assert result.verified is False
        assert result.legacy is True
        assert result.derived_did == did


@needs_ssh
def test_the_self_contained_check_needs_no_allowed_signers(signed_repo):
    repo, did, tmp_path = signed_repo
    commit = _commit(repo, f"work\n\nVouch-DID: {did}")
    (tmp_path / "allowed_signers").write_text("")
    assert verification.verify_commit_vouch_signature(commit).verified is False
    assert verification.verify_commit_signature_self_contained(commit).verified is True


@needs_ssh
def test_vouch_git_verify_uses_the_shared_check(signed_repo, capsys):
    from vouch import cli

    repo, did, _ = signed_repo
    good = _commit(repo, f"work\n\nVouch-DID: {did}")
    assert cli.main(["git", "verify", good]) == 0
    out = capsys.readouterr().out
    assert "Verified: 1" in out
    bad = _commit(repo, f"work\n\nVouch-DID: {OTHER_KEY_DID}")
    assert cli.main(["git", "verify", bad, "--strict"]) == 1
    assert "mismatch" in capsys.readouterr().out
    assert cli.main(["git", "verify", "0" * 40, "--strict"]) == 1


def test_a_revision_that_looks_like_an_option_is_never_passed_to_git():
    assert verification.resolve_commit("--output=/tmp/x") is None
    assert verification.resolve_commit("") is None


@needs_ssh
def test_a_signature_from_an_untrusted_key_is_refused(signed_repo):
    repo, did, tmp_path = signed_repo
    # git no longer trusts the key: its exit code says no.
    (tmp_path / "allowed_signers").write_text("")
    commit = _commit(repo, f"work\n\nVouch-DID: {did}")
    result = verification.verify_commit_vouch_signature(commit)
    assert result.verified is False
    assert result.git_verified is False


@needs_ssh
def test_the_github_path_binds_through_the_ssh_signature(signed_repo):
    repo, did, _ = signed_repo
    commit = _commit(repo, f"work\n\nVouch-DID: {did}")
    signature = verification.commit_signature(commit)
    assert signature and "BEGIN SSH SIGNATURE" in signature
    ok = verification.verify_commit_from_github_api(_github_commit(signature, did), "o")
    assert ok.verified is True, ok.error
    other = verification.verify_commit_from_github_api(
        _github_commit(signature, OTHER_KEY_DID), "o"
    )
    assert other.verified is False
    legacy = verification.verify_commit_from_github_api(
        _github_commit(signature, "did:vouch:000000000000"), "o"
    )
    assert legacy.verified is False and legacy.legacy is True


def test_ssh_signature_parsing_refuses_junk():
    for junk in ["", "-----BEGIN SSH SIGNATURE-----\n!!\n-----END SSH SIGNATURE-----", None]:
        with pytest.raises(ValueError):
            verification.ssh_signature_public_key(junk)
    blob = b"SSHSIG" + (1).to_bytes(4, "big") + (100).to_bytes(4, "big")
    armored = (
        "-----BEGIN SSH SIGNATURE-----\n"
        + base64.b64encode(blob).decode()
        + "\n-----END SSH SIGNATURE-----"
    )
    with pytest.raises(ValueError):
        verification.ssh_signature_public_key(armored)


def test_fingerprint_matches_ssh_keygen(tmp_path):
    if not shutil.which("ssh-keygen"):
        pytest.skip("needs ssh-keygen")
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    blob = base64.b64decode(Path(str(key) + ".pub").read_text().split()[1])
    out = subprocess.run(
        ["ssh-keygen", "-l", "-f", str(key) + ".pub"], capture_output=True, text=True, check=True
    ).stdout
    assert verification.ssh_key_fingerprint(blob) in out


@needs_ssh
def test_the_ci_trailer_check_is_strict_for_did_key_and_accepts_legacy(signed_repo):
    import importlib.util

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "verify_git_history", root / "scripts" / "verify_git_history.py"
    )
    history = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(history)

    repo, did, tmp_path = signed_repo
    # CI has no allowed-signers file: the check stands on the signature alone.
    (tmp_path / "allowed_signers").write_text("")
    good = _commit(repo, f"work\n\nVouch-DID: {did}")
    assert history.check_commit(good, did)[0] == "verified"
    other = _commit(repo, f"work\n\nVouch-DID: {OTHER_KEY_DID}")
    assert history.check_commit(other, OTHER_KEY_DID)[0] == "failed"
    legacy = _commit(repo, "work\n\nVouch-DID: did:vouch:be434c6279c0")
    assert history.check_commit(legacy, "did:vouch:be434c6279c0")[0] == "legacy"
    assert history.check_commit(good, None)[0] == "missing"
    assert history.check_commit(good, "did:web:example.com")[0] == "failed"


@needs_ssh
def test_the_ci_check_reads_an_unsigned_did_key_commit_as_unbound(signed_repo):
    import importlib.util

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "verify_git_history_r3", root / "scripts" / "verify_git_history.py"
    )
    history = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(history)

    repo, did, _ = signed_repo
    base = _commit(repo, f"work\n\nVouch-DID: {did}")
    # The same message re-created without the SSH signature (a squash merge).
    (repo / "f.txt").write_text("recreated")
    _git(repo, "add", "f.txt")
    _git(
        repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", f"work (#12)\n\nVouch-DID: {did}"
    )
    recreated = _git(repo, "rev-parse", "HEAD").stdout.strip()
    assert history.check_commit(recreated, did)[0] == "unbound"
    # Only the range's own commits are checked.
    in_range = history.get_recent_commits(revision_range=f"{base}..HEAD")
    assert [c["hash"] for c in in_range] == [recreated]
    with pytest.raises(history.GitLogError):
        history.get_recent_commits(revision_range="--all")


@needs_ssh
def test_the_ci_check_exit_codes(signed_repo, monkeypatch):
    import importlib.util
    import sys as _sys

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "verify_git_history_r3b", root / "scripts" / "verify_git_history.py"
    )
    history = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(history)

    repo, did, _ = signed_repo
    first = _commit(repo, f"work\n\nVouch-DID: {did}")
    _git(
        repo,
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        f"x\n\nVouch-DID: {did}",
    )
    rng = f"{first}~0..HEAD"
    monkeypatch.setattr(_sys, "argv", ["verify_git_history.py", "--range", rng])
    assert history.main() == 0  # unbound is advisory
    monkeypatch.setattr(_sys, "argv", ["verify_git_history.py", "--range", rng, "--strict"])
    assert history.main() == 1
    _commit(repo, f"bad\n\nVouch-DID: {OTHER_KEY_DID}")
    monkeypatch.setattr(_sys, "argv", ["verify_git_history.py", "--range", rng])
    assert history.main() == 1  # a did:key that is not the signing key always fails


@pytest.mark.skipif(
    not shutil.which("git") or not shutil.which("bash"), reason="needs git and bash"
)
def test_the_trailer_hook_prefers_the_git_config_did_over_the_environment(tmp_path, monkeypatch):
    from vouch.cli import PREPARE_COMMIT_MSG_HOOK

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    hook = tmp_path / "hook.sh"
    hook.write_text(PREPARE_COMMIT_MSG_HOOK)
    message = tmp_path / "MSG"

    def run(env_did):
        message.write_text("work\n")
        env = dict(os.environ, VOUCH_DID=env_did) if env_did else dict(os.environ)
        env.pop("VOUCH_DID", None) if env_did is None else None
        subprocess.run(["bash", str(hook), str(message), ""], cwd=repo, env=env, check=True)
        return verification.extract_vouch_did_from_message(message.read_text())

    _git(repo, "config", "vouch.did", OTHER_KEY_DID)
    assert run("did:web:agent.example") == OTHER_KEY_DID
    _git(repo, "config", "--unset", "vouch.did")
    assert run("did:web:agent.example") == "did:web:agent.example"
    assert run(None) is None


@needs_ssh
def test_the_ci_check_reports_unbound_commits_and_fails_on_a_bad_range(
    signed_repo, monkeypatch, capsys
):
    import importlib.util
    import sys as _sys

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "verify_git_history_r4", root / "scripts" / "verify_git_history.py"
    )
    history = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(history)

    repo, did, _ = signed_repo
    first = _commit(repo, f"work\n\nVouch-DID: {did}")
    _git(
        repo,
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        f"x\n\nVouch-DID: {did}",
    )
    monkeypatch.setattr(_sys, "argv", ["verify_git_history.py", "--range", f"{first}..HEAD"])
    assert history.main() == 0
    out = capsys.readouterr().out
    assert "All commits verified!" not in out
    assert "1 commit(s) carry a did:key trailer but are not SSH-signed" in out
    for bad in ("--range=no-such-ref..HEAD", "--range=--all"):
        monkeypatch.setattr(_sys, "argv", ["verify_git_history.py", bad])
        assert history.main() != 0
