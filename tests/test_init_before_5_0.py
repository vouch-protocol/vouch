"""
`vouch init` with an identity saved by Vouch Protocol 4.x.

Versions before 5.0 saved the ML-DSA key as base58btc (a Multikey that starts
with z); 5.0 reads only base64url (it starts with u). `vouch init` says so in
one plain message with the one command that makes the identity again, and
`vouch init --replace-old-identity` keeps the old files under a new name.

The 4.x files are made the way 4.x wrote them: the same Multikey bytes (the
multicodec prefix, then the key), spelled base58btc with a leading z, as in
test-vectors/compat-4.3.0. Every command runs as a real `vouch` process with
HOME pointed at a temporary folder.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

import pytest

from vouch.crypto import multikey

REPO = Path(__file__).resolve().parent.parent


def _env(home: Path) -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOUCH_")}
    env["HOME"] = str(home)
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _vouch(home: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "vouch.cli", *args],
        env=_env(home),
        capture_output=True,
        text=True,
        timeout=180,
        stdin=subprocess.DEVNULL,
    )


def _as_4x(u_key: str) -> str:
    """A "u" Multikey spelled the way 4.x wrote ML-DSA keys: z + base58btc."""
    body = u_key[1:]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    return "z" + multikey._b58encode(raw)


def _make_4x_home(home: Path, *init_args: str) -> List[Path]:
    """Save an identity with `vouch init`, then write its ML-DSA keys as 4.x
    did. Returns the identity file and its key file."""
    made = _vouch(home, "init", "--yes", "--no-passphrase", *init_args)
    assert made.returncode == 0, made.stderr
    changed = []
    for path in sorted((home / ".vouch" / "keys").glob("*.json")):
        data = json.loads(path.read_text())
        for row in data.get("keys", []):
            if row["alg"].startswith("ML-DSA") and row["public_key"].startswith("u"):
                row["public_key"] = _as_4x(row["public_key"])
                changed.append(path)
        path.write_text(json.dumps(data, indent=2))
    for path in sorted((home / ".vouch" / "keyfiles").glob("*.json")):
        data = json.loads(path.read_text())
        for method in data["verificationMethod"]:
            if method["publicKeyMultibase"].startswith("u"):
                method["publicKeyMultibase"] = _as_4x(method["publicKeyMultibase"])
                method["secretKeyMultibase"] = _as_4x(method["secretKeyMultibase"])
                changed.append(path)
        path.write_text(json.dumps(data, indent=2))
    assert len(changed) == 2, changed
    return changed


def _command(stderr: str) -> List[str]:
    """The command the message says to run: its last line."""
    line = stderr.strip().splitlines()[-1].strip()
    assert line.startswith("vouch init "), stderr
    return line.split()[1:]


def test_a_4x_key_really_is_refused_by_5_0(tmp_path):
    identity, _ = _make_4x_home(tmp_path)
    row = json.loads(identity.read_text())["keys"][0]
    assert row["public_key"].startswith("z4sd")  # what 4.x wrote for ML-DSA-44
    with pytest.raises(ValueError) as refused:
        multikey.decode(row["public_key"])
    assert str(refused.value) == multikey.REASON_PQ_KEY_NOT_BASE64URL


def test_init_says_plainly_how_to_make_a_4x_identity_again(tmp_path):
    identity, key_file = _make_4x_home(tmp_path)
    before = identity.read_bytes(), key_file.read_bytes()
    did = json.loads(identity.read_text())["id"]

    ran = _vouch(tmp_path, "init", "--yes", "--no-passphrase")

    assert ran.returncode == 1
    assert ran.stderr.startswith(
        f"❌ The identity {did} was made before Vouch Protocol 5.0, which saves the "
        "post-quantum key in a new form, so this version cannot use it.\n"
    )
    assert f"The old file is kept as {identity.name}.before-5.0." in ran.stderr
    assert "It gets a new DID" in ran.stderr
    assert _command(ran.stderr) == ["init", "--replace-old-identity", "--yes", "--no-passphrase"]
    # One message: nothing about an unexpected error, a kept key or a report.
    for wrong in ("Something unexpected", "Its key is kept", "What to do:", "Error reading"):
        assert wrong not in ran.stderr + ran.stdout
    # The old identity is left exactly as it was.
    assert (identity.read_bytes(), key_file.read_bytes()) == before


def test_the_printed_command_makes_it_again_and_keeps_the_old_files(tmp_path):
    identity, key_file = _make_4x_home(tmp_path)
    before = identity.read_bytes(), key_file.read_bytes()
    old_did = json.loads(identity.read_text())["id"]
    told = _vouch(tmp_path, "init", "--yes", "--no-passphrase")

    ran = _vouch(tmp_path, *_command(told.stderr))

    assert ran.returncode == 0, ran.stderr
    assert "Moved the identity made before Vouch Protocol 5.0 aside: ~/.vouch/keys/" in ran.stdout
    kept = Path(str(identity) + ".before-5.0"), Path(str(key_file) + ".before-5.0")
    assert (kept[0].read_bytes(), kept[1].read_bytes()) == before
    assert not identity.exists() and not key_file.exists()
    saved = sorted((tmp_path / ".vouch" / "keys").glob("*.json"))
    assert len(saved) == 1
    new = json.loads(saved[0].read_text())
    assert new["id"] != old_did and new["id"].startswith("did:key:z6Mk")
    assert multikey.decode(new["keys"][0]["public_key"])[0] == "ML-DSA-44"

    # Run again, it keeps the new identity and the old files.
    again = _vouch(tmp_path, *_command(told.stderr))
    assert again.returncode == 0, again.stderr
    assert "Moved" not in again.stdout and "Its key is kept" in again.stdout
    assert (kept[0].read_bytes(), kept[1].read_bytes()) == before


def test_a_did_web_keeps_its_did_and_the_command_names_the_domain(tmp_path):
    identity, key_file = _make_4x_home(tmp_path, "--domain", "agent.example.org")
    before = identity.read_bytes()

    told = _vouch(tmp_path, "init", "--domain", "agent.example.org")

    assert told.returncode == 1
    assert "It keeps its DID with new keys, so host its new DID document." in told.stderr
    assert _command(told.stderr) == [
        "init",
        "--replace-old-identity",
        "--domain",
        "agent.example.org",
    ]
    ran = _vouch(tmp_path, *_command(told.stderr), "--yes", "--no-passphrase")
    assert ran.returncode == 0, ran.stderr
    assert Path(str(identity) + ".before-5.0").read_bytes() == before
    assert Path(str(key_file) + ".before-5.0").exists()
    new = json.loads(identity.read_text())
    assert new["id"] == "did:web:agent.example.org"
    assert new["keys"][0]["public_key"].startswith("u")


def test_a_second_move_never_overwrites_the_first(tmp_path):
    identity, _ = _make_4x_home(tmp_path, "--domain", "agent.example.org")
    first = Path(str(identity) + ".before-5.0")
    first.write_text("an earlier copy")
    ran = _vouch(
        tmp_path,
        "init",
        "--replace-old-identity",
        "--domain",
        "agent.example.org",
        "--yes",
        "--no-passphrase",
    )
    assert ran.returncode == 0, ran.stderr
    assert first.read_text() == "an earlier copy"
    assert Path(str(identity) + ".before-5.0-2").exists()


def test_env_says_the_same_and_keeps_stdout_for_the_variables(tmp_path):
    identity, _ = _make_4x_home(tmp_path)
    told = _vouch(tmp_path, "init", "--env")
    assert told.returncode == 1 and told.stdout == ""
    assert _command(told.stderr) == ["init", "--replace-old-identity", "--env"]
    ran = _vouch(tmp_path, *_command(told.stderr), "--yes", "--no-passphrase")
    assert ran.returncode == 0, ran.stderr
    assert "Moved the identity" in ran.stderr and "Moved" not in ran.stdout
    assert Path(str(identity) + ".before-5.0").exists()


def test_other_commands_get_the_same_help(tmp_path):
    _make_4x_home(tmp_path)
    ran = _vouch(tmp_path, "sign", '{"a": 1}')
    assert ran.returncode == 1
    assert (
        "What to do: This identity was made before Vouch Protocol 5.0, which saves the "
        "post-quantum key in a new form, so it cannot be used. Make it again with vouch init "
        "--replace-old-identity" in ran.stderr
    )
    assert "Something unexpected" not in ran.stderr


def test_the_flag_refuses_what_it_cannot_do(tmp_path):
    ran = _vouch(tmp_path, "init", "--replace-old-identity", "--add-post-quantum-key")
    assert ran.returncode == 1
    assert "--replace-old-identity makes a new did:key or did:web identity" in ran.stderr


def _keys(home: Path):
    from vouch.keys import KeyManager

    return KeyManager(key_dir=str(home / ".vouch" / "keys"))


def test_a_file_made_at_the_aside_name_at_the_last_moment_is_never_written_over(
    tmp_path, monkeypatch
):
    import vouch.cli as cli

    path = tmp_path / "id.json"
    path.write_text("the old identity")
    aside = Path(str(path) + ".before-5.0")
    real_link = os.link

    def link_after_another_program(src, dst, *args, **kwargs):
        # Another program makes the aside name just before the move.
        if dst == str(aside) and not aside.exists():
            aside.write_text("made a moment ago")
        return real_link(src, dst, *args, **kwargs)

    monkeypatch.setattr(cli.os, "link", link_after_another_program)
    moved = cli._move_aside_one(str(path))
    assert moved == str(path) + ".before-5.0-2"
    assert aside.read_text() == "made a moment ago"
    assert Path(moved).read_text() == "the old identity"
    assert not path.exists()


def test_a_move_cut_short_between_its_two_steps_is_finished(tmp_path):
    import vouch.cli as cli

    path = tmp_path / "id.json"
    path.write_text("the old identity")
    aside = Path(str(path) + ".before-5.0")
    os.link(path, aside)  # the first step done, the second not
    assert cli._move_aside_one(str(path)) == str(aside)
    assert aside.read_text() == "the old identity" and not path.exists()
    assert not Path(str(path) + ".before-5.0-2").exists()


def test_the_key_file_moves_first_and_a_rerun_finishes(tmp_path, monkeypatch):
    import vouch.cli as cli

    identity, key_file = _make_4x_home(tmp_path, "--domain", "agent.example.org")
    before = identity.read_bytes(), key_file.read_bytes()
    real = cli._move_aside_one

    def stop_at_the_identity_file(path):
        if path == str(identity):
            raise OSError(5, "Input/output error")
        return real(path)

    monkeypatch.setattr(cli, "_move_aside_one", stop_at_the_identity_file)
    assert cli._move_aside_before_5_0(_keys(tmp_path), "did:web:agent.example.org") is None
    # The key file is aside and the old identity is still in its place.
    assert not key_file.exists() and identity.read_bytes() == before[0]
    monkeypatch.undo()

    ran = _vouch(
        tmp_path,
        "init",
        "--replace-old-identity",
        "--domain",
        "agent.example.org",
        "--yes",
        "--no-passphrase",
    )
    assert ran.returncode == 0, ran.stderr
    assert Path(str(identity) + ".before-5.0").read_bytes() == before[0]
    assert Path(str(key_file) + ".before-5.0").read_bytes() == before[1]
    new = json.loads(identity.read_text())
    assert new["keys"][0]["public_key"].startswith("u")
    assert json.loads(key_file.read_text()) != json.loads(before[1])


def test_an_old_key_file_left_in_place_is_moved_aside_before_a_did_web_is_made(tmp_path):
    identity, key_file = _make_4x_home(tmp_path, "--domain", "agent.example.org")
    old_key_file = key_file.read_bytes()
    # A move cut short the other way round: the identity file aside, its key
    # file still where the new identity's key file goes.
    os.rename(identity, str(identity) + ".before-5.0")

    ran = _vouch(
        tmp_path,
        "init",
        "--replace-old-identity",
        "--domain",
        "agent.example.org",
        "--yes",
        "--no-passphrase",
    )
    assert ran.returncode == 0, ran.stderr
    assert Path(str(key_file) + ".before-5.0").read_bytes() == old_key_file
    new = json.loads(identity.read_text())
    written = json.loads(key_file.read_text())
    ed25519 = written["verificationMethod"][0]["publicKeyMultibase"]
    assert ed25519 != json.loads(old_key_file)["verificationMethod"][0]["publicKeyMultibase"]
    assert new["id"] == "did:web:agent.example.org"


def test_a_did_web_is_not_made_over_a_key_file_that_belongs_to_nothing(tmp_path):
    identity, key_file = _make_4x_home(tmp_path, "--domain", "agent.example.org")
    identity.unlink()  # gone, with no copy moved aside
    before = key_file.read_bytes()
    ran = _vouch(
        tmp_path,
        "init",
        "--replace-old-identity",
        "--domain",
        "agent.example.org",
        "--yes",
        "--no-passphrase",
    )
    assert ran.returncode == 1
    assert "still holds a key file with no identity beside it" in ran.stderr
    assert key_file.read_bytes() == before and not identity.exists()
