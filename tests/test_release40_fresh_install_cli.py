"""What a fresh install meets on the command line in release 4.0.

`vouch init` writes a key file that VOUCH_KEY reads straight away, `vouch media
sign` signs as the saved identity, VOUCH_KEY=ephemeral works for `vouch sign`
and says the identity is throwaway, `vouch policy check` prints one line, a
removed setting stops `vouch verify`, and a missing extra names the extra.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from vouch import cli
from vouch.keys import KeyManager, keyfile
from vouch.keys.source import REMOVED_VERIFY_ENVS


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    directory = tmp_path / "keys"
    directory.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(directory): orig_init(self, str(directory))
    )
    for name in list(os.environ):
        if name.startswith("VOUCH_") and name not in ("VOUCH_DIR", "VOUCH_VAULT"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    return directory


def _init(capsys, *extra: str) -> str:
    assert cli.main(["init", "--yes", *extra]) == 0
    out = capsys.readouterr().out
    return next(line.split("DID: ", 1)[1] for line in out.splitlines() if line.startswith("DID: "))


def _key_file(keystore: Path) -> Path:
    files = list((keystore.parent / "keyfiles").glob("*.json"))
    assert len(files) == 1
    return files[0]


def test_init_writes_a_key_file_that_vouch_key_reads(keystore, capsys, monkeypatch):
    # Only an identity saved with no lock gets a key file: one whose lock the
    # OS vault keeps never sits in the clear.
    did = _init(capsys, "--no-passphrase")
    path = _key_file(keystore)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    keys = keyfile.load(str(path))
    assert keys.did == did
    # The key file is not listed as a second identity.
    assert [entry["did"] for entry in KeyManager().list_identities()] == [did]

    monkeypatch.setenv("VOUCH_KEY", str(path))
    assert cli.main(["sign", "hello"]) == 0
    credential = json.loads(capsys.readouterr().out)
    assert credential["issuer"] == did


@pytest.mark.post_quantum_default  # init makes both keys, so a second init has none to add
def test_init_again_keeps_the_key_file(keystore, capsys):
    _init(capsys, "--no-passphrase")
    path = _key_file(keystore)
    before = path.read_bytes()
    assert cli.main(["init", "--yes"]) == 0
    assert f"export VOUCH_KEY={path}" in capsys.readouterr().out
    assert path.read_bytes() == before


def test_init_gives_an_older_identity_its_key_file(keystore, capsys):
    did = _init(capsys, "--no-passphrase")
    path = _key_file(keystore)
    path.unlink()
    assert cli.main(["init", "--yes"]) == 0
    assert keyfile.load(str(path)).did == did


def test_media_sign_uses_the_saved_identity(keystore, capsys, tmp_path):
    pytest.importorskip("PIL")
    from PIL import Image

    did = _init(capsys)
    image = tmp_path / "photo.jpg"
    Image.new("RGB", (32, 32), "red").save(image)
    assert cli.main(["media", "sign", str(image), "-o", str(tmp_path / "out.jpg")]) == 0
    captured = capsys.readouterr()
    assert "throwaway" not in captured.err
    assert did[:20] in captured.out


def test_media_sign_without_an_identity_says_it_is_throwaway(keystore, capsys, tmp_path):
    pytest.importorskip("PIL")
    from PIL import Image

    image = tmp_path / "photo.jpg"
    Image.new("RGB", (32, 32), "red").save(image)
    assert cli.main(["media", "sign", str(image), "-o", str(tmp_path / "out.jpg")]) == 0
    assert "throwaway identity" in capsys.readouterr().err


def test_media_sign_with_a_named_identity_that_is_not_saved_stops(keystore, capsys, tmp_path):
    image = tmp_path / "photo.jpg"
    image.write_bytes(b"not used")
    assert cli.main(["media", "sign", str(image), "--did", "did:web:nobody.example"]) == 1
    assert "no identity is saved" in capsys.readouterr().err


def test_sign_with_vouch_key_ephemeral_says_it_is_throwaway(keystore, capsys, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY", "ephemeral")
    assert cli.main(["sign", "hello"]) == 0
    captured = capsys.readouterr()
    assert "throwaway identity" in captured.err
    credential = json.loads(captured.out)
    assert credential["issuer"].startswith("did:key:")
    # Nothing was saved.
    assert KeyManager().list_identities() == []


def test_sign_with_vouch_key_kms_is_refused_plainly(keystore, capsys, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY", "kms:aws:arn:aws:kms:us-east-1:1:key/x")
    assert cli.main(["sign", "hello"]) == 1
    assert "vouch sidecar" in capsys.readouterr().err


def test_policy_check_prints_one_line(keystore, capsys, tmp_path):
    assert cli.main(["policy", "init", "p.json", "--root", "a.com", "--target", "t"]) == 0
    capsys.readouterr()
    assert cli.main(["policy", "check", "p.json"]) == 0
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 1
    assert out[0].startswith("the policy loads: ")
    assert out[0].endswith("p.json")


def test_policy_check_show_prints_the_policy(keystore, capsys):
    assert cli.main(["policy", "init", "p.json", "--target", "my-service"]) == 0
    capsys.readouterr()
    assert cli.main(["policy", "check", "p.json", "--show"]) == 0
    out = capsys.readouterr().out
    first, rest = out.split("\n", 1)
    assert first.startswith("the policy loads: ")
    assert json.loads(rest)["target"] == "my-service"


@pytest.mark.parametrize(
    "name", ["VOUCH_TRUSTED_ROOTS", "VOUCH_PUBLIC_KEY", "VOUCH_PRIVATE_KEY", "VOUCH_KEYSTORE"]
)
def test_a_removed_setting_stops_verify(keystore, capsys, monkeypatch, name):
    monkeypatch.setenv("VOUCH_KEY", "ephemeral")
    assert cli.main(["sign", "hello"]) == 0
    credential = capsys.readouterr().out.strip()
    monkeypatch.delenv("VOUCH_KEY")
    monkeypatch.setenv(name, "anything")
    assert cli.main(["verify", credential]) == 1
    err = capsys.readouterr().err
    assert f"{name} was removed in release 4.0: use " in err


def test_every_removed_verify_setting_names_a_replacement():
    assert all(new.strip() for new in REMOVED_VERIFY_ENVS.values())


def test_missing_extra_messages_name_the_extra():
    root = Path(cli.__file__).resolve().parents[1]
    for relative in ("cli/__init__.py", "profiles/media/c2pa.py", "profiles/media/audio.py"):
        text = (root / relative).read_text(encoding="utf-8")
        assert "pip install c2pa-python" not in text
        assert 'pip install "vouch-protocol[media]"' in text
    for relative in ("policy/_file.py", "policy/rules.py"):
        text = (root / relative).read_text(encoding="utf-8")
        assert "pip install pyyaml" not in text
        assert 'pip install "vouch-protocol[yaml]"' in text
