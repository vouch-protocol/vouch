"""`vouch init` without questions can still save the key encrypted.

--yes (or no terminal) asks nothing. The key is encrypted with
VOUCH_KEY_PASSPHRASE when it is set, and saved without a passphrase only when
it is not set or --no-passphrase says so. --no-passphrase also skips the
question at a terminal.
"""

import getpass
import json
import sys

import pytest

from vouch import cli
from vouch.keys import KeyManager


@pytest.fixture
def fresh_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    keys = str(tmp_path / ".vouch" / "keys")
    orig_init = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=keys: orig_init(self, keys))
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def _only_identity():
    km = KeyManager()
    dids = cli._saved_dids(km)
    assert len(dids) == 1
    return km, dids[0]


def test_yes_with_a_passphrase_in_the_environment_saves_it_encrypted(fresh_home, monkeypatch):
    monkeypatch.setenv("VOUCH_VAULT", "none")  # with a vault, the vault keeps the lock
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse battery staple")
    assert cli.main(["init", "--yes"]) == 0
    km, did = _only_identity()
    assert km.is_locked(did)
    assert km.load_identity(did, "correct horse battery staple").did == did


def test_yes_without_a_passphrase_keeps_its_lock_in_the_vault(fresh_home):
    assert cli.main(["init", "--yes"]) == 0
    km, did = _only_identity()
    assert not km.is_locked(did)
    with open(km._get_filename(did)) as f:
        assert json.load(f)["kdf"]["algo"] == "os-vault"


def test_yes_with_no_vault_and_no_passphrase_saves_nothing(fresh_home, monkeypatch, capsys):
    monkeypatch.setenv("VOUCH_VAULT", "none")
    assert cli.main(["init", "--yes"]) == 1
    assert "--no-passphrase" in capsys.readouterr().err
    assert cli._saved_dids(KeyManager()) == []


def test_no_passphrase_wins_over_the_environment(fresh_home, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "ignored")
    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    km, did = _only_identity()
    assert not km.is_locked(did)


def test_no_passphrase_asks_nothing_at_a_terminal(fresh_home, monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)

    def asked(*args, **kwargs):
        raise AssertionError("asked for a passphrase")

    monkeypatch.setattr(getpass, "getpass", asked)
    assert cli.main(["init", "--no-passphrase"]) == 0
    km, did = _only_identity()
    assert not km.is_locked(did)
