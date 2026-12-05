"""`vouch init --add-post-quantum-key` keeps the identity's key file in step.

The key file (the Multikey file VOUCH_KEY and the sidecar's --key read) is
written when the identity is made. Adding the post-quantum key later must put
that key in the file too, readable only by its owner, while the saved identity
keeps its own protection (a passphrase when it is locked).
"""

import os
import stat
import sys
import types

import pytest

pytest.importorskip("pqcrypto.sign.ml_dsa_44", reason="post-quantum package not installed")

from vouch import cli  # noqa: E402
from vouch.keys import (  # noqa: E402
    MLDSA44,
    IdentityError,
    KeyManager,
    generate_identity,
    keyfile,
)

DOMAIN = "agent.example.com"
DID = "did:web:agent.example.com"
PASSWORD = "correct horse battery staple"

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")


@pytest.fixture
def store(tmp_path, monkeypatch):
    """Every KeyManager() uses tmp_path/keys, so key files land in tmp_path/keyfiles."""
    key_dir = str(tmp_path / "keys")
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=key_dir: orig_init(self, key_dir)
    )
    for name in ("VOUCH_ED25519_SEED", "VOUCH_PRIVATE_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def _add(did=None):
    return cli.cmd_init(
        types.SimpleNamespace(
            domain=None if did else DOMAIN,
            did=did,
            env=False,
            yes=True,
            add_post_quantum_key=True,
        )
    )


def _one_key_identity(password=None):
    """A saved identity with only its Ed25519 key, plus its one-key key file."""
    km = KeyManager()
    identity = generate_identity(DOMAIN, post_quantum=False)
    km.save_identity(identity, password)
    path = cli._key_file_path(km, DID)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    keyfile.save(path, keyfile.from_key_pair(identity))
    assert keyfile.load(path).mldsa44 is None
    return km, identity, path


def _saved_pq(km, password=None):
    return km.load_identity(DID, password).key_for(MLDSA44)


def test_round_trip_puts_both_keys_in_the_key_file(store, capsys):
    km, identity, path = _one_key_identity()
    assert _add() == 0
    assert "now holds both keys" in capsys.readouterr().out

    saved = km.load_identity(DID)
    from_file = keyfile.load(path)
    assert from_file.did == DID
    assert from_file.ed25519_seed == keyfile.from_key_pair(identity).ed25519_seed
    assert from_file.mldsa44 is not None
    assert from_file.mldsa44 == saved.mldsa44_keypair()

    # The file loads back into the same two-key identity the keystore holds.
    pair = keyfile.to_key_pair(from_file)
    assert pair.private_key_jwk == saved.private_key_jwk
    assert pair.key_for(MLDSA44).public_key == _saved_pq(km).public_key

    # A second run changes nothing.
    before = open(path, "rb").read()
    assert _add() == 0
    assert open(path, "rb").read() == before


@posix_only
def test_rewritten_key_file_is_owner_only(store):
    _km, _identity, path = _one_key_identity()
    os.chmod(path, 0o644)  # a copy someone loosened
    assert _add() == 0
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert keyfile.load(path).mldsa44 is not None
    # No temporary file is left beside it.
    assert os.listdir(os.path.dirname(path)) == [os.path.basename(path)]


@posix_only
def test_loosened_file_with_both_keys_is_tightened(store):
    km, _identity, path = _one_key_identity()
    assert _add() == 0
    os.chmod(path, 0o640)
    assert _add() == 0
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_a_key_file_missing_the_key_is_repaired_on_rerun(store):
    """An identity upgraded before this fix has the key saved but not in its file."""
    km, _identity, path = _one_key_identity()
    km.ensure_post_quantum_key(DID)
    assert keyfile.load(path).mldsa44 is None
    assert _add() == 0
    assert keyfile.load(path).mldsa44 == km.load_identity(DID).mldsa44_keypair()


def test_locked_identity_keeps_its_passphrase(store, monkeypatch):
    km, _identity, path = _one_key_identity(PASSWORD)
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASSWORD)
    assert _add() == 0
    assert km.is_locked(DID)
    with pytest.raises(IdentityError):
        km.load_identity(DID)  # still needs the passphrase
    saved = km.load_identity(DID, PASSWORD)
    assert saved.key_for(MLDSA44) is not None
    assert keyfile.load(path).mldsa44 == saved.mldsa44_keypair()
    if sys.platform != "win32":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_wrong_passphrase_changes_nothing(store, monkeypatch, capsys):
    km, _identity, path = _one_key_identity(PASSWORD)
    before_file = open(path, "rb").read()
    before_identity = open(km._get_filename(DID), "rb").read()
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "not the passphrase")
    assert _add() == 1
    assert open(path, "rb").read() == before_file
    assert open(km._get_filename(DID), "rb").read() == before_identity
    assert _saved_pq(km, PASSWORD) is None


def test_no_passphrase_for_a_locked_identity_changes_nothing(store):
    km, _identity, path = _one_key_identity(PASSWORD)
    before = open(path, "rb").read()
    assert _add() == 1
    assert open(path, "rb").read() == before
    assert _saved_pq(km, PASSWORD) is None


def test_key_file_of_another_key_is_left_alone(store, capsys):
    km = KeyManager()
    km.save_identity(generate_identity(DOMAIN, post_quantum=False))
    path = cli._key_file_path(km, DID)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    stranger = generate_identity(DOMAIN, post_quantum=False)  # same DID, other key
    keyfile.save(path, keyfile.from_key_pair(stranger))
    before = open(path, "rb").read()
    assert _add() == 0  # the identity still gains its key
    assert "holds a different key" in capsys.readouterr().err
    assert open(path, "rb").read() == before
    assert _saved_pq(km) is not None


def test_key_file_with_a_different_post_quantum_key_is_left_alone(store, capsys):
    km, identity, path = _one_key_identity()
    other = generate_identity(DOMAIN, post_quantum=True)
    os.unlink(path)
    planted = keyfile.from_key_pair(identity)
    planted.mldsa44 = other.mldsa44_keypair()
    keyfile.save(path, planted)
    before = open(path, "rb").read()
    assert _add() == 0
    assert "different post-quantum key" in capsys.readouterr().err
    assert open(path, "rb").read() == before


def test_damaged_key_file_is_left_alone(store, capsys):
    km, _identity, path = _one_key_identity()
    with open(path, "w") as f:
        f.write("{not json")
    assert _add() == 0
    assert "left as it is" in capsys.readouterr().err
    assert open(path).read() == "{not json"
    assert _saved_pq(km) is not None


@posix_only
def test_linked_key_file_is_left_alone(store, tmp_path, capsys):
    km, _identity, path = _one_key_identity()
    target = str(tmp_path / "elsewhere.json")
    os.replace(path, target)
    os.symlink(target, path)
    before = open(target, "rb").read()
    assert _add() == 0
    assert "not a plain file" in capsys.readouterr().err
    assert os.path.islink(path)
    assert open(target, "rb").read() == before


def test_no_key_file_means_none_is_made_by_the_add_flag(store):
    km = KeyManager()
    km.save_identity(generate_identity(DOMAIN, post_quantum=False))
    assert _add() == 0
    assert not os.path.lexists(cli._key_file_path(km, DID))
