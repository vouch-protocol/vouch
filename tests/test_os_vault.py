"""A saved identity's lock in the OS vault, the default when no passphrase is
given: saved, opened again, and refused when the vault is missing, refuses,
gives the wrong lock, or the file was changed or belongs to someone else.

Every test here runs with the stand-in vault of test-vectors/fake-vault (see
``tests/_own_home.py``), so none touches a real Keychain, Credential Manager
or Secret Service.
"""

import base64
import json
import os
import shutil

import pytest

import vouch
from vouch import cli
from vouch.keys import (
    IdentityDamagedError,
    IdentityError,
    IdentityExposedError,
    IdentityVaultError,
    KeyManager,
    generate_identity,
    load_identity_file,
)
from vouch.keys import vault

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the stand-in vault is a shell script")

PASSPHRASE = "correct horse battery staple"


def _tools() -> str:
    return os.path.dirname(shutil.which("secret-tool"))


def _kept() -> list:
    store = os.path.join(_tools(), "store")
    return sorted(os.listdir(store)) if os.path.isdir(store) else []


def _data(km: KeyManager, did: str) -> dict:
    with open(km._get_filename(did)) as f:
        return json.load(f)


def _put(km: KeyManager, did: str, data: dict) -> None:
    with open(km._get_filename(did), "w") as f:
        json.dump(data, f)


def _flip(text: str) -> str:
    raw = bytearray(base64.b64decode(text))
    raw[0] ^= 1
    return base64.b64encode(bytes(raw)).decode()


def test_with_no_passphrase_the_lock_goes_to_the_vault():
    km = KeyManager()
    pair = generate_identity(post_quantum=True)
    how = km.save_identity(pair)
    assert how == "locked by the Secret Service (your desktop keyring)"
    data = _data(km, pair.did)
    assert data["encrypted"] is True and data["kdf"]["algo"] == "os-vault"
    assert data["kdf"]["params"]["vault"] == "secret-service"
    text = open(km._get_filename(pair.did)).read()
    assert '"private_key"' not in text
    assert json.loads(pair.private_key_jwk)["d"] not in text
    assert len(_kept()) == 1
    # It opens with no passphrase, and is not "locked" in the passphrase sense.
    assert not km.is_locked(pair.did)
    again = km.load_identity(pair.did)
    assert again.private_key_jwk == pair.private_key_jwk
    assert again.mldsa_keypair() == pair.mldsa_keypair()


def test_a_passphrase_in_the_environment_does_not_get_in_the_way(monkeypatch):
    km = KeyManager()
    pair = generate_identity()
    km.save_identity(pair)
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "not this one")
    assert vouch.AgentIdentity.load().did == pair.did


def test_with_no_vault_and_no_passphrase_nothing_is_saved(monkeypatch):
    monkeypatch.setenv("VOUCH_VAULT", "none")
    km = KeyManager()
    pair = generate_identity()
    with pytest.raises(vault.NoVaultError, match="--no-passphrase"):
        km.save_identity(pair)
    assert km.list_identities() == []
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASSPHRASE)
    assert km.save_identity(pair) == "encrypted"
    assert km.is_locked(pair.did)
    assert km.save_identity(pair, plain=True) == "plaintext"
    assert _data(km, pair.did)["encrypted"] is False


def test_init_uses_the_vault_and_writes_no_key_file(capsys):
    assert cli.main(["init", "--yes"]) == 0
    out = capsys.readouterr().out
    assert "Its lock is kept in the Secret Service" in out
    # The file alone is no backup, and the output says how to export it.
    assert "It has no backup" in out and "vouch keys convert --from-keystore" in out
    assert "PLAIN TEXT" not in out
    km = KeyManager()
    (only,) = km.list_identities()
    keyfiles = os.path.join(os.path.dirname(km.key_dir), "keyfiles")
    assert not os.path.exists(keyfiles)
    assert vouch.AgentIdentity.load().did == only["did"]


def test_init_with_no_vault_refuses_unless_told(monkeypatch, capsys):
    monkeypatch.setenv("VOUCH_VAULT", "none")
    assert cli.main(["init", "--yes"]) == 1
    err = capsys.readouterr().err
    assert "no OS vault" in err and "--no-passphrase" in err
    assert KeyManager().list_identities() == []
    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    assert "PLAIN TEXT" in capsys.readouterr().out
    (only,) = KeyManager().list_identities()
    assert only["encrypted"] is False


def test_init_says_what_the_vault_answered(monkeypatch, capsys):
    from vouch.keys import vault

    def refuse(did):
        raise vault.NoVaultError("not saved", "the macOS Keychain: the Keychain said no (locked)")

    monkeypatch.setattr(vault, "put", refuse)
    monkeypatch.delenv("VOUCH_KEY_PASSPHRASE", raising=False)
    assert cli.main(["init", "--yes"]) == 1
    err = capsys.readouterr().err
    assert "no OS vault for the key's lock that it can use (the macOS Keychain: " in err
    assert "What to do:" in err


def test_init_says_the_vaults_answer_before_it_asks_for_a_passphrase(monkeypatch, capsys):
    from vouch.keys import vault

    def refuse(did):
        raise vault.NoVaultError("not saved", "the Keychain said no (locked)")

    monkeypatch.setattr(vault, "put", refuse)
    monkeypatch.delenv("VOUCH_KEY_PASSPHRASE", raising=False)
    monkeypatch.setattr(cli, "_asks_for_passphrase", lambda args: True)
    monkeypatch.setattr(cli, "ask_new_passphrase", lambda did, out: (False, None))
    cli.main(["init"])
    said = capsys.readouterr()
    assert "that it can use (the Keychain said no (locked))" in said.out + said.err
    assert KeyManager().list_identities() == []


def test_the_core_gives_the_reason_on_its_own(monkeypatch):
    from vouch.keys import vault

    monkeypatch.setenv("VOUCH_VAULT", "none")
    with pytest.raises(vault.NoVaultError) as e:
        vault.put("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK")
    assert e.value.reason == "VOUCH_VAULT is none"


def test_a_vault_that_refuses_is_said_plainly():
    km = KeyManager()
    pair = generate_identity()
    km.save_identity(pair)
    open(os.path.join(_tools(), "refuse"), "w").close()
    with pytest.raises(IdentityVaultError, match="locked collection"):
        km.load_identity(pair.did)
    with pytest.raises(IdentityError, match="Secret Service"):
        vouch.AgentIdentity.load()


def test_a_vault_named_that_refuses_is_not_passed_over(monkeypatch):
    open(os.path.join(_tools(), "refuse"), "w").close()
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASSPHRASE)
    with pytest.raises(vault.VaultError, match="VOUCH_VAULT is secret-service"):
        KeyManager().save_identity(generate_identity())


def test_a_wrong_lock_opens_nothing():
    km = KeyManager()
    pair = generate_identity(post_quantum=True)
    km.save_identity(pair)
    (item,) = _kept()
    with open(os.path.join(_tools(), "store", item), "w") as f:
        f.write("ab" * 32)
    with pytest.raises(IdentityDamagedError, match="does not open it"):
        km.load_identity(pair.did)


@pytest.mark.parametrize(
    "change",
    ["main key", "post-quantum key", "item", "vault", "params", "clear key"],
)
def test_a_changed_file_is_refused(change):
    km = KeyManager()
    pair = generate_identity(post_quantum=True)
    km.save_identity(pair)
    data = _data(km, pair.did)
    if change == "main key":
        data["cipher"]["ciphertext"] = _flip(data["cipher"]["ciphertext"])
    elif change == "post-quantum key":
        data["keys"][0]["cipher"]["ciphertext"] = _flip(data["keys"][0]["cipher"]["ciphertext"])
    elif change == "item":
        data["kdf"]["params"]["item"] = "0" * 32
    elif change == "vault":
        data["kdf"]["params"]["vault"] = "safe"
    elif change == "params":
        data["kdf"]["params"] = "keychain"
    else:
        data["keys"][0]["private_key"] = "AAAA"
    _put(km, pair.did, data)
    with pytest.raises(IdentityError):
        km.load_identity(pair.did)


def test_the_lock_of_one_identity_does_not_open_another():
    km = KeyManager()
    one, two = generate_identity(), generate_identity()
    km.save_identity(one)
    km.save_identity(two)
    data = _data(km, two.did)
    data["kdf"] = _data(km, one.did)["kdf"]
    _put(km, two.did, data)
    with pytest.raises(IdentityDamagedError, match="does not open it"):
        km.load_identity(two.did)


@pytest.mark.skipif(os.name != "posix", reason="POSIX owners")
def test_a_file_of_another_user_is_refused(monkeypatch):
    km = KeyManager()
    pair = generate_identity()
    km.save_identity(pair)
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    with pytest.raises(IdentityExposedError, match="another user"):
        km.load_identity(pair.did)


def test_files_saved_before_still_open(monkeypatch):
    km = KeyManager()
    plain, locked = generate_identity(), generate_identity()
    km.save_identity(plain, plain=True)
    km.save_identity(locked, PASSPHRASE)
    assert km.load_identity(plain.did).did == plain.did
    assert km.load_identity(locked.did, PASSPHRASE).did == locked.did
    assert km.is_locked(locked.did) and not km.is_locked(plain.did)
    # A copy opened by its path, as `vouch keys convert` reads one.
    assert load_identity_file(km._get_filename(plain.did)).did == plain.did


def test_saving_again_makes_a_new_lock_and_deleting_takes_it_out():
    """As in the Rust core: a new lock, and the old one taken out."""
    from vouch.keys.store import EncryptedFileKeyStore

    km = KeyManager()
    pair = generate_identity()
    km.save_identity(pair)
    before = _kept()
    km.ensure_post_quantum_key(pair.did)
    assert len(_kept()) == 1 and _kept() != before
    assert km.load_identity(pair.did).mldsa_keypair() is not None
    # A passphrase save drops the vault lock it no longer uses.
    km.save_identity(pair, PASSPHRASE)
    assert _kept() == []
    km.save_identity(pair)
    assert len(_kept()) == 1
    EncryptedFileKeyStore().delete(pair.did)
    assert _kept() == []


def test_the_core_and_python_open_each_others_files():
    """The Rust core every other SDK uses reads what Python writes, and the
    other way round."""
    from vouch import _core

    km = KeyManager()
    pair = generate_identity(post_quantum=True)
    km.save_identity(pair)
    answer = json.loads(
        _core.call_secret("identity_store", json.dumps({"fn": "load", "did": pair.did}))
    )
    assert answer["keys"]["did"] == pair.did, answer
    assert "mldsaSecretKey" in answer["keys"]
    # The core saves one; Python opens it.
    keys = answer["keys"]
    os.remove(km._get_filename(pair.did))
    saved = json.loads(
        _core.call_secret("identity_store", json.dumps({"fn": "save", "keys": keys}))
    )
    assert "locked by" in saved["location"], saved
    again = km.load_identity(pair.did)
    assert again.private_key_jwk.split('"d":"')[1][:43] == json.loads(pair.private_key_jwk)[
        "d"
    ].rstrip("=")


def test_the_os_keyring_store_is_gone():
    from vouch.keys import store

    assert not hasattr(store, "KeyringKeyStore")
    with pytest.raises(IdentityError, match="was removed:"):
        os.environ["VOUCH_KEY"] = "keyring:did:web:a.example"
        try:
            vouch.AgentIdentity.load()
        finally:
            del os.environ["VOUCH_KEY"]


def test_a_new_agent_identity_is_kept_with_the_vault():
    agent = vouch.AgentIdentity()
    assert KeyManager().load_identity(agent.did).did == agent.did


def test_every_sdk_saves_in_one_order(monkeypatch):
    """VOUCH_KEY_PASSPHRASE locks a new identity only when there is no vault,
    as in the Rust core, Go, TypeScript and the rest. A file saved before
    with a passphrase still opens with it."""
    from vouch.keys.store import open_keystore

    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", PASSPHRASE)
    store = open_keystore()
    pair = generate_identity()
    assert store.save(pair).endswith("(locked by the Secret Service (your desktop keyring))")
    agent = vouch.AgentIdentity()
    assert vault.is_vault_locked(_data(KeyManager(), agent.did))
    km = KeyManager()
    older = generate_identity()
    km.save_identity(older, PASSPHRASE)
    assert open_keystore().load(older.did).did == older.did
    # With no vault, the passphrase locks it.
    monkeypatch.setenv("VOUCH_VAULT", "none")
    third = generate_identity()
    assert open_keystore().save(third).endswith("(encrypted)")


def test_a_planted_file_does_not_make_a_save_forget_another_lock():
    km = KeyManager()
    one, two = generate_identity(), generate_identity()
    km.save_identity(one)
    shutil.copy(km._get_filename(one.did), km._get_filename(two.did))
    km.save_identity(two)
    assert len(_kept()) == 2
    assert km.load_identity(one.did).did == one.did


def test_a_vault_locked_identity_exports_to_a_key_file(tmp_path, capsys):
    """The backup the `vouch init` output points to."""
    km = KeyManager()
    pair = generate_identity()
    km.save_identity(pair)
    out = tmp_path / "key.json"
    assert cli.main(["keys", "convert", "--from-keystore", pair.did, "--out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert data["id"] == pair.did and data["verificationMethod"]
