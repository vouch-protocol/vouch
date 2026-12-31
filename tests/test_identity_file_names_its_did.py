"""A saved identity is used only under the DID its file names. Every reader
asks for one DID, and a file that names another one is refused."""

import json
import os
import shutil

import pytest

from vouch import AgentIdentity, autosign, generate_identity
from vouch.keys import (
    IdentityDamagedError,
    IdentityError,
    IdentityLockedError,
    KeyManager,
    WrongPasswordError,
)
from vouch.keys.store import EncryptedFileKeyStore, MemoryKeyStore
from vouch.servers import common

MINE = "did:web:mine.example"
OTHER = "did:web:other.example"
WORDS = "names a different identity"


@pytest.fixture
def km(tmp_path):
    return KeyManager(str(tmp_path / "keys"))


def swapped(km, password=None, wanted=MINE, held=OTHER):
    """Save ``held``, then put its file where the one of ``wanted`` goes."""
    keys = generate_identity(held[len("did:web:") :], post_quantum=True)
    km.save_identity(keys, password)
    if km._get_filename(wanted) != km._get_filename(held):
        shutil.copy2(km._get_filename(held), km._get_filename(wanted))
    return keys


READERS = {
    "load_identity": lambda km, pw: km.load_identity(MINE, pw),
    "ensure_post_quantum_key": lambda km, pw: km.ensure_post_quantum_key(MINE, pw),
    "ensure_slhdsa128_key": lambda km, pw: km.ensure_slhdsa128_key(MINE, pw),
    "post_quantum_public_key": lambda km, pw: km.post_quantum_public_key(MINE, pw),
    "slhdsa128_public_key": lambda km, pw: km.slhdsa128_public_key(MINE, pw),
    "file store": lambda km, pw: EncryptedFileKeyStore(km.key_dir, pw).load(MINE),
    "AgentIdentity.from_store": lambda km, pw: AgentIdentity.from_store(
        MINE, EncryptedFileKeyStore(km.key_dir, pw)
    ),
}


@pytest.mark.parametrize("reader", sorted(READERS))
@pytest.mark.parametrize("password", [None, "correct horse"])
def test_a_file_that_names_another_did_is_refused(km, reader, password):
    swapped(km, password)
    before = open(km._get_filename(MINE), "rb").read()
    with pytest.raises(IdentityError, match=WORDS) as refused:
        READERS[reader](km, password)
    assert MINE in str(refused.value)
    assert open(km._get_filename(MINE), "rb").read() == before
    # The identity itself still opens under its own name.
    assert km.load_identity(OTHER, password).did == OTHER


def test_it_is_refused_before_a_passphrase_is_asked_for_or_tried(km):
    swapped(km, "correct horse")
    for password in (None, "wrong"):
        with pytest.raises(IdentityError, match=WORDS) as refused:
            km.load_identity(MINE, password)
        assert not isinstance(refused.value, (IdentityLockedError, WrongPasswordError))
    assert km.is_locked(OTHER) is True and km.is_locked(MINE) is False


def test_two_dids_that_share_a_file_name_are_kept_apart(km):
    """did:web:a-b.example and did:web:a:b.example go by the same file name."""
    held, wanted = "did:web:a-b.example", "did:web:a:b.example"
    assert km._get_filename(held) == km._get_filename(wanted)
    swapped(km, wanted=wanted, held=held)
    with pytest.raises(IdentityError, match=WORDS):
        km.load_identity(wanted)
    assert km.get_public_key(wanted) is None
    assert km.load_identity(held).did == held


@pytest.mark.parametrize(
    "name",
    [
        "did:web:Mine.example",
        "did:web:mine.example ",
        "did:web:m\u0131ne.example",
        "",
        5,
        None,
        ["x"],
    ],
)
def test_the_did_has_to_be_the_same_text(km, name):
    km.save_identity(generate_identity("mine.example"))
    path = km._get_filename(MINE)
    data = json.load(open(path))
    data["id"] = name
    json.dump(data, open(path, "w"))
    with pytest.raises(IdentityError, match=WORDS):
        km.load_identity(MINE)


def test_a_file_that_names_no_did_is_damaged_as_before(km):
    km.save_identity(generate_identity("mine.example"))
    path = km._get_filename(MINE)
    data = json.load(open(path))
    del data["id"]
    json.dump(data, open(path, "w"))
    with pytest.raises(IdentityDamagedError, match="it has no 'id' field"):
        km.load_identity(MINE)


def test_an_agent_takes_no_other_identity_from_any_store():
    class Mixed(MemoryKeyStore):
        def load(self, did):
            return super().load(OTHER)

    store = Mixed()
    store.save(generate_identity("other.example"))
    with pytest.raises(ValueError, match=WORDS):
        AgentIdentity.from_store(MINE, store)
    assert AgentIdentity.from_store(OTHER, store).did == OTHER


@pytest.fixture
def keystore(monkeypatch, tmp_path):
    """The keystore the signing helpers look in, in a folder of its own."""
    folder = str(tmp_path / "keys")
    real = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=folder: real(self, key_dir))
    autosign.reset_default_signer()
    yield KeyManager()
    autosign.reset_default_signer()


def test_nothing_is_signed_with_an_identity_nobody_asked_for(keystore, monkeypatch):
    swapped(keystore)
    os.remove(keystore._get_filename(OTHER))
    for named in (MINE, OTHER):
        monkeypatch.setenv("VOUCH_DID", named)
        autosign.reset_default_signer()
        assert autosign.resolve_signer() is None
    with pytest.raises(common.SetupError, match=WORDS):
        common.resolve_identity(did=MINE, key_path=None, dev=False, ask_passphrase=None)


def test_a_server_refuses_a_file_that_changes_while_it_starts(keystore, monkeypatch):
    """A server reads the file twice when it starts. A file that names another
    DID at the second reading is a setup error too, in the same words."""
    keystore.save_identity(generate_identity("mine.example"))
    as_it_was = keystore._read_file(MINE)
    swapped(keystore)
    real, readings = KeyManager._read_file, []

    def read(self, did):
        readings.append(did)
        return as_it_was if len(readings) == 1 else real(self, did)

    monkeypatch.setattr(KeyManager, "_read_file", read)
    with pytest.raises(common.SetupError, match=WORDS) as refused:
        common.resolve_identity(did=MINE, key_path=None, dev=False, ask_passphrase=None)
    assert MINE in str(refused.value) and readings == [MINE, MINE]


def test_the_attribution_signer_is_the_one_git_names(keystore, monkeypatch):
    from vouch.profiles.media import attribution_cli

    swapped(keystore)

    class Said:
        stdout = MINE + "\n"

    monkeypatch.setattr(attribution_cli.subprocess, "run", lambda *a, **k: Said())
    with pytest.raises(IdentityError, match=WORDS):
        attribution_cli._load_human_signer()
