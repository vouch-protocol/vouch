"""A private key file other users can change or read is refused, with the
chmod 600 fix in the message (POSIX only)."""

from __future__ import annotations

import os

import pytest

from vouch.keys import generate_identity, keyfile
from vouch.keys.source import KeySourceError, load_private_key, parse_key_spec

pytestmark = pytest.mark.skipif(os.name != "posix", reason="mode bits are POSIX")


@pytest.fixture
def key_path(tmp_path):
    path = str(tmp_path / "agent.key.json")
    keyfile.save(path, keyfile.from_key_pair(generate_identity()))
    return path


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_a_private_key_file_loads_quietly(key_path, capsys, mode):
    os.chmod(key_path, mode)
    load_private_key(parse_key_spec(key_path))
    keyfile.load(key_path)
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o440, 0o444])
def test_a_key_file_other_users_can_read_is_refused(key_path, mode):
    os.chmod(key_path, mode)
    with pytest.raises(KeySourceError, match="read by other users") as raised:
        load_private_key(parse_key_spec(key_path))
    assert "chmod 600" in str(raised.value)
    assert key_path not in str(raised.value)
    with pytest.raises(keyfile.KeyFileError, match="chmod 600"):
        keyfile.load(key_path)


def _file_of(uid, mode):
    return os.stat_result((0o100000 | mode, 1, 1, 1, uid, 65532, 2, 0, 0, 0))


def test_a_key_file_from_root_is_for_its_group_only(monkeypatch):
    """Root may hand a program its key, as Kubernetes does with a Secret."""
    monkeypatch.setattr(os, "geteuid", lambda: 65532)
    for mode in (0o440, 0o400, 0o640):
        keyfile.check_private_stat(_file_of(0, mode))
    for mode in (0o644, 0o444, 0o660, 0o441):
        with pytest.raises(keyfile.KeyFileError, match="fsGroup on the pod"):
            keyfile.check_private_stat(_file_of(0, mode))
    with pytest.raises(keyfile.KeyFileError, match="belongs to another user"):
        keyfile.check_private_stat(_file_of(1234, 0o440))
    with pytest.raises(keyfile.KeyFileError, match="chmod 600"):
        keyfile.check_private_stat(_file_of(65532, 0o440))
    # Many containers run as root and get the same Secret.
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    keyfile.check_private_stat(_file_of(0, 0o440))
    with pytest.raises(keyfile.KeyFileError, match="belongs to root"):
        keyfile.check_private_stat(_file_of(0, 0o444))
    with pytest.raises(keyfile.KeyFileError, match="belongs to another user"):
        keyfile.check_private_stat(_file_of(1234, 0o600))


def test_a_world_writable_key_file_is_refused(key_path):
    os.chmod(key_path, 0o666)
    with pytest.raises(KeySourceError, match="changed by other users"):
        load_private_key(parse_key_spec(key_path))
    with pytest.raises(keyfile.KeyFileError, match="changed by other users"):
        keyfile.load(key_path)


def test_a_link_is_followed_to_the_real_file(key_path, tmp_path):
    link = tmp_path / "link.json"
    os.symlink(key_path, link)
    os.chmod(key_path, 0o400)
    load_private_key(parse_key_spec(str(link)))
    os.chmod(key_path, 0o440)
    with pytest.raises(KeySourceError, match="read by other users"):
        load_private_key(parse_key_spec(str(link)))


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    from vouch.keys import KeyManager

    monkeypatch.setenv("HOME", str(tmp_path))
    km = KeyManager(key_dir=str(tmp_path / "keys"))
    identity = generate_identity()
    km.save_identity(identity)
    return km, identity


def test_a_keystore_identity_saved_by_the_tools_loads(keystore):
    km, identity = keystore
    assert km.load_identity(identity.did).did == identity.did


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o666])
def test_a_keystore_identity_other_users_can_reach_is_refused(keystore, mode):
    from vouch.keys import IdentityExposedError, load_identity_file

    km, identity = keystore
    path = km._get_filename(identity.did)
    os.chmod(path, mode)
    with pytest.raises(IdentityExposedError, match="other users"):
        km.load_identity(identity.did)
    with pytest.raises(IdentityExposedError, match="other users"):
        load_identity_file(path)


def test_a_key_file_owned_by_another_user_is_refused(key_path, monkeypatch):
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    with pytest.raises(KeySourceError, match="belongs to another user"):
        load_private_key(parse_key_spec(key_path))
    with pytest.raises(keyfile.KeyFileError, match="belongs to another user"):
        keyfile.load(key_path)


def test_a_link_to_somebody_elses_link_is_refused(key_path, tmp_path, monkeypatch):
    second, first = tmp_path / "second", tmp_path / "first"
    second.symlink_to(os.path.relpath(key_path, tmp_path))
    first.symlink_to("second")
    keyfile.load(str(first))
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.path.basename(os.fspath(path)) != "second":
            return st
        return os.stat_result(st[:4] + (os.geteuid() + 1,) + st[5:10])

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(keyfile.KeyFileError, match="link that belongs to another user"):
        keyfile.load(str(first))


def test_a_link_owned_by_another_user_is_refused(key_path, tmp_path, monkeypatch):
    link = tmp_path / "link.json"
    os.symlink(key_path, link)
    real_lstat = os.lstat

    class _Stat:
        def __init__(self, st):
            self._st = st

        def __getattr__(self, name):
            return getattr(self._st, name)

        @property
        def st_uid(self):
            return os.geteuid() + 1

    def lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        return _Stat(st) if os.fspath(path) == str(link) else st

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(KeySourceError, match="link that belongs to another user"):
        load_private_key(parse_key_spec(str(link)))
    with pytest.raises(keyfile.KeyFileError, match="link that belongs to another user"):
        keyfile.load(str(link))
    # The file itself, named directly, still loads.
    load_private_key(parse_key_spec(key_path))


def test_a_fifo_in_place_of_a_key_file_is_refused_without_waiting(tmp_path):
    import threading

    fifo = str(tmp_path / "agent.key.json")
    os.mkfifo(fifo, 0o600)
    errors = []

    def load():
        try:
            load_private_key(parse_key_spec(fifo))
        except KeySourceError as e:
            errors.append(e)

    worker = threading.Thread(target=load, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "opening a FIFO blocked"
    assert errors


def test_the_saved_sidecar_token_is_read_only_when_private(tmp_path, monkeypatch):
    from vouch.servers.sidecar.client import SidecarClient

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("VOUCH_SIDECAR_TOKEN", raising=False)
    token = tmp_path / ".vouch" / "sidecar-token"
    token.parent.mkdir()
    token.write_text("secret-token\n")
    token.chmod(0o600)
    assert SidecarClient().token == "secret-token"
    token.chmod(0o644)
    with pytest.raises(keyfile.KeyFileError, match="read by other users"):
        SidecarClient()
