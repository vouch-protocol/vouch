"""A private key file other users can change or read is refused, with the
chmod 600 fix in the message (POSIX only)."""

from __future__ import annotations

import os

import pytest

from vouch.keys import (
    IdentityError,
    IdentityExposedError,
    KeyManager,
    generate_identity,
    keyfile,
)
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


def test_a_slash_after_a_link_does_not_hide_whose_it_is(key_path, tmp_path, monkeypatch):
    link = tmp_path / "link.json"
    link.symlink_to(key_path)
    keyfile.load(f"{link}/")
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.fspath(path) != str(link):
            return st
        return os.stat_result(st[:4] + (os.geteuid() + 1,) + st[5:10])

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(keyfile.KeyFileError, match="link that belongs to another user"):
        keyfile.load(f"{link}/")


def test_a_saved_identity_is_named_with_the_command_that_fixes_it(tmp_path):
    folder = tmp_path / "my keys"
    store = KeyManager(str(folder))
    keys = generate_identity("agent.example")
    store.save_identity(keys)
    (path,) = folder.glob("*.json")
    path.chmod(0o640)
    with pytest.raises(IdentityExposedError) as refused:
        store.load_identity(keys.did)
    assert str(refused.value) == (
        f"the identity file {path} can be read by other users, so it is not used; "
        f"run chmod 600 '{path}'"
    )
    path.chmod(0o600)
    assert store.load_identity(keys.did).did == keys.did


def test_a_link_among_the_saved_identities_is_named(tmp_path, monkeypatch):
    from vouch.servers import common as server_common

    outside = KeyManager(str(tmp_path / "outside"))
    keys = generate_identity("agent.example")
    outside.save_identity(keys)
    (file,) = (tmp_path / "outside").glob("*.json")
    store = KeyManager(str(tmp_path / "keys"))
    link = tmp_path / "keys" / file.name
    link.symlink_to(file)
    said = f"the identity file {link} is a link, and links are not followed there. "
    said += "Put the file itself in its place"
    assert store.file_problem() == said
    assert store.file_problem(keys.did) == store.file_problem()
    monkeypatch.setattr(server_common, "KeyManager", lambda: store)
    for environ in ({}, {server_common.DID_ENV: keys.did}):
        with pytest.raises(server_common.SetupError) as refused:
            server_common.resolve_identity(environ=environ)
        assert (
            str(refused.value)
            == said
            + ", or convert it with `vouch keys convert <file> --out <key file>` and set VOUCH_KEY to the new file, which has no passphrase"
        )
    # That advice works: the file it leads to, converted, is a key file.
    from vouch.keys.source import KeySourceError, load_private_key, parse_key_spec

    with pytest.raises(KeySourceError, match="convert it once with `vouch keys convert"):
        load_private_key(parse_key_spec(str(file)))
    for use in (store.load_identity, store._get_filename):
        with pytest.raises(IdentityError) as refused:
            use(keys.did)
        assert str(refused.value) == said
    assert store.get_public_key(keys.did) is None
    # Beside an identity that can be used it changes nothing, and a problem
    # with a real file is named before it.
    other = generate_identity("other.example")
    store.save_identity(other)
    assert store.damaged() is None and store.load_identity(other.did).did == other.did
    (tmp_path / "keys" / "cut.json").write_text("{")
    assert "cut.json cannot be read" in store.file_problem()
    (tmp_path / "keys" / "cut.json").unlink()
    link.unlink()
    file.rename(link)  # what the message says to do
    assert store.file_problem() is None and store.load_identity(keys.did).did == keys.did
    link.unlink()
    link.symlink_to(file)  # it leads nowhere: a disk that is not there, say
    nowhere = f"the identity file {link} is a link that leads to no file that can be opened. "
    nowhere += "Put the file itself in its place, or remove the link"
    assert store.file_problem() == store.file_problem(keys.did) == nowhere


def test_a_link_that_hides_no_identity_stops_nothing(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from vouch import cli

    folder, real = tmp_path / "keys", KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=None: real(self, str(folder)))
    monkeypatch.delenv("VOUCH_DID", raising=False)
    store = KeyManager()
    (tmp_path / "notes.txt").write_text("host-1")
    (tmp_path / "settings.json").write_text('{"theme": "dark"}')
    (folder / "notes.json").symlink_to(tmp_path / "notes.txt")
    (folder / "settings.json").symlink_to(tmp_path / "settings.json")
    (folder / "folder.json").symlink_to(tmp_path)
    assert store.file_problem() is None
    assert cli.cmd_init(SimpleNamespace(domain=None, env=False, yes=True, did=None)) in (0, None)
    assert len(store.list_identities()) == 1, capsys.readouterr()
    keys = generate_identity("agent.example")
    store.save_identity(keys)
    saved = folder / "did-web-agent.example.json"
    (folder / "current.json").symlink_to(saved.name)  # the file it leads to counts itself
    assert store.file_problem() is None
    # Under the name of the identity that is looked for, any link is named.
    os.rename(saved, folder / "moved.json")
    saved.symlink_to("moved.json")
    assert "is a link" in store.file_problem(keys.did)
    with pytest.raises(IdentityError, match="is a link"):
        store.load_identity(keys.did)
    # Taking it away takes only the link.
    from vouch.keys.store import EncryptedFileKeyStore

    EncryptedFileKeyStore(str(folder)).delete(keys.did)
    assert not os.path.lexists(saved) and (folder / "moved.json").exists()


@pytest.mark.parametrize(
    "text, named",
    [
        ("host-1", False),
        ("", True),  # an identity that was emptied, say
        ("\xef\xbb\xbf", True),
        ("\xff\xfe{\x00", True),  # UTF-16
        ('\xef\xbb\xbf{"private_key": 1}', True),
        ('{"loss": NaN}', True),  # not JSON the identity reader reads
        ('\x0c{"theme": "dark"}', False),
        ('{"b": {"private_key": 1}, "a": [' + "0," * 150_000 + "0]}", True),
        ('{"theme": "dark"}', False),
        ('{"id": "did:web:a.example", "verificationMethod": []}', False),  # a DID document
        ('{"id": 5, "did": "did:web:x"}', False),
        ('{"id": "did:web:a.example", "public_key": "{}", "private_key": "{}"}', True),
        ('{"id": "did:web:a.example", "encrypted": true, "cipher": {}}', True),
        ('{"verificationMethod": [{"secretKeyMultibase": "z3u2"}]}', True),  # a key file
        ('{"kty": "OKP", "d": "x"}', True),
        ('{"id": "did:web:a.example", "private_k', True),  # an identity cut short
        ('{"a": "\xff"}', True),  # text that is not UTF-8
    ],
)
def test_a_link_counts_when_what_it_leads_to_may_be_an_identity(tmp_path, text, named):
    folder = tmp_path / "keys"
    folder.mkdir()
    target = tmp_path / "target"
    target.write_bytes(text.encode("latin-1"))
    (folder / "a.json").symlink_to(target)
    problem = KeyManager(str(folder)).file_problem()
    assert (problem is not None) == named, problem


def test_a_loop_of_links_among_the_identities_is_named(tmp_path):
    folder = tmp_path / "keys"
    folder.mkdir()
    (folder / "x.json").symlink_to("x.json")
    assert "x.json is a link" in KeyManager(str(folder)).file_problem()


def test_init_with_a_linked_identity_says_only_what_helps(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from vouch import cli

    KeyManager(str(tmp_path / "real")).save_identity(generate_identity("a.example"))
    folder, real = tmp_path / "keys", KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=None: real(self, str(folder)))
    monkeypatch.delenv("VOUCH_DID", raising=False)
    folder.mkdir()
    (folder / "did-web-a.example.json").symlink_to(tmp_path / "real" / "did-web-a.example.json")
    for domain in (None, "a.example"):
        code = cli.cmd_init(SimpleNamespace(domain=domain, env=False, yes=True, did=None))
        err = capsys.readouterr().err
        assert code == 1 and err.startswith("❌ Error: the identity file "), err
        assert (
            "is a link, and links are not followed there. Put the file itself in its place" in err
        )
        assert "VOUCH_KEY" not in err and "move that away" not in err and "generating" not in err
    assert len(list(folder.iterdir())) == 1
    # Every command that reads VOUCH_KEY also says how to sign with it as it is.
    monkeypatch.chdir(tmp_path)
    (tmp_path / "i.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    for command in (
        ["sign", "hello"],
        ["media", "sign", "i.png"],
        ["policy", "init", "--signer", "--action", "read", "--did", "did:web:a.example", "p.json"],
        ["policy", "init", "--signer", "--action", "read", "p2.json"],
    ):
        code = cli.main(command)
        err = capsys.readouterr().err
        assert code == 1 and "to the new file, which has no passphrase" in err, (command, err)
    # One that leads nowhere says how to go on.
    (tmp_path / "real" / "did-web-a.example.json").unlink()
    assert cli.cmd_init(SimpleNamespace(domain=None, env=False, yes=True, did=None)) == 1
    assert (
        "leads to no file that can be opened. Put the file itself in its place, or remove the link"
        in (capsys.readouterr().err)
    )


def test_a_key_is_opened_only_where_the_system_opens_it(key_path, tmp_path, monkeypatch):
    aside = tmp_path / "aside.json"
    aside.symlink_to(key_path)
    for path in (f"{key_path}/.", f"{aside}/.", f"{key_path}/../{os.path.basename(key_path)}"):
        with pytest.raises((KeySourceError, OSError)):
            load_private_key(parse_key_spec(path))
    # A link of one's own to somebody else's, with a slash behind it.
    first = tmp_path / "first.json"
    first.symlink_to(f"{aside}/")
    real_lstat = os.lstat

    def lstat(path, *args, **kwargs):
        st = real_lstat(path, *args, **kwargs)
        if os.fspath(path) != str(aside):
            return st
        return os.stat_result(st[:4] + (os.geteuid() + 1,) + st[5:10])

    monkeypatch.setattr(os, "lstat", lstat)
    with pytest.raises(keyfile.KeyFileError, match="link that belongs to another user"):
        keyfile.check_link_owner(str(first))


def test_the_media_token_follows_the_rules_of_a_key_file(tmp_path, monkeypatch):
    from vouch.servers.media.config import BridgeConfigError, load_or_create_token

    path = str(tmp_path / "media" / "token")
    token = load_or_create_token(path)
    assert os.stat(path).st_mode & 0o777 == 0o600 and load_or_create_token(path) == token
    # As Kubernetes mounts a Secret: a link to a link.
    second, first = tmp_path / "second", tmp_path / "first"
    second.symlink_to(path)
    first.symlink_to("second")
    assert load_or_create_token(str(first)) == token
    os.chmod(path, 0o640)
    with pytest.raises(BridgeConfigError, match=f"token file {first} can be read by other users"):
        load_or_create_token(str(first))
    with monkeypatch.context() as patched:
        patched.setattr(os, "fstat", lambda fd: _file_of(0, 0o440))
        assert load_or_create_token(path) == token
        patched.setattr(os, "fstat", lambda fd: _file_of(0, 0o644))
        with pytest.raises(BridgeConfigError, match="belongs to root"):
            load_or_create_token(path)
    os.unlink(path)
    with pytest.raises(BridgeConfigError, match="a link that leads nowhere"):
        load_or_create_token(str(first))
    os.mkfifo(path)  # refused at once, not waited for
    with pytest.raises(BridgeConfigError, match="is not a regular file"):
        load_or_create_token(path)
    os.unlink(path)
    with open(path, "w") as f:
        f.write("t" * (64 * 1024 + 1))
    os.chmod(path, 0o600)
    with pytest.raises(BridgeConfigError, match="too large for a token"):
        load_or_create_token(path)
    # The folder is a link to one that is not there.
    (tmp_path / "gone").symlink_to(tmp_path / "nowhere")
    with pytest.raises(BridgeConfigError, match="gone is not a folder"):
        load_or_create_token(str(tmp_path / "gone" / "token"))


def test_two_media_servers_that_start_at_once_have_one_token(tmp_path, monkeypatch):
    import threading
    import time

    from vouch.servers.media import config

    path = tmp_path / "token"
    path.touch(mode=0o600)  # the other one has made it, and not written it yet
    threading.Timer(0.1, path.write_text, ["theirs\n"]).start()
    assert config.load_or_create_token(str(path)) == "theirs"
    # One that stays empty is said in the end.
    path.write_text("")
    monkeypatch.setattr(config, "_TOKEN_SECONDS", 0.05)
    started = time.monotonic()
    with pytest.raises(config.BridgeConfigError, match="is empty"):
        config.load_or_create_token(str(path))
    assert time.monotonic() - started < 1


def test_the_saved_sidecar_token_is_read_only_when_private(tmp_path, monkeypatch, caplog):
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
    if os.geteuid() == 0:
        return  # root opens everything
    token.chmod(0)
    with caplog.at_level("WARNING"):  # a sidecar that needs a token says so itself
        assert SidecarClient().token is None
    assert "cannot be opened, so no token is sent: give it to your user" in caplog.text
    # A home folder that is no folder is never taken to be the current one.
    monkeypatch.chdir(tmp_path)
    token.chmod(0o600)
    for home in ("", ".", "rel"):
        (tmp_path / "rel").mkdir(exist_ok=True)
        monkeypatch.setenv("HOME", home)
        assert SidecarClient().token is None, home
    monkeypatch.setenv("HOME", str(tmp_path))
    # In a home folder that is somebody else's there is none of ours.
    token.parent.chmod(0)
    try:
        assert SidecarClient().token is None
    finally:
        token.parent.chmod(0o700)
