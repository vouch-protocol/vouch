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
