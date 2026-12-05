"""A private key file other users can change is refused; one they can read
is used with a warning (POSIX only)."""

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
    keyfile._warned_readable.clear()
    return path


def test_a_private_key_file_loads_quietly(key_path, capsys):
    load_private_key(parse_key_spec(key_path))
    keyfile.load(key_path)
    assert capsys.readouterr().err == ""


def test_a_readable_key_file_warns_once(key_path, capsys):
    os.chmod(key_path, 0o644)
    load_private_key(parse_key_spec(key_path))
    load_private_key(parse_key_spec(key_path))
    err = capsys.readouterr().err
    assert err.count(keyfile.KEY_FILE_READABLE) == 1
    assert key_path not in err


def test_a_world_writable_key_file_is_refused(key_path):
    os.chmod(key_path, 0o666)
    with pytest.raises(KeySourceError, match="changed by other users"):
        load_private_key(parse_key_spec(key_path))
    with pytest.raises(keyfile.KeyFileError, match="changed by other users"):
        keyfile.load(key_path)


def test_a_link_is_followed_to_the_real_file(key_path, tmp_path, capsys):
    os.chmod(key_path, 0o440)
    link = tmp_path / "link.json"
    os.symlink(key_path, link)
    load_private_key(parse_key_spec(str(link)))
    assert keyfile.KEY_FILE_READABLE in capsys.readouterr().err
