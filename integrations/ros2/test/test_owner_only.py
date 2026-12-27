# Copyright 2026 Vouch Protocol Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
The replay store file and its lock can be changed by their owner only.

The first tests read hand-made Windows access lists, so they run everywhere.
The rest make real files and run on Windows only.
"""

import os
import struct
import subprocess

import pytest
from vouch.replay import NonceStoreError
from vouch_ros2 import _winacl, replaystore
from vouch_ros2.replaystore import FileReplayStore

USER = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
OTHER = 'S-1-5-21-1111111111-2222222222-3333333333-1002'
EVERYONE = 'S-1-1-0'
TRUSTED = (USER, _winacl.SYSTEM, _winacl.ADMINISTRATORS)
READ_ONLY = 0x001200A9  # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
ALLOWED, DENIED = 0, 1
INHERIT_ONLY = 0x08


def _sid(text):
    parts = [int(part) for part in text.split('-')[1:]]
    revision, authority, rest = parts[0], parts[1], parts[2:]
    return (
        bytes([revision, len(rest)])
        + authority.to_bytes(6, 'big')
        + struct.pack('<%dI' % len(rest), *rest)
    )


def _ace(kind, rights, sid, flags=0):
    body = struct.pack('<I', rights) + _sid(sid)
    return struct.pack('<BBH', kind, flags, 4 + len(body)) + body


def _acl(*aces):
    body = b''.join(aces)
    return struct.pack('<BBHHH', 2, 0, 8 + len(body), len(aces), 0) + body


def test_a_sid_reads_back_as_written():
    for text in (USER, EVERYONE, _winacl.SYSTEM, _winacl.ADMINISTRATORS):
        assert _winacl.sid_string(_sid(text)) == text
    with pytest.raises(ValueError):
        _winacl.sid_string(_sid(USER)[:-1])


def test_an_access_list_for_the_owner_alone_passes():
    acl = _acl(_ace(ALLOWED, _winacl.ALL_ACCESS, USER))
    assert _winacl.judge(USER, acl, TRUSTED) is None
    assert _winacl.acl_entries(acl) == [(ALLOWED, 0, _winacl.ALL_ACCESS, USER)]


def test_system_administrators_and_owner_rights_may_write():
    acl = _acl(
        _ace(ALLOWED, _winacl.ALL_ACCESS, USER),
        _ace(ALLOWED, _winacl.ALL_ACCESS, _winacl.SYSTEM),
        _ace(ALLOWED, _winacl.ALL_ACCESS, _winacl.ADMINISTRATORS),
        _ace(ALLOWED, _winacl.ALL_ACCESS, _winacl.OWNER_RIGHTS),
    )
    assert _winacl.judge(_winacl.ADMINISTRATORS, acl, TRUSTED) is None


def test_others_may_read_but_not_write():
    acl = _acl(_ace(ALLOWED, _winacl.ALL_ACCESS, USER), _ace(ALLOWED, READ_ONLY, EVERYONE))
    assert _winacl.judge(USER, acl, TRUSTED) is None
    for right in (0x2, 0x4, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000):
        acl = _acl(
            _ace(ALLOWED, _winacl.ALL_ACCESS, USER), _ace(ALLOWED, READ_ONLY | right, OTHER)
        )
        reason = _winacl.judge(USER, acl, TRUSTED)
        assert reason is not None and OTHER in reason, hex(right)


def test_entries_that_do_not_grant_are_left_out():
    acl = _acl(
        _ace(DENIED, _winacl.ALL_ACCESS, EVERYONE),
        _ace(ALLOWED, _winacl.ALL_ACCESS, EVERYONE, flags=INHERIT_ONLY),
        _ace(ALLOWED, _winacl.ALL_ACCESS, USER),
    )
    assert _winacl.judge(USER, acl, TRUSTED) is None


def test_a_file_that_is_not_plainly_owner_only_is_refused():
    owner_only = _acl(_ace(ALLOWED, _winacl.ALL_ACCESS, USER))
    assert 'owned by ' + OTHER in _winacl.judge(OTHER, owner_only, TRUSTED)
    assert 'no access list' in _winacl.judge(USER, None, TRUSTED)
    assert 'cannot be read' in _winacl.judge(USER, owner_only[:-2], TRUSTED)
    assert 'cannot be read' in _winacl.judge(USER, b'\x02\x00', TRUSTED)
    # An object entry (type 5) grants rights this check does not read.
    unread = bytearray(_acl(_ace(ALLOWED, _winacl.ALL_ACCESS, USER)))
    unread[8] = 5
    assert 'does not read' in _winacl.judge(USER, bytes(unread), TRUSTED)


windows = pytest.mark.skipif(os.name != 'nt', reason='Windows access lists')


def _only_this_user(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        return _winacl.entries(fd) == [(ALLOWED, 0, _winacl.ALL_ACCESS, _winacl.current_user())]
    finally:
        os.close(fd)


def _let_everyone_change(path):
    subprocess.run(['icacls', path, '/grant', f'*{EVERYONE}:(M)'], check=True, timeout=60)


@windows
def test_the_store_and_its_lock_are_for_this_user_alone(tmp_path, monkeypatch):
    monkeypatch.setattr(replaystore, 'COMPACT_AFTER_DEAD_LINES', 1)
    path = str(tmp_path / 'replay.jsonl')
    now = [1_000_000.0]
    store = FileReplayStore(path, clock=lambda: now[0])
    try:
        assert _only_this_user(path) and _only_this_user(path + '.lock')
        assert store.check_and_mark_sync('a', now[0] + 1)
        now[0] += 1_000
        assert store.check_and_mark_sync('b', now[0] + 60)
        assert store.check_and_mark_sync('c', now[0] + 60)  # the file is rewritten
        assert _only_this_user(path)
    finally:
        store.close()
    FileReplayStore(path).close()


@windows
def test_a_store_or_lock_others_can_change_is_refused(tmp_path):
    for victim in ('replay.jsonl', 'replay.jsonl.lock'):
        folder = tmp_path / victim.replace('.', '-')
        folder.mkdir()
        path = str(folder / 'replay.jsonl')
        FileReplayStore(path).close()
        _let_everyone_change(str(folder / victim))
        with pytest.raises(NonceStoreError, match='writable by their owner only'):
            FileReplayStore(path)


@windows
def test_a_store_that_cannot_be_made_owner_only_does_not_start(tmp_path, monkeypatch):
    monkeypatch.setattr(_winacl, 'problem', lambda fd: 'a test says so')
    path = str(tmp_path / 'replay.jsonl')
    with pytest.raises(NonceStoreError, match='owner-only: a test says so'):
        FileReplayStore(path)
    assert os.listdir(str(tmp_path)) == []
