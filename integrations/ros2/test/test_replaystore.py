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
The replay store's lock and file handling, on the platform the tests run on.

A store file has one holder at a time, on Linux (``fcntl``) and on Windows
(``msvcrt``) alike.
"""

import os
import subprocess
import sys
import time

import pytest
from vouch.replay import ReplayStoreError
from vouch_ros2 import replaystore
from vouch_ros2.replaystore import FileReplayStore

_OPEN_IN_ANOTHER_PROCESS = """
import sys
from vouch.replay import ReplayStoreError
from vouch_ros2.replaystore import FileReplayStore
try:
    FileReplayStore(sys.argv[1]).close()
except ReplayStoreError:
    sys.exit(3)
"""


def _open_elsewhere(path):
    # The same import path as this process, and a folder of its own, so the
    # child loads the same packages wherever the tests are started from.
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    return subprocess.run(
        [sys.executable, '-c', _OPEN_IN_ANOTHER_PROCESS, path],
        cwd=os.path.dirname(path),
        env=env,
        timeout=60,
    ).returncode


def test_a_second_store_on_the_same_file_is_refused(tmp_path):
    path = str(tmp_path / 'replay.jsonl')
    first = FileReplayStore(path)
    try:
        with pytest.raises(ReplayStoreError, match='in use'):
            FileReplayStore(path)
        assert _open_elsewhere(path) == 3
    finally:
        first.close()
    assert _open_elsewhere(path) == 0


def test_a_request_stays_used_after_a_restart(tmp_path):
    path = str(tmp_path / 'replay.jsonl')
    until = time.time() + 600
    store = FileReplayStore(path)
    assert store.check_and_mark_sync('one', until)
    assert not store.check_and_mark_sync('one', until)
    store.close()
    store = FileReplayStore(path)
    try:
        assert not store.check_and_mark_sync('one', until)
        assert store.check_and_mark_sync('two', until)
    finally:
        store.close()
    with open(path, 'rb') as handle:
        assert b'\r' not in handle.read()


def test_a_half_written_last_line_is_cut_back(tmp_path):
    path = str(tmp_path / 'replay.jsonl')
    until = time.time() + 600
    store = FileReplayStore(path)
    try:
        assert store.check_and_mark_sync('one', until)
        with open(path, 'ab') as handle:
            handle.write(b'{"k": "half')
        assert store.check_and_mark_sync('two', until)
    finally:
        store.close()
    FileReplayStore(path).close()


def test_the_file_is_rewritten_while_the_store_is_open(tmp_path, monkeypatch):
    monkeypatch.setattr(replaystore, 'COMPACT_AFTER_DEAD_LINES', 2)
    path = str(tmp_path / 'replay.jsonl')
    now = [1_000_000.0]
    store = FileReplayStore(path, clock=lambda: now[0])
    try:
        for name in ('a', 'b', 'c'):
            assert store.check_and_mark_sync(name, now[0] + 1)
        now[0] += 1_000
        assert store.check_and_mark_sync('d', now[0] + 60)
        assert store.check_and_mark_sync('e', now[0] + 60)
        with open(path, 'rb') as handle:
            # The line for dropped requests, then the two live ones.
            assert handle.read().count(b'\n') == 3
        assert not store.check_and_mark_sync('d', now[0] + 60)
    finally:
        store.close()
