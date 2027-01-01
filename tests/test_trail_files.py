"""An audit trail as a file, on Linux, macOS and Windows.

These tests use the real file lock and the real line ends of the system they run
on. The workflow (``.github/workflows/test.yml``) runs them on Linux and Windows
for every change, and on macOS when it is run by hand.
``tests/test_signed_records.py`` checks the Windows calls on Linux.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from vouch import Signer, generate_identity
from vouch.accountability import audit_trail as at
from vouch.accountability import history

ROOT = Path(__file__).resolve().parents[1]
MADE = json.loads(
    (ROOT / "test-vectors" / "compat-4.4.1" / "records.json").read_text(encoding="utf-8")
)
ENV = dict(os.environ, PYTHONPATH=os.pathsep.join([str(ROOT), os.environ.get("PYTHONPATH", "")]))

WRITER = """
import sys
from vouch.accountability import audit_trail as at

trail = at.AuditTrail(sys.argv[1])
for i in range(60):
    trail.append(sys.argv[2], metadata={"i": i, "line": "a\\r\\nb"})
    if i % 7 == 0:
        at.AuditTrail(sys.argv[1])  # a reader sees only whole lines
        at.load_trail(sys.argv[1])
"""

READERS = [
    "at.AuditTrail(sys.argv[1])",
    "at.load_trail(sys.argv[1])",
    "assert [r.status for r in history.build_history(sys.argv[2], audit_trails=[sys.argv[1]])]"
    " == ['unverifiable']",
]


def test_every_line_ends_the_same_way(tmp_path):
    path = tmp_path / "trail.jsonl"
    trail = at.AuditTrail(str(path))
    for name in ("one", "two\r\nlines", "three"):
        trail.append(name)
    data = path.read_bytes()
    assert data.count(b"\n") == 3 and b"\r" not in data and data.endswith(b"\n")
    assert [e.action for e in at.AuditTrail(str(path)).entries] == ["one", "two\r\nlines", "three"]
    assert at.load_trail(str(path)).verify() == (True, None)


def test_two_programs_write_one_chain(tmp_path):
    path = str(tmp_path / "trail.jsonl")
    writers = [
        subprocess.Popen([sys.executable, "-c", WRITER, path, name], env=ENV)
        for name in ("one", "two")
    ]
    assert [w.wait(timeout=240) for w in writers] == [0, 0]
    trail = at.AuditTrail(path)
    assert len(trail) == 120 and trail.verify() == (True, None)
    assert {e.action for e in trail.entries} == {"one", "two"}


def test_a_reader_waits_for_a_write_to_finish(tmp_path):
    path = tmp_path / "trail.jsonl"
    signer = Signer.from_keypair(generate_identity(domain="agent.example.com"))
    at.AuditTrail(str(path)).append("a", actor=signer.did)
    whole = path.read_bytes()
    for reader in READERS:
        script = (
            "import sys\nfrom vouch.accountability import audit_trail as at, history\n"
            f"print('ready', flush=True)\n{reader}\nprint('read', flush=True)\n"
        )
        command = [sys.executable, "-c", script, str(path), signer.did]
        fd = os.open(str(path), os.O_RDWR | getattr(os, "O_BINARY", 0))
        try:
            with at._locked(fd):
                os.ftruncate(fd, 20)  # another program, half way through its line
                child = subprocess.Popen(command, env=ENV, stdout=subprocess.PIPE)
                assert child.stdout.readline().strip() == b"ready"
                try:
                    child.wait(timeout=0.7)
                except subprocess.TimeoutExpired:
                    pass
                else:
                    raise AssertionError(f"{reader} did not wait")
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, whole)
            assert child.wait(timeout=60) == 0, reader
            assert child.stdout.read().strip() == b"read"
        finally:
            os.close(fd)
            child.stdout.close()


def test_a_torn_last_line_is_cut_off(tmp_path):
    path = tmp_path / "trail.jsonl"
    at.AuditTrail(str(path)).append("a")
    whole = path.read_bytes()
    path.write_bytes(whole + whole[:30])
    assert at.truncate_torn_tail(str(path)) == 30
    assert path.read_bytes() == whole
    at.AuditTrail(str(path)).append("b")
    assert len(at.AuditTrail(str(path))) == 2


@pytest.mark.parametrize("ends", ["\n", "\r\n"], ids=["written on Linux", "written on Windows"])
def test_a_trail_of_4_4_1_opens_and_goes_on(tmp_path, ends):
    for name, made in MADE["sets"].items():
        path = tmp_path / f"{name}.jsonl"
        path.write_bytes(made["trail"].replace("\n", ends).encode("utf-8"))
        key = made["publicKeyJwk"]
        assert at.load_trail(str(path), head=made["head"], head_public_key=key).verify()[0]
        at.AuditTrail(str(path), head=made["head"], head_public_key=key).append("later")
        assert len(at.AuditTrail(str(path), head=made["head"], head_public_key=key)) == 4
        records = history.build_history(
            made["did"], audit_trails=[str(path)], audit_heads=[made["head"]]
        )
        assert [r.status for r in records] == [history.UNVERIFIABLE] * 3
        # Only the end of a line may differ, and only in that one way.
        entry = path.read_bytes().split(b"\n")[0].rstrip(b"\r")
        for changed in (entry + b"\r\r\n", b"\r" + entry + b"\n", entry + b" \r\n", b"\r\n"):
            path.write_bytes(changed)
            with pytest.raises(ValueError):
                at.AuditTrail(str(path))
