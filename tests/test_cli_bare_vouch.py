"""A bare ``vouch``: the menu at a terminal, the help everywhere else, and
never a traceback, also at a terminal whose input has already ended."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from vouch import cli

REPO = Path(__file__).resolve().parent.parent


class _Terminal:
    """A stream that says it is a terminal."""

    def __init__(self, stream):
        self._stream = stream

    def isatty(self) -> bool:
        return True

    def __getattr__(self, name):
        return getattr(self._stream, name)


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))


def _at_a_terminal(monkeypatch) -> None:
    """Called in the test itself: pytest puts its own stdout in place after
    the fixtures are set up."""
    monkeypatch.setattr(sys, "stdin", _Terminal(sys.stdin))
    monkeypatch.setattr(sys, "stdout", _Terminal(sys.stdout))


def _input_raises(monkeypatch, error):
    def fake(_prompt=""):
        raise error

    monkeypatch.setattr("builtins.input", fake)


def test_a_terminal_with_nothing_to_read_gets_the_help(home, monkeypatch, capsys):
    _at_a_terminal(monkeypatch)
    _input_raises(monkeypatch, EOFError())
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert "What would you like to do?" in out
    assert "usage: vouch" in out


def test_ctrl_c_at_the_menu_ends_quietly(home, monkeypatch, capsys):
    _at_a_terminal(monkeypatch)
    _input_raises(monkeypatch, KeyboardInterrupt())
    assert cli.main([]) == 130
    assert "Traceback" not in capsys.readouterr().err


def test_quit_at_the_menu_still_quits(home, monkeypatch, capsys):
    _at_a_terminal(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda _prompt="": "4")
    assert cli.main([]) == 0
    assert "usage: vouch" not in capsys.readouterr().out


@pytest.mark.parametrize("stdin", [subprocess.DEVNULL, subprocess.PIPE])
def test_with_no_terminal_a_bare_vouch_prints_the_help(tmp_path, stdin):
    env = {**os.environ, "HOME": str(tmp_path), "PYTHONPATH": str(REPO)}
    env.pop("VOUCH_DIR", None)
    run = subprocess.run(
        [sys.executable, "-m", "vouch.cli"],
        **({"stdin": stdin} if stdin is subprocess.DEVNULL else {"input": ""}),
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert run.returncode == 0, run.stderr
    assert "usage: vouch" in run.stdout
    assert "Traceback" not in run.stderr


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs a pseudo-terminal")
def test_at_a_real_terminal_whose_input_has_ended_there_is_no_traceback(tmp_path):
    import pty

    env = {**os.environ, "HOME": str(tmp_path), "PYTHONPATH": str(REPO)}
    env.pop("VOUCH_DIR", None)
    leader, follower = pty.openpty()
    try:
        proc = subprocess.Popen(
            [sys.executable, "-m", "vouch.cli"],
            stdin=follower,
            stdout=follower,
            stderr=follower,
            env=env,
        )
        os.close(follower)
        follower = -1
        # End of input, as Ctrl-D at the start of a line sends it.
        os.write(leader, b"\x04")
        seen = b""
        while True:
            try:
                chunk = os.read(leader, 65536)
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
        assert proc.wait(timeout=120) == 0
    finally:
        if follower != -1:
            os.close(follower)
        os.close(leader)
    text = seen.decode("utf-8", "replace")
    assert "Traceback" not in text and "EOFError" not in text
    assert "usage: vouch" in text
