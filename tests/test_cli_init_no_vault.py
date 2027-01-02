"""`vouch init` on a computer with no OS vault, such as a container.

A person at a terminal is asked for a passphrase, also with --yes, since
nothing could be saved otherwise. A script (no terminal) is never asked and
saves nothing, with the command that saves the identity with no lock at all.
--no-passphrase asks nothing anywhere.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import List

import pytest

from vouch import cli
from vouch import keys as vouch_keys
from vouch.keys import KeyManager

PASS = "a long pass phrase"


class _Stream:
    """A stream that says whether it is a terminal."""

    def __init__(self, stream, tty: bool):
        self._stream, self._tty = stream, tty

    def isatty(self) -> bool:
        return self._tty

    def __getattr__(self, name):
        return getattr(self._stream, name)


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.setenv("VOUCH_VAULT", "none")  # no OS vault here
    for name in ("VOUCH_KEY_PASSPHRASE", "VOUCH_KEY_PASSWORD", "VOUCH_DID", "VOUCH_KEY"):
        monkeypatch.delenv(name, raising=False)
    keys = str(tmp_path / ".vouch" / "keys")
    # Passphrases are read as getpass reads them, which the tests answer.
    monkeypatch.setattr(cli, "_passphrase_terminal", lambda: None)
    orig_init = KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=keys: orig_init(self, keys))
    return tmp_path


def _terminal(monkeypatch, stdin: bool, stdout: bool, answers: List[str]) -> List[str]:
    """Set which streams are terminals (in the test itself: pytest puts its
    own stdout in place after the fixtures), and answer each passphrase
    prompt from ``answers``. Returns the prompts asked."""
    monkeypatch.setattr(sys, "stdin", _Stream(sys.stdin, stdin))
    monkeypatch.setattr(sys, "stdout", _Stream(sys.stdout, stdout))
    asked: List[str] = []
    replies = iter(answers)

    def read(prompt: str = "") -> str:
        asked.append(prompt)
        try:
            return next(replies)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr(vouch_keys.getpass, "getpass", read)
    return asked


def _saved(home: Path) -> list:
    return KeyManager().list_identities()


def test_yes_at_a_terminal_asks_for_a_passphrase_and_locks_the_key(home, monkeypatch, capsys):
    asked = _terminal(monkeypatch, True, True, [PASS, PASS])
    assert cli.main(["init", "--yes"]) == 0
    assert len(asked) == 2
    (identity,) = _saved(home)
    km = KeyManager()
    assert km.is_locked(identity["did"])
    assert km.load_identity(identity["did"], PASS).did == identity["did"]
    with pytest.raises(vouch_keys.WrongPasswordError):
        km.load_identity(identity["did"], "not the pass phrase")
    assert "no OS vault" in capsys.readouterr().out


def test_plain_init_at_a_terminal_asks_too(home, monkeypatch):
    asked = _terminal(monkeypatch, True, True, [PASS, PASS])
    assert cli.main(["init"]) == 0
    assert len(asked) == 2 and len(_saved(home)) == 1


def test_a_script_is_never_asked_and_saves_nothing(home, monkeypatch, capsys):
    asked = _terminal(monkeypatch, False, False, [PASS, PASS])
    assert cli.main(["init", "--yes"]) != 0
    assert asked == []
    assert _saved(home) == []
    err = capsys.readouterr().err
    assert "vouch init --yes --no-passphrase" in err


def test_yes_with_output_going_to_a_file_is_not_asked(home, monkeypatch, capsys):
    # A script that reads the terminal but writes to a file: --yes means it
    # expects no question.
    asked = _terminal(monkeypatch, True, False, [PASS, PASS])
    assert cli.main(["init", "--yes"]) != 0
    assert asked == [] and _saved(home) == []


def test_no_passphrase_asks_nothing_and_saves_the_key_unlocked(home, monkeypatch):
    asked = _terminal(monkeypatch, True, True, [])
    assert cli.main(["init", "--yes", "--no-passphrase"]) == 0
    assert asked == []
    (identity,) = _saved(home)
    assert not KeyManager().is_locked(identity["did"])


def test_a_cancelled_prompt_saves_nothing_and_says_how_to_save_it(home, monkeypatch, capsys):
    _terminal(monkeypatch, True, True, [])  # end of input at the first prompt
    assert cli.main(["init", "--yes"]) != 0
    assert _saved(home) == []
    err = capsys.readouterr().err
    assert "Cancelled: no identity was saved." in err
    assert "Run the same command again" in err


def test_two_different_passphrases_save_nothing(home, monkeypatch, capsys):
    _terminal(monkeypatch, True, True, [PASS, PASS + "x"])
    assert cli.main(["init", "--yes"]) != 0
    assert _saved(home) == []
    err = capsys.readouterr().err
    assert "Passphrases do not match" in err
    assert "Run the same command again" in err
    assert "--no-passphrase" not in err


def test_an_empty_passphrase_saves_nothing(home, monkeypatch, capsys):
    _terminal(monkeypatch, True, True, [""])
    assert cli.main(["init", "--yes"]) != 0
    assert _saved(home) == []
    assert "no passphrase was given" in capsys.readouterr().err


def _pty(monkeypatch) -> int:
    """A terminal for the passphrase reader: returns the side a person types
    at. The reader closes its own side."""
    import os
    import pty

    person, reader = pty.openpty()
    monkeypatch.setattr(cli, "_passphrase_terminal", lambda: os.dup(reader))
    monkeypatch.setattr(cli, "PASSPHRASE_WAIT", 0.5)
    return person


def test_nobody_typing_at_a_terminal_ends_in_time_and_leaves_nothing(home, monkeypatch, capsys):
    _terminal(monkeypatch, True, True, [])
    _pty(monkeypatch)
    assert cli.main(["init", "--yes"]) != 0
    assert _saved(home) == []
    assert "No answer in time: no identity was saved." in capsys.readouterr().err


def test_a_passphrase_typed_at_the_terminal_is_read_and_not_shown(home, monkeypatch):
    import os
    import termios

    _terminal(monkeypatch, True, True, [])
    person = _pty(monkeypatch)
    monkeypatch.setattr(cli, "PASSPHRASE_WAIT", 20.0)
    import threading

    def type_it() -> None:
        # Typed once the prompt is shown: what was typed before is thrown away.
        shown = b""
        while b"passphrase" not in shown:
            shown += os.read(person, 1024)
        os.write(person, (PASS + "\n").encode())

    threading.Thread(target=type_it, daemon=True).start()
    seen = []
    real = termios.tcsetattr

    def watch(fd, when, attrs):
        seen.append(bool(attrs[3] & termios.ECHO))
        return real(fd, when, attrs)

    monkeypatch.setattr(termios, "tcsetattr", watch)
    line = cli._read_passphrase("Enter passphrase: ")
    assert line == PASS
    assert seen[0] is False  # the terminal shows nothing while it is typed
