"""The "What to do" line the command line adds after an error.

When a command fails, the error it printed on stderr stays exactly as it
was, and one more line follows it there::

    Error: no identity is saved: run `vouch init`
    What to do: There is no identity on this computer to sign with. Run vouch init ...

The words come from the help table (see :mod:`vouch._help`), found from the
error line and the exit code. They are fixed text, so they never repeat a
path, a key or anything else the error names. The line is written once, only
on stderr, and only when the command failed; standard output and the exit
code do not change. A command that says what to do itself (``vouch verify``,
``vouch sidecar``) prints its own line, and then no second one is added.
"""

from __future__ import annotations

import sys
import threading
from typing import Any, Callable, FrozenSet, List, Optional, Sequence

from vouch import _help_data as _data
from vouch._help import help_for, help_for_group, help_for_message

__all__ = ["PREFIX", "help_line", "run", "say"]

#: The start of the line, so a person or a script can find it.
PREFIX = "What to do: "

#: How much of what a command writes on stderr is kept to find its error.
_MAX_LINES = 200
_MAX_CHARS = 64 * 1024

#: Lines that only tell something along the way; they are never the error.
_ASIDES = ("Note:", "Warning:", "#", "Tip:", "Hint:", "Host it at:", "vouch sidecar: downloading")

#: The exit codes of ``vouch run`` itself; any other is the command's own.
_RUN_CODES = (125, 126, 127)


def _known() -> FrozenSet[str]:
    """Every help text in the table."""
    global _KNOWN
    if _KNOWN is None:
        texts = set(_data.REASONS.values()) | set(_data.GROUP_HELP.values())
        for exact, templates in _data.DETAILS.values():
            texts.update(exact.values())
            texts.update(text for _parts, text in templates)
        _KNOWN = frozenset(texts)
    return _KNOWN


_KNOWN: Optional[FrozenSet[str]] = None


def say(help_text: Optional[str], file: Any = None) -> None:
    """Print ``What to do: <help_text>`` on stderr (or ``file``); nothing
    when there is no help."""
    stream = sys.stderr if file is None else file
    if help_text and stream is not None:
        # No error stream at all: the line is dropped, never sent to stdout.
        print(f"{PREFIX}{help_text}", file=stream)


def _variants(line: str) -> List[str]:
    """The error line, then the same line without its "Error: " opening,
    which the help table often knows the rest of."""
    text = line.lstrip("\u274c").strip()
    out = [text]
    if text.startswith("Error: "):
        out.append(text[len("Error: ") :])
    elif text.startswith("Error ") and ": " in text:
        out.append(text.split(": ", 1)[1])
    return [each for each in out if each]


def _marked(line: str) -> bool:
    """Whether a line says it is an error."""
    text = line.lstrip("\u274c").strip()
    return text.startswith(("Error", "usage:")) or ": error: " in text


def help_line(lines: Sequence[str], exit_code: int, command: Optional[str] = None) -> Optional[str]:
    """The help for a failed command, from the lines it wrote on stderr and
    its exit code, or None when there is nothing to add.

    The first line the help table knows decides: its own reason when the
    table has one, else the group of messages it belongs to. When it knows
    none of them, an error line still gets the help for its exit code, or the
    general help for an unexpected error. Lines that only note or warn are
    never read. ``vouch run`` and ``vouch sidecar`` pass on the exit code of
    the program they run, so only their own failures get help.
    """
    if not exit_code:
        return None
    if command == "run":
        if exit_code in _RUN_CODES and any(line.startswith("vouch run: ") for line in lines):
            return help_for_message("", exit_code)
        return None
    if command == "sidecar":
        if exit_code == 127 and any(line.startswith("vouch sidecar: ") for line in lines):
            return help_for_group("sidecar-binary")
        return None
    fallback = help_for_group("unexpected-error")
    candidates = [
        line
        for line in lines
        if line.strip() and not line[:1].isspace() and not line.startswith(_ASIDES)
    ]
    for line in candidates:
        texts = _variants(line)
        for text in texts:  # a reason of its own comes first
            found = help_for(text)
            if found is not None:
                return found
        for text in texts:  # then the group the message belongs to
            found = help_for_message(text)
            if found != fallback:
                return found
    for line in candidates:
        if _marked(line):
            return help_for_message(_variants(line)[0], exit_code)
    return None


class _Recorder:
    """Stands in for ``sys.stderr`` while a command runs: everything goes to
    the stream as before, and the first lines are kept to find the error."""

    def __init__(self, stream: Any) -> None:
        self._stream = stream
        self._lock = threading.Lock()
        self._partial = ""
        self._chars = 0
        self.lines: List[str] = []
        self.told = False

    def write(self, text: Any) -> Any:
        written = self._stream.write(text)
        if isinstance(text, str):
            self._note(text)
        return written

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def _note(self, text: str) -> None:
        with self._lock:
            if self._chars >= _MAX_CHARS or len(self.lines) >= _MAX_LINES:
                return
            self._chars += len(text)
            parts = (self._partial + text).split("\n")
            self._partial = parts.pop()
            for line in parts:
                self._keep(line)

    def _keep(self, line: str) -> None:
        if line.startswith(PREFIX) and line[len(PREFIX) :] in _known():
            self.told = True  # a command said it itself; text that only looks so does not count
        elif len(self.lines) < _MAX_LINES:
            self.lines.append(line)

    def finish(self) -> None:
        with self._lock:
            if self._partial:
                self._keep(self._partial)
                self._partial = ""

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)


def _command(argv: Sequence[str]) -> Optional[str]:
    for word in argv:
        if not word.startswith("-"):
            return word
    return None


def run(main: Callable[[Optional[List[str]]], int], argv: Optional[List[str]] = None) -> int:
    """Run the command line's ``main`` and add the help line when it fails.

    The exit code, and the ``SystemExit`` that carries one, pass through as
    they were.
    """
    words = list(sys.argv[1:] if argv is None else argv)
    real = sys.stderr
    if real is None:
        # No error stream at all (closed, or pythonw): nothing could show
        # the line, and the command's own exit code must pass through.
        return main(argv)
    recorder = _Recorder(real)
    sys.stderr = recorder
    code: Any = 0
    try:
        code = main(argv)
        return code
    except SystemExit as stop:
        code = stop.code
        raise
    finally:
        if sys.stderr is recorder:
            sys.stderr = real
        recorder.finish()
        number = code if isinstance(code, int) and not isinstance(code, bool) else None
        if number and not recorder.told:
            found = help_line(recorder.lines, number, _command(words))
            if found is not None:
                say(found, file=real)
