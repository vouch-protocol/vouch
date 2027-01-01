"""Paths in full, as the system reads them.

The system follows a link before it takes the ``..`` after it. With ``current``
a link to ``/srv/app/release``, ``current/../policy.json`` is
``/srv/app/policy.json``. :func:`os.path.abspath` works on the text alone, so it
would name the ``policy.json`` next to the link. (On Windows the system works on
the text alone too, and so do these.)
"""

import os
import sys
from pathlib import Path
from typing import Optional


def path_as_written(path: str) -> str:
    """``path`` from the root, for a file that is read again later. A ``..``
    after a folder stays, so when that folder is a link and leads elsewhere, so
    does this."""
    if os.name == "nt":  # pragma: no cover
        return os.path.abspath(path)
    if os.path.isabs(path):
        return str(Path(path))
    # The folder this runs in is named by its real path, so what is above it is
    # known.
    here, parts = Path(os.getcwd()), Path(path).parts
    while parts[:1] == (os.pardir,):
        here, parts = here.parent, parts[1:]
    return str(here.joinpath(*parts))


def path_as_found(path: str) -> str:
    """The same file by a path from the root with no ``..`` in it, for what a
    person reads, for a setting, and to find what lies next to it. It is what
    :func:`os.path.abspath` gives whenever that names the same file.

    It names the file a link leads to now. When the link is later pointed
    elsewhere, this still names the old file, so for a file read again later
    use :func:`path_as_written`.

    A path through a folder that is not there keeps its ``..``: the system finds
    nothing at it, and must not find another file instead."""
    whole = path_as_written(path)
    if os.pardir not in whole.split(os.sep):
        return whole
    folder, name = os.path.split(whole)
    if name == os.pardir:
        folder, name = whole, ""
    if not os.path.isdir(folder):
        return whole
    short, real = os.path.normpath(whole), os.path.realpath(folder)
    if os.path.realpath(os.path.dirname(short) if name else short) == real:
        return short
    return os.path.join(real, name) if name else real


def name_after(found: str, name: str) -> Optional[str]:
    """What follows ``name`` in the file name ``found``, or None. On a Mac and
    on Windows ``Limits.json`` and ``limits.json`` are one file, so the case of
    ``name`` does not count there. What follows it is given as it is: the
    programs write it themselves, always in small letters, so a file whose
    random digits are capitals is not one of theirs and stays, on every system.
    """
    whole, start = found, name
    if sys.platform in ("darwin", "win32"):
        whole, start = found.lower(), name.lower()
    if not whole.startswith(start):
        return None
    return found[len(found) - (len(whole) - len(start)) :]
