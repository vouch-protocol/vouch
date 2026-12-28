"""Every ``vouch`` flag has a "use it when" note, and no note is left over.

The notes live in ``vouch/cli/_use_when.py`` and show in the developer
reference and the knowledge base. The data is built by the same generator the
website uses, so a flag added to the parser fails here until it has a note.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest import mock

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts" / "reference"
if not SCRIPTS.exists():  # an installed copy of the tests, without the repository
    pytest.skip("scripts/reference is not part of this checkout", allow_module_level=True)

sys.path.insert(0, str(SCRIPTS))

import _common  # noqa: E402
import gen_cli  # noqa: E402

from vouch.cli._use_when import USE_WHEN  # noqa: E402


@pytest.fixture(scope="module")
def data():
    # The generator drops every VOUCH_ variable, for this process too.
    with mock.patch.dict(os.environ):
        return gen_cli.build()


def _flags(data):
    """(command path, flag name) for every flag that needs a note."""
    out = []
    for option in data["globalOptions"]:
        out.append(("", option))
    for command in data["commands"]:
        for option in command["options"]:
            out.append((command["path"], option))
    return [(p, o) for p, o in out if not o["positional"] and o["flags"] != ["-h", "--help"]]


def test_every_flag_has_a_note(data):
    missing = [f"{p or 'vouch'}: {o['name']}" for p, o in _flags(data) if not o.get("useWhen")]
    assert not missing, "flags without a use-when note in vouch/cli/_use_when.py:\n" + "\n".join(
        missing
    )


def test_no_note_for_a_flag_that_is_gone(data):
    known = {(p, o["name"]) for p, o in _flags(data)}
    stale = [
        f"{p or 'vouch'}: {name}"
        for p, notes in USE_WHEN.items()
        for name in notes
        if (p, name) not in known
    ]
    assert not stale, "notes for commands or flags that do not exist:\n" + "\n".join(stale)


def test_notes_are_short_plain_text():
    for path, notes in USE_WHEN.items():
        for name, note in notes.items():
            where = f"{path or 'vouch'} {name}"
            assert note.strip() == note and note.endswith("."), where
            assert len(note) < 420, f"{where} is too long"
            assert not _common.style_problems(note), where
