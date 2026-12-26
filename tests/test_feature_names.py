"""Every Python name in sdks/features.json is there when you import it."""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

LIST = Path(__file__).resolve().parent.parent / "sdks" / "features.json"

if not LIST.exists():  # an installed copy of the tests, without the repository
    pytest.skip("sdks/features.json is not part of this checkout", allow_module_level=True)


def _names():
    for row in json.loads(LIST.read_text(encoding="utf-8"))["features"]:
        cell = row["names"]["python"]
        for name in [cell] if isinstance(cell, str) else [cell.get("today")]:
            if name:
                yield pytest.param(name, id=f"{row['id']}: {name}")


def _look_up(name):
    """Import as much of the name as is a module, then read the rest from it."""
    parts = name.split(".")
    for end in range(len(parts), 0, -1):
        module = ".".join(parts[:end])
        try:
            value = importlib.import_module(module)
        except ModuleNotFoundError as error:
            if error.name is None or not (module + ".").startswith(error.name + "."):
                raise  # the module is there, and something it needs is not
            continue
        for part in parts[end:]:
            value = getattr(value, part)
        return value
    raise ModuleNotFoundError(name)


@pytest.mark.parametrize("name", _names())
def test_the_name_exists(name):
    if name.startswith("vouch.guard.mcp."):
        pytest.importorskip("mcp")  # vouch.guard.mcp needs the MCP SDK
    assert _look_up(name) is not None


def test_a_name_that_is_not_there_is_noticed():
    for wrong in ("vouch.guard.Guard.guard_twice", "vouch.no_such_module.Thing"):
        with pytest.raises((AttributeError, ModuleNotFoundError)):
            _look_up(wrong)
