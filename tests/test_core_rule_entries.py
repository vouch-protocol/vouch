"""The core's rule entries for the newer areas, called from Python.

These hold for the finished rules, for a build that does not have one yet, and
for an older library that has no such entry: a request that cannot be read is
an error, and a rule with nothing to work on never says yes.
"""

from __future__ import annotations

import json
from typing import Any, Callable

import pytest

from vouch import _core

#: Every entry, and the function that runs it.
ENTRIES = [
    ("accountability_rules", _core.call_secret),
    ("identity_rules", _core.call_secret),
    ("limits_rules", _core.call_secret),
    ("media_rules", _core.call_secret),
    ("transport_rules", _core.call_secret),
    ("tool_rules", _core.call_secret),
    ("heartbeat_rules", _core.call),
]
YES = ("ok", "valid", "allow", "allowed", "accepted", "verified")


def says_yes(value: Any) -> bool:
    """Whether an answer holds a yes a caller could act on."""
    if isinstance(value, dict):
        return any(
            (name in YES and member is True) or says_yes(member) for name, member in value.items()
        )
    return isinstance(value, list) and any(says_yes(item) for item in value)


@pytest.mark.parametrize("name, run", ENTRIES)
def test_a_request_that_cannot_be_read_is_an_error(name: str, run: Callable[..., str]) -> None:
    for text in (
        "",
        "null",
        "true",
        "[]",
        "{}",
        '{"fn": null}',
        '{"fn": "no such rule"}',
        '{"fn": "a", "fn": "b"}',
        '{"fn": "a", "now": NaN}',
        '{"ok": true}',
    ):
        with pytest.raises(_core.CoreError):
            run(name, text)


@pytest.mark.parametrize("name, run", ENTRIES)
def test_a_rule_with_nothing_to_work_on_never_says_yes(name: str, run: Callable[..., str]) -> None:
    with pytest.raises(_core.CoreError) as refused:
        run(name, '{"fn": "no such rule"}')
    _, listed, names = str(refused.value).partition("must be one of: ")
    if not listed:
        return  # an older library: the entry itself is refused
    for rule in names.split(", "):
        try:
            answer = run(name, json.dumps({"fn": rule}))
        except _core.CoreError as error:
            assert str(error)
            continue
        assert not says_yes(json.loads(answer)), rule


@pytest.mark.skipif(not hasattr(_core, "media_bytes"), reason="an older library has no media_bytes")
def test_a_refused_media_request_is_an_error() -> None:
    for text in (
        "",
        "null",
        "{}",
        '{"fn": "no such rule"}',
        '{"fn": "fileDigest", "no such member": 1}',
    ):
        with pytest.raises(_core.CoreError):
            _core.media_bytes(text, b"some bytes")
