"""The core's policy and guard entry points, called from Python.

These hold for the finished core, for one that does not have a rule yet, and
for an older one that has neither entry point: a bad request is an error or a
refusal, never a yes.
"""

from __future__ import annotations

import json
from typing import Any, Dict

import pytest

from vouch import _core

OPEN_POLICY = json.dumps(
    {
        "version": 1,
        "target": "files",
        "trust": {"allowAnyIssuer": True},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    }
)


def says_yes(value: Any) -> bool:
    """Whether an answer holds a yes a caller could act on."""
    if isinstance(value, dict):
        return any(
            (name in ("allow", "allowed") and member is not False) or says_yes(member)
            for name, member in value.items()
        )
    return isinstance(value, list) and any(says_yes(item) for item in value)


def step(**change: Any) -> Dict[str, Any]:
    request: Dict[str, Any] = {
        "fn": "step",
        "policy": OPEN_POLICY,
        "credential": "not a credential",
        "call": {"action": "read", "target": "files", "resource": "a/b", "consume": True},
        "now": "2026-12-24T10:00:00Z",
        "revokedList": None,
        "can": [],
        "answers": {},
    }
    request.update(change)
    return request


def check(policy: Any) -> Dict[str, Any]:
    return {
        "fn": "check",
        "policy": policy,
        "did": "did:web:a.example",
        "action": "read",
        "target": "files",
        "resource": "a/b",
        "chain": [],
    }


@pytest.mark.parametrize("name", ["policy_rules", "guard_rules"])
@pytest.mark.parametrize(
    "text",
    [
        "",
        "null",
        "true",
        "{}",
        "[]",
        '{"fn": null}',
        '{"fn": "no such rule"}',
        '{"fn": "step", "fn": "reasons"}',
        '{"fn": "step", "now": NaN}',
        '{"allowed": true}',
    ],
)
def test_a_request_that_cannot_be_read_is_an_error(name: str, text: str) -> None:
    with pytest.raises(_core.CoreError):
        _core.call(name, text)


@pytest.mark.parametrize(
    "name, request_",
    [
        ("policy_rules", check(None)),
        ("policy_rules", check("")),
        ("policy_rules", check("{")),
        ("policy_rules", check('{"version": 1}')),
        ("policy_rules", check('{"version": 1, "version": 1}')),
        ("guard_rules", step()),
        ("guard_rules", step(credential=None)),
        ("guard_rules", step(credential='{"allowed": true}')),
        ("guard_rules", step(policy=None)),
        ("guard_rules", step(call={})),
        ("guard_rules", step(now=None)),
        ("guard_rules", step(allowed=True)),
    ],
)
def test_a_bad_call_never_gets_a_yes(name: str, request_: Dict[str, Any]) -> None:
    try:
        text = _core.call(name, json.dumps(request_))
    except _core.CoreError as error:
        assert str(error)
        return
    assert not says_yes(json.loads(text))
