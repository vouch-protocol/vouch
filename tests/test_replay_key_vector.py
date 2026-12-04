"""Python runs the shared replay-key vector (every language computes the same key)."""

import json
from pathlib import Path

import pytest

from vouch.replay import MemoryNonceTracker, replay_key

VECTOR = json.loads(
    (
        Path(__file__).resolve().parent.parent / "test-vectors" / "replay-key" / "vector.json"
    ).read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_replay_key_case(case):
    key = replay_key(case["issuer"], case["proofValue"])
    assert key == case["key"]
    assert len(key) == 64 and key == key.lower()


def test_store_remembers_under_the_shared_key():
    case = VECTOR["cases"][0]
    store = MemoryNonceTracker()
    assert store.check_and_mark_sync(replay_key(case["issuer"], case["proofValue"]), 2**40)
    assert not store.check_and_mark_sync(case["key"], 2**40)
