"""
AgentIdentity has one name.

The class that holds an identity and signs with it is ``AgentIdentity``.
``vouch.Agent`` and ``vouch.agent.Agent`` do not exist. The rest checks that
the class signs, verifies, saves, loads and delegates.
"""

from __future__ import annotations

import pickle

import pytest

import vouch
import vouch.agent
from vouch import AgentIdentity
from vouch.keys.store import EncryptedFileKeyStore, MemoryKeyStore

INTENT = {"action": "read", "target": "reports-api", "resource": "reports/q3"}


def test_there_is_one_name():
    assert vouch.AgentIdentity is vouch.agent.AgentIdentity
    assert AgentIdentity.__name__ == "AgentIdentity"
    assert AgentIdentity.__module__ == "vouch.agent"
    assert vouch.agent.__all__ == ["AgentIdentity"]
    assert "Agent" not in vouch.__all__ and "Agent" not in dir(vouch)
    for module in (vouch, vouch.agent):
        with pytest.raises(AttributeError):
            module.Agent  # noqa: B018


def test_the_class_says_its_name_and_pickles_by_it():
    agent = AgentIdentity(persist=False)
    assert repr(agent) == f"AgentIdentity(did={agent.did!r})"
    assert pickle.loads(pickle.dumps(AgentIdentity)) is AgentIdentity


def test_a_saved_key_loads_again(tmp_path):
    store = EncryptedFileKeyStore(key_dir=str(tmp_path / "keys"), password="test-only-pw")
    saved = AgentIdentity(store=store)
    loaded = AgentIdentity.from_store(saved.did, store)
    assert loaded.public_key_jwk == saved.public_key_jwk
    ok, _ = saved.verify(loaded.sign(**INTENT))
    assert ok


def test_load_and_save():
    source = AgentIdentity(persist=False, allow_key_export=True)
    loaded = AgentIdentity.load(source.private_key_jwk, source.did)
    assert loaded.did == source.did
    memory = MemoryKeyStore()
    loaded.save(memory)
    assert memory.list() == [source.did]
    assert AgentIdentity.from_store(source.did, memory).did == source.did


def test_a_delegation_only_narrows():
    principal, worker = AgentIdentity(persist=False), AgentIdentity(persist=False)
    grant = principal.delegate(
        action="read", target="reports-api", resource="reports/", to=worker.did
    )
    inside = worker.sign(parent_credential=grant, **INTENT)
    ok, _ = vouch.verify(inside, trusted_root=[principal.did])
    assert ok
    with pytest.raises(ValueError, match="not a sub-resource"):
        worker.sign(
            parent_credential=grant, action="read", target="reports-api", resource="secrets/keys"
        )
