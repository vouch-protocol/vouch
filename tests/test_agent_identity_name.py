"""
AgentIdentity is the clearer name for Agent.

Both names are the same class, not a copy. So isinstance, pickling, the
names in messages, saved keys and every method and argument are the same,
and code written with Agent keeps running unchanged.
"""

from __future__ import annotations

import json
import pickle
from datetime import datetime, timezone

import pytest

import vouch
import vouch.agent
import vouch.timefmt
from vouch import Agent, AgentIdentity
from vouch.keys import generate_identity
from vouch.keys.store import EncryptedFileKeyStore, MemoryKeyStore

FIXED = datetime(2026, 12, 24, 9, 0, 0, tzinfo=timezone.utc)
INTENT = {"action": "read", "target": "reports-api", "resource": "reports/q3"}


def _without_id_and_proof(credential):
    return {k: v for k, v in credential.items() if k not in ("id", "proof")}


def test_it_is_the_same_class_not_a_copy():
    assert AgentIdentity is Agent
    assert vouch.AgentIdentity is vouch.Agent
    assert vouch.agent.AgentIdentity is vouch.agent.Agent is Agent
    # The class keeps its one name, so messages and reprs read as before.
    assert AgentIdentity.__name__ == "Agent"
    assert AgentIdentity.__qualname__ == "Agent"
    assert AgentIdentity.__module__ == "vouch.agent"


def test_both_names_are_exported():
    assert {"Agent", "AgentIdentity"} <= set(vouch.__all__)
    assert {"Agent", "AgentIdentity"} <= set(vouch.agent.__all__)
    assert {"Agent", "AgentIdentity"} <= set(dir(vouch))


def test_isinstance_and_type_are_the_same_under_both_names():
    made_new = AgentIdentity(persist=False)
    made_old = Agent(persist=False)
    for agent in (made_new, made_old):
        assert isinstance(agent, Agent)
        assert isinstance(agent, AgentIdentity)
        assert type(agent) is Agent
        assert repr(agent) == f"Agent(did={agent.did!r})"
    assert issubclass(AgentIdentity, Agent) and issubclass(Agent, AgentIdentity)


def test_the_class_pickles_by_its_one_name():
    assert pickle.loads(pickle.dumps(AgentIdentity)) is Agent
    assert pickle.loads(pickle.dumps(Agent)) is AgentIdentity


def test_same_key_and_payload_sign_to_identical_bytes(monkeypatch):
    real = vouch.timefmt.resolve_now
    monkeypatch.setattr(
        vouch.timefmt,
        "resolve_now",
        lambda now=None, name="now": real(FIXED if now is None else now, name),
    )
    keypair = generate_identity()
    signed = []
    for cls in (Agent, AgentIdentity):
        credential = cls.from_keypair(keypair).signer.sign(
            INTENT,
            credential_id="urn:uuid:00000000-0000-4000-8000-0000000000aa",
            valid_from=FIXED,
        )
        signed.append(json.dumps(credential, sort_keys=True).encode("utf-8"))
    assert signed[0] == signed[1]


def test_sign_through_either_name_gives_the_same_credential(monkeypatch):
    real = vouch.timefmt.resolve_now
    monkeypatch.setattr(
        vouch.timefmt,
        "resolve_now",
        lambda now=None, name="now": real(FIXED if now is None else now, name),
    )
    keypair = generate_identity()
    old = Agent.from_keypair(keypair).sign(**INTENT)
    new = AgentIdentity.from_keypair(keypair).sign(**INTENT)
    # Each credential gets a fresh id, which the proof covers; everything
    # else is the same.
    assert _without_id_and_proof(old) == _without_id_and_proof(new)
    assert old["proof"]["verificationMethod"] == new["proof"]["verificationMethod"]


def test_each_name_verifies_what_the_other_signed():
    keypair = generate_identity()
    old = Agent.from_keypair(keypair)
    new = AgentIdentity.from_keypair(keypair)
    ok, passport = new.verify(old.sign(**INTENT))
    assert ok and passport.iss == old.did
    ok, passport = old.verify(new.sign(**INTENT))
    assert ok and passport.iss == new.did


def test_a_key_saved_under_one_name_loads_under_the_other(tmp_path):
    store = EncryptedFileKeyStore(key_dir=str(tmp_path / "keys"), password="test-only-pw")

    saved_new = AgentIdentity(store=store)
    loaded_old = Agent.from_store(saved_new.did, store)
    assert loaded_old.did == saved_new.did
    assert loaded_old.public_key_jwk == saved_new.public_key_jwk
    ok, _ = saved_new.verify(loaded_old.sign(**INTENT))
    assert ok

    saved_old = Agent(store=store)
    loaded_new = AgentIdentity.from_store(saved_old.did, store)
    assert loaded_new.public_key_jwk == saved_old.public_key_jwk
    ok, _ = saved_old.verify(loaded_new.sign(**INTENT))
    assert ok


def test_load_and_save_take_the_same_arguments_under_both_names():
    source = AgentIdentity(persist=False, allow_key_export=True)
    old = Agent.load(source.private_key_jwk, source.did)
    new = AgentIdentity.load(source.private_key_jwk, source.did)
    assert old.did == new.did == source.did
    memory = MemoryKeyStore()
    new.save(memory)
    assert memory.list() == [source.did]
    assert Agent.from_store(source.did, memory).did == source.did


def test_a_delegation_from_one_name_is_used_by_the_other():
    principal = AgentIdentity(persist=False)
    worker = Agent(persist=False)
    grant = principal.delegate(
        action="read", target="reports-api", resource="reports/", to=worker.did
    )
    inside = worker.sign(parent_credential=grant, **INTENT)
    ok, _ = vouch.verify(inside, trusted_roots=[principal.did])
    assert ok
    with pytest.raises(ValueError, match="not a sub-resource"):
        worker.sign(
            parent_credential=grant, action="read", target="reports-api", resource="secrets/keys"
        )
