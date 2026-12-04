"""A new agent identity gets its lineage file when it is created.

Before 4.0 the lineage file appeared only on the first heartbeat session, so
an agent that lost it could not be told from one that never had it. Creating
the identity now records that its session chain starts at "genesis".
"""

from __future__ import annotations

import types

import pytest

from vouch import cli
from vouch.keys import IdentityExistsError, KeyManager, generate_identity
from vouch.heartbeat.lineage import AgentLineageStore


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    directory = tmp_path / "keys"
    directory.mkdir()
    orig_init = KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=str(directory): orig_init(self, str(directory))
    )
    for name in ("VOUCH_PRIVATE_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_KEYSTORE"):
        monkeypatch.delenv(name, raising=False)
    return directory


def _lineage(km: KeyManager, did: str) -> AgentLineageStore:
    return AgentLineageStore(did, km.lineage_dir())


def test_create_identity_starts_the_lineage_at_genesis(keystore):
    km = KeyManager()
    identity = generate_identity(domain="agent.example.com")
    km.create_identity(identity)
    store = _lineage(km, identity.did)
    try:
        assert store.data.get("exists")
        assert store.known
        assert store.starts_at_genesis
    finally:
        store.close()


def test_a_refused_create_leaves_the_existing_lineage_alone(keystore):
    km = KeyManager()
    identity = generate_identity(domain="agent.example.com")
    km.create_identity(identity)
    store = _lineage(km, identity.did)
    store.data["head"] = "urn:uuid:session-1"
    store._save()
    store.close()
    with pytest.raises(IdentityExistsError):
        km.create_identity(identity)
    again = _lineage(km, identity.did)
    try:
        assert again.head == "urn:uuid:session-1"
    finally:
        again.close()


def test_start_lineage_keeps_an_existing_file(keystore):
    km = KeyManager()
    did = "did:web:kept.example.com"
    store = AgentLineageStore(did, km.lineage_dir())
    store.data["head"] = "urn:uuid:earlier"
    store._save()
    store.close()
    km.start_lineage(did)
    again = _lineage(km, did)
    try:
        assert again.head == "urn:uuid:earlier"
        assert not again.data.get("genesis")
    finally:
        again.close()


def test_vouch_init_makes_the_lineage_file(keystore):
    rc = cli.cmd_init(types.SimpleNamespace(domain=None, env=False, yes=True, did=None))
    assert rc == 0
    km = KeyManager()
    (did,) = [entry["did"] for entry in km.list_identities()]
    store = _lineage(km, did)
    try:
        assert store.starts_at_genesis
    finally:
        store.close()


def test_the_default_keystore_uses_the_heartbeat_lineage_folder():
    from vouch.keys import KEYS_DIR
    from vouch.heartbeat.lineage import default_lineage_dir

    default_keystore = types.SimpleNamespace(key_dir=KEYS_DIR)
    assert KeyManager.lineage_dir(default_keystore) == default_lineage_dir()
