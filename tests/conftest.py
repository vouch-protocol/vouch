"""
Shared pytest fixtures for Vouch Protocol tests.
"""

from pathlib import Path

import pytest
from jwcrypto import jwk

import _classical
import _own_home

from vouch import Signer, Verifier, generate_identity, KeyPair
from vouch.profiles.reputation.auditor import Auditor
from vouch.tools.cache import MemoryCache
from vouch.replay import MemoryReplayStore


def pytest_configure(config):
    """Note the real Vouch Protocol folders before any test runs, and start the
    run with no audit trail in the repository folder: a guard whose rules are
    written in code records there, so each run would add to the last one."""
    _own_home.note_real_folders(config)
    config.addinivalue_line(
        "markers",
        "post_quantum_default: run with the real post-quantum defaults (see tests/_classical.py)",
    )
    repo = Path(__file__).resolve().parents[1]
    if not hasattr(config, "workerinput") and Path.cwd().resolve() == repo:
        for name in ("vouch-audit.jsonl", "vouch-audit.jsonl.lock"):
            (repo / name).unlink(missing_ok=True)


def pytest_sessionfinish(session, exitstatus):
    """Fail the run if a test wrote to a real Vouch Protocol folder."""
    _own_home.check_real_folders(session)


@pytest.fixture(autouse=True)
def _ed25519_alone_unless_marked(request, monkeypatch):
    """Tests about something else sign with Ed25519 alone and verify with the
    opt-out (see ``tests/_classical.py``). A test marked
    ``post_quantum_default`` runs with the real defaults."""
    if request.node.get_closest_marker("post_quantum_default") is None:
        _classical.apply(monkeypatch)


@pytest.fixture(autouse=True)
def _own_home_folder(tmp_path_factory, monkeypatch):
    """Each test gets a home folder of its own (see ``tests/_own_home.py``)."""
    yield _own_home.give_own_home(str(tmp_path_factory.mktemp("home")), monkeypatch)


@pytest.fixture(autouse=True)
def _fresh_replay_store():
    """Each test starts with an empty process-wide replay store, so a vector
    credential one test accepted is not "already used" in the next test.
    Inside one test, a second presentation is still refused."""
    import vouch.verifier as verifier_module

    verifier_module._process_store = None
    yield
    verifier_module._process_store = None


@pytest.fixture(autouse=True)
def _fresh_limit_store(monkeypatch):
    """Each test starts with an empty process-wide limit store, so what one
    test spends is not on the next test's total. Inside one test, two
    verifiers of one budget still share it."""
    from vouch import limit_store
    from vouch.profiles.governor import authority

    monkeypatch.setattr(limit_store, "_default_store", None)
    monkeypatch.setattr(authority, "_CANCEL_NOT_STORED", {})


@pytest.fixture(autouse=True)
def _fresh_did_webvh_memory(monkeypatch):
    """Each test starts with an empty did:webvh version record and state
    cache. The vector logs come from fixed seeds, so the same DID appears in
    many tests with different logs; inside one test both still apply."""
    from vouch.did import webvh as did_webvh

    monkeypatch.setattr(did_webvh, "DEFAULT_RECORD", did_webvh.MemoryVersionRecord())
    monkeypatch.setattr(did_webvh, "_STATES", did_webvh._StateCache())


@pytest.fixture(autouse=True)
def _fresh_media_server_options():
    """The media server's flags (``vouch.servers.media.config.configure``)
    never carry from one test into the next."""
    import sys

    yield
    config = sys.modules.get("vouch.servers.media.config")
    if config is not None:
        config.configure()


@pytest.fixture(autouse=True)
def _fresh_identity_answer():
    """No test starts with the identity an earlier test's call found, or with
    why one found none: a test that stubs the look out still gets a reason of
    its own."""
    from vouch import autosign

    autosign.reset_default_signer()
    autosign._USED.set(None)
    yield


def _real_check():
    from vouch import _person

    return _person._a_person_is_here


#: Kept before any test stands in for it.
_A_PERSON_IS_HERE = _real_check()


@pytest.fixture(autouse=True)
def _no_unsigned_setting(monkeypatch, tmp_path_factory):
    """No test reads the real /etc/vouch: signed calls that cannot be signed
    are refused unless a test says otherwise, and each warning is new in each
    test. No test asks the person running the tests to make an identity, even
    under ``pytest -s`` at a terminal: the tests of that question run on a
    terminal of their own."""
    import threading

    from vouch import _person

    missing = str(tmp_path_factory.getbasetemp() / "no-such-folder" / "etc-vouch")
    monkeypatch.setattr(_person, "ADMIN_FOLDER", missing)
    monkeypatch.setattr(_person, "_WARNED", set())
    monkeypatch.setattr(_person, "_MORE_SAID", None)
    monkeypatch.setattr(_person, "_ASKED", threading.Lock())
    monkeypatch.setattr(_person, "_a_person_is_here", lambda: False)


@pytest.fixture
def a_person_is_here():
    """The real check of whether a person is at the terminal, which every
    other test sees as False."""
    return _A_PERSON_IS_HERE


@pytest.fixture
def keypair() -> KeyPair:
    """Generate a fresh keypair for testing."""
    return generate_identity(domain="test-agent.example.com")


@pytest.fixture
def signer(keypair: KeyPair) -> Signer:
    """Create a Signer instance with test keys."""
    return Signer(private_key=keypair.private_key_jwk, did=keypair.did)


@pytest.fixture
def auditor_keypair() -> tuple:
    """Generate keypair for auditor testing."""
    key = jwk.JWK.generate(kty="OKP", crv="Ed25519")
    return key.export_private(), key.export_public()


@pytest.fixture
def auditor(auditor_keypair: tuple) -> Auditor:
    """Create an Auditor instance for testing."""
    private_key, _ = auditor_keypair
    return Auditor(private_key_json=private_key, issuer_did="did:web:test-authority.example.com")


@pytest.fixture
def memory_cache() -> MemoryCache:
    """Create a memory cache for testing."""
    return MemoryCache(max_size=100, default_ttl=60)


@pytest.fixture
def nonce_tracker() -> MemoryReplayStore:
    """Create a nonce tracker for testing."""
    return MemoryReplayStore(max_size=1000)


@pytest.fixture
def sample_payload() -> dict:
    """Sample payload for signing tests."""
    return {"action": "read_database", "target": "users_table", "scope": ["read", "list"]}


@pytest.fixture
def expired_signer(keypair: KeyPair) -> Signer:
    """Create a Signer that produces expired tokens."""
    return Signer(
        private_key=keypair.private_key_jwk,
        did=keypair.did,
        default_expiry_seconds=-60,  # Already expired
    )
