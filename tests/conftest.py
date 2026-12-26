"""
Shared pytest fixtures for Vouch Protocol tests.
"""

import os
import sys
from pathlib import Path

import pytest
from jwcrypto import jwk

from vouch import Signer, Verifier, generate_identity, KeyPair
from vouch.profiles.reputation.auditor import Auditor
from vouch.tools.cache import MemoryCache
from vouch.replay import MemoryNonceTracker


#: The settings that would point a test at a real identity, key or policy.
_PERSONAL_SETTINGS = (
    "VOUCH_DIR",
    "VOUCH_KEY",
    "VOUCH_DID",
    "VOUCH_KEY_PASSPHRASE",
    "VOUCH_POLICY",
    "VOUCH_GRANT",
)


#: The home folder the run started with, read before any test changes it.
_FIRST_HOME = os.environ.get("HOME") or os.path.expanduser("~")

#: Build tools' own folders under the home folder.
_TOOL_CACHES = (
    ("CARGO_HOME", ".cargo"),
    ("RUSTUP_HOME", ".rustup"),
    ("GOPATH", "go"),
    ("GOCACHE", os.path.join(".cache", "go-build")),
    ("npm_config_cache", ".npm"),
)


def _vouch_folder_listing(home: str) -> dict:
    """Every file and folder under ``home/.vouch``, with its size and time."""
    found = {}
    for root, folders, files in os.walk(os.path.join(home, ".vouch")):
        for name in folders + files:
            path = os.path.join(root, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            found[path] = (st.st_size, st.st_mtime_ns)
    return found


def pytest_configure(config):
    """Note the real home folder's ``.vouch`` before any test runs."""
    if not hasattr(config, "workerinput"):
        home = os.environ.get("HOME") or os.path.expanduser("~")
        config._vouch_real_home = (home, _vouch_folder_listing(home))


def pytest_sessionfinish(session, exitstatus):
    """Fail the run if a test wrote to the real home folder's ``.vouch``."""
    noted = getattr(session.config, "_vouch_real_home", None)
    if noted is None:
        return
    home, before = noted
    after = _vouch_folder_listing(home)
    changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    if changed:
        sys.stderr.write(
            "\nA test wrote to the real home folder's .vouch, which every test must "
            "leave alone:\n" + "\n".join("  " + p for p in changed[:20]) + "\n"
        )
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture(autouse=True)
def _own_home(tmp_path_factory, monkeypatch):
    """Each test gets a home folder of its own, so nothing it saves reaches
    the real ``~/.vouch``, ``~/.ssh`` or ``~/.config``. Programs a test starts
    inherit it. Code that finds home without HOME (the account entry, ``~``
    and ``Path.home()``) finds it too, and the settings that would point at a
    real identity are unset."""
    import pwd

    home = str(tmp_path_factory.mktemp("home"))
    # Build tools keep their caches where they were, so a test that runs cargo,
    # go or npm needs no download. Only Vouch Protocol's own files move.
    first = _FIRST_HOME
    for name, folder in _TOOL_CACHES:
        where = os.path.join(first, folder)
        if name not in os.environ and os.path.isdir(where):
            monkeypatch.setenv(name, where)
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    monkeypatch.setenv("XDG_CONFIG_HOME", os.path.join(home, ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", os.path.join(home, ".local", "share"))
    for name in _PERSONAL_SETTINGS:
        monkeypatch.delenv(name, raising=False)

    real_getpwuid, real_getpwnam = pwd.getpwuid, pwd.getpwnam

    def current_home():
        # A test may move HOME again; it then counts, as it would for real.
        return os.environ.get("HOME") or home

    def with_own_home(entry):
        if entry.pw_uid != os.getuid():
            return entry
        fields = list(entry)
        # The account entry stays put when a test moves HOME, as it does for real.
        fields[5] = home
        return pwd.struct_passwd(fields)

    monkeypatch.setattr(pwd, "getpwuid", lambda uid: with_own_home(real_getpwuid(uid)))
    monkeypatch.setattr(pwd, "getpwnam", lambda name: with_own_home(real_getpwnam(name)))
    real_expanduser = os.path.expanduser

    def expanduser(path):
        text = os.fspath(path)
        tilde = "~" if isinstance(text, str) else b"~"
        if text == tilde or text[:2] in (tilde + "/", tilde + os.sep):
            given = current_home() if isinstance(text, str) else os.fsencode(current_home())
            return given + text[1:]
        return real_expanduser(path)

    monkeypatch.setattr(os.path, "expanduser", expanduser)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: cls(current_home())))

    # Folders read once at import, while the run's own HOME was set.
    from vouch import keys

    vouch_dir = os.path.join(home, ".vouch")
    monkeypatch.setattr(keys, "VOUCH_DIR", vouch_dir)
    monkeypatch.setattr(keys, "KEYS_DIR", os.path.join(vouch_dir, "keys"))
    monkeypatch.setattr(
        keys.KeyManager.__init__, "__defaults__", (os.path.join(vouch_dir, "keys"),)
    )
    onboard = sys.modules.get("vouch.tools.onboard")
    if onboard is not None:
        monkeypatch.setattr(onboard, "STATE_PATH", Path(vouch_dir) / "onboarding.json")
    cli = sys.modules.get("vouch.cli")
    if cli is not None and hasattr(cli, "SSH_KEY_PATH"):
        monkeypatch.setattr(cli, "SSH_KEY_PATH", Path(home) / ".ssh" / "vouch_signing.pub")
        monkeypatch.setattr(cli, "PRIVATE_KEY_PATH", Path(home) / ".ssh" / "vouch_signing")
    yield home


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
    """No test starts with why an earlier test's call found no signer: a test
    that stubs the look out still gets a reason of its own."""
    from vouch import autosign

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
def nonce_tracker() -> MemoryNonceTracker:
    """Create a nonce tracker for testing."""
    return MemoryNonceTracker(max_size=1000)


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
