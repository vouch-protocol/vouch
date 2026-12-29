"""The real OS vault of this computer: the macOS Keychain, Windows DPAPI, or
systemd-creds or the Secret Service on Linux.

These tests write to the real vault, so they run only with
VOUCH_TEST_REAL_VAULT=1. Every other test uses the stand-in vault of
test-vectors/fake-vault. The home folder is still the test's own, so
``~/.vouch`` is never touched, and every lock a test puts in the vault is
taken out again.
"""

import json
import os

import pytest

from vouch.keys import KeyManager, generate_identity
from vouch.keys import vault

pytestmark = pytest.mark.skipif(
    os.environ.get("VOUCH_TEST_REAL_VAULT") != "1",
    reason="writes to the real OS vault; set VOUCH_TEST_REAL_VAULT=1 to run it",
)


@pytest.fixture
def real_vault(monkeypatch):
    """Undo the stand-in vault the test home gives: no VOUCH_VAULT, and PATH
    without the stand-in tools."""
    monkeypatch.delenv("VOUCH_VAULT", raising=False)
    kept = [
        folder
        for folder in os.environ.get("PATH", "").split(os.pathsep)
        if not folder.endswith(".fake-vault")
    ]
    monkeypatch.setenv("PATH", os.pathsep.join(kept))


def test_the_real_vault_keeps_a_lock_and_gives_it_back(real_vault):
    km = KeyManager()
    pair = generate_identity(post_quantum=True)
    try:
        how = km.save_identity(pair)
    except vault.NoVaultError as e:
        pytest.skip(f"this computer has no OS vault ({e})")
    with open(km._get_filename(pair.did)) as f:
        params = json.load(f)["kdf"]["params"]
    try:
        assert how.startswith("locked by "), how
        again = km.load_identity(pair.did)
        assert again.private_key_jwk == pair.private_key_jwk
        assert again.mldsa44_keypair() == pair.mldsa44_keypair()
    finally:
        vault.forget(params)
