"""
The Python keystore opens identity files written by the TypeScript SDK.

The files under packages/sdk-ts/tests/fixtures/keystore/ts-*.json were written
once by the TypeScript EncryptedFileKeyStore (make-ts-fixtures.ts in that
folder). Each must load with KeyManager and give back the same keys the
TypeScript side saved, and a credential signed with them must verify.
"""

import base64
import hashlib
import json
import os
import shutil

import pytest

from vouch.keys import MLDSA44, KeyManager

FIXTURES = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..",
    "packages",
    "sdk-ts",
    "tests",
    "fixtures",
    "keystore",
)
INTENT = {"action": "read.file", "target": "report", "resource": "https://api.example.com/r/1"}


def _expected():
    with open(os.path.join(FIXTURES, "ts-identity.json")) as f:
        return json.load(f)


def _load(tmp_path, name, which, locked):
    expected = _expected()
    identity = expected[which]
    km = KeyManager(str(tmp_path))
    shutil.copy(os.path.join(FIXTURES, name), km._get_filename(identity["did"]))
    os.chmod(km._get_filename(identity["did"]), 0o600)
    keys = km.load_identity(identity["did"], expected["passphrase"] if locked else None)
    return keys, identity


CASES = [
    ("ts-unlocked.json", "main", False),
    ("ts-locked.json", "main", True),
    ("ts-locked-unicode.json", "unicode", True),
]


@pytest.mark.parametrize("name,which,locked", CASES)
def test_a_typescript_identity_file_opens_with_the_same_keys(tmp_path, name, which, locked):
    keys, identity = _load(tmp_path, name, which, locked)

    assert keys.did == identity["did"]
    assert keys.private_key_jwk == identity["private_key_jwk"]
    assert keys.public_key_jwk == identity["public_key_jwk"]
    seed = base64.urlsafe_b64decode(json.loads(keys.private_key_jwk)["d"] + "==")
    assert seed.hex() == identity["ed25519_seed_hex"]
    pq = keys.key_for(MLDSA44)
    assert pq is not None
    assert pq.id == "#key-2"
    # The ML-DSA key is written in base64url ("u"), as in the W3C draft.
    assert identity["mldsa_public_key"].startswith("u")
    assert pq.public_key == identity["mldsa_public_key"]
    assert hashlib.sha256(pq.private_key).hexdigest() == identity["mldsa44_private_key_sha256"]


def test_a_typescript_locked_file_needs_its_passphrase(tmp_path):
    from vouch.keys import IdentityLockedError, WrongPasswordError

    identity = _expected()["main"]
    km = KeyManager(str(tmp_path))
    shutil.copy(os.path.join(FIXTURES, "ts-locked.json"), km._get_filename(identity["did"]))
    os.chmod(km._get_filename(identity["did"]), 0o600)
    with pytest.raises(IdentityLockedError):
        km.load_identity(identity["did"])
    with pytest.raises(WrongPasswordError):
        km.load_identity(identity["did"], "not the passphrase")


@pytest.mark.parametrize("name,which,locked", CASES)
def test_typescript_keys_sign_credentials_that_verify(tmp_path, name, which, locked):
    pytest.importorskip("pqcrypto.sign.ml_dsa_44", reason="post-quantum package not installed")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from vouch.crypto import data_integrity_hybrid, multikey
    from vouch.signer import Signer

    keys, identity = _load(tmp_path, name, which, locked)
    signer = Signer.from_keypair(keys)
    credential = signer.sign_post_quantum(INTENT)

    ed_public = multikey.decode(signer.get_public_key_multikey())[1]
    pq_public = multikey.decode(identity["mldsa_public_key"])[1]
    assert data_integrity_hybrid.verify_dual(
        credential,
        ed25519_public_key=Ed25519PublicKey.from_public_bytes(ed_public),
        mldsa_public_key=pq_public,
    )


def _as_base58(multikey_text: str) -> str:
    """The same ML-DSA key written in base58btc ("z"), the retired spelling."""
    from vouch.crypto import multikey

    if multikey_text.startswith("z"):
        return multikey_text
    body = multikey_text[1:]
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    return "z" + multikey._b58encode(raw)


def test_a_typescript_file_with_a_base58_mldsa_key_is_refused(tmp_path):
    from vouch.crypto.multikey import REASON_PQ_KEY_NOT_BASE64URL
    from vouch.keys import IdentityDamagedError

    identity = _expected()["main"]
    with open(os.path.join(FIXTURES, "ts-unlocked.json")) as f:
        saved = json.load(f)
    (row,) = [row for row in saved["keys"] if row["id"] == "#key-2"]
    row["public_key"] = _as_base58(row["public_key"])
    km = KeyManager(str(tmp_path))
    with open(km._get_filename(identity["did"]), "w") as f:
        json.dump(saved, f)
    os.chmod(km._get_filename(identity["did"]), 0o600)
    with pytest.raises(IdentityDamagedError) as refused:
        km.load_identity(identity["did"])
    assert REASON_PQ_KEY_NOT_BASE64URL in str(refused.value)
