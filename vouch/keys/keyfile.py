"""
The key file: the one format a signing key travels in.

A key file is a small JSON object that names the identity (``id``, a DID) and
lists its keys as W3C Multikey verification methods, each carrying its secret
half in ``secretKeyMultibase``::

    {
      "id": "did:web:agent.example.com",
      "verificationMethod": [
        {"id": "did:web:agent.example.com#key-1", "type": "Multikey",
         "controller": "did:web:agent.example.com",
         "publicKeyMultibase": "z6Mk...", "secretKeyMultibase": "z3u2..."},
        {"id": "did:web:agent.example.com#key-2", "type": "Multikey", ...}
      ]
    }

The Ed25519 key (``#key-1``) is required; the ML-DSA-44 key (``#key-2``) is
optional and makes the post-quantum proof set possible. Public keys use the
same Multikey encoding the protocol already uses in DID documents; secret
keys use the ``ed25519-priv`` (0x1300) and ``mldsa-44-priv`` (0x1317)
multicodecs. The sidecar's ``--key`` reads this file, and a keyring entry
(``--key keyring:<name>``) holds the same text.

Older key files (a private Ed25519 JWK, or an identity file copied out of the
keystore) are not read here. ``vouch keys convert`` turns one into a key file,
once and on purpose.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import multikey

ED25519_SECRET_SIZE = 32
MLDSA44_SECRET_SIZE = 2560

# The keyring service a key file is saved under; the account is the DID.
# `vouch.keys.store.KeyringKeyStore`, `vouch keys convert --to-keyring` and the
# sidecar's --key keyring:<did> all use it.
KEYRING_SERVICE = "vouch-protocol"

# The old signing daemon's keyring entry: one PEM private key.
BRIDGE_KEYRING_SERVICE = "vouch-protocol"
BRIDGE_KEYRING_ACCOUNT = "private_key"

_TOP_MEMBERS = {"@context", "id", "verificationMethod"}
_METHOD_MEMBERS = {"id", "type", "controller", "publicKeyMultibase", "secretKeyMultibase"}

_OLDER_FORMAT = (
    "this is an older key file (a JWK or an identity file); convert it once with "
    "`vouch keys convert <file> --out <new file>`"
)


class KeyFileError(ValueError):
    """A key file that cannot be used, with the reason."""


@dataclass
class KeyFile:
    """An identity's keys as a key file holds them."""

    did: str
    ed25519_seed: bytes = field(repr=False)
    # The ML-DSA-44 key as raw (public, secret) bytes, or None.
    mldsa44: Optional[Tuple[bytes, bytes]] = field(default=None, repr=False)

    def ed25519_public(self) -> bytes:
        return _ed25519_public(self.ed25519_seed)

    def private_jwk(self) -> str:
        """The Ed25519 key as the private JWK `vouch.Signer` takes."""
        from vouch.keys import _ed25519_jwk_pair

        return _ed25519_jwk_pair(self.ed25519_seed)[0]


def _ed25519_public(seed: bytes) -> bytes:
    return (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def encode_secret(algorithm: str, raw: bytes) -> str:
    """A secret key as a ``secretKeyMultibase`` value."""
    if algorithm == "Ed25519" and len(raw) == ED25519_SECRET_SIZE:
        return "z" + multikey._b58encode(multikey.ED25519_PRIV_PREFIX + raw)
    if algorithm == "ML-DSA-44" and len(raw) == MLDSA44_SECRET_SIZE:
        return "z" + multikey._b58encode(multikey.MLDSA44_PRIV_PREFIX + raw)
    raise KeyFileError(f"cannot encode a {len(raw)}-byte {algorithm} secret key")


def decode_secret(value: Any) -> Tuple[str, bytes]:
    """Read a ``secretKeyMultibase`` value: (algorithm, raw secret key)."""
    if not isinstance(value, str) or not value.startswith("z"):
        raise KeyFileError("secretKeyMultibase must use base58btc encoding (z-prefix)")
    if len(value) > multikey.MAX_BASE58_LEN:
        raise KeyFileError("secretKeyMultibase is too long")
    try:
        raw = multikey._b58decode(value[1:])
    except ValueError:
        raise KeyFileError("secretKeyMultibase is not base58btc") from None
    for prefix, algorithm, size in (
        (multikey.ED25519_PRIV_PREFIX, "Ed25519", ED25519_SECRET_SIZE),
        (multikey.MLDSA44_PRIV_PREFIX, "ML-DSA-44", MLDSA44_SECRET_SIZE),
    ):
        if raw.startswith(prefix):
            body = raw[len(prefix) :]
            if len(body) != size:
                raise KeyFileError(
                    f"an {algorithm} secret key is {size} bytes, this one is {len(body)}"
                )
            return algorithm, body
    if raw.startswith(multikey.ED25519_PUB_PREFIX) or raw.startswith(multikey.MLDSA44_PUB_PREFIX):
        raise KeyFileError("secretKeyMultibase carries a public key, not a secret key")
    raise KeyFileError("secretKeyMultibase carries an unknown key type")


def dumps(keys: KeyFile) -> str:
    """Write a key file's JSON text."""
    if not isinstance(keys.did, str) or not keys.did.startswith("did:"):
        raise KeyFileError("a key file names its identity with a DID")
    methods: List[Dict[str, str]] = [
        {
            "id": f"{keys.did}#key-1",
            "type": "Multikey",
            "controller": keys.did,
            "publicKeyMultibase": multikey.encode_ed25519_public(keys.ed25519_public()),
            "secretKeyMultibase": encode_secret("Ed25519", keys.ed25519_seed),
        }
    ]
    if keys.mldsa44 is not None:
        public, secret = keys.mldsa44
        methods.append(
            {
                "id": f"{keys.did}#key-2",
                "type": "Multikey",
                "controller": keys.did,
                "publicKeyMultibase": multikey.encode_mldsa44_public(public),
                "secretKeyMultibase": encode_secret("ML-DSA-44", secret),
            }
        )
    return json.dumps({"id": keys.did, "verificationMethod": methods}, indent=2) + "\n"


def loads(text: str) -> KeyFile:
    """Read and check a key file's JSON text.

    Raises:
      KeyFileError: the text is not a key file, or a key in it does not hold
        together (a public half that is not its secret half's, a key in the
        wrong slot, a second key of one type).
    """
    from vouch.keys import _JSONProblem, _load_json_text

    try:
        data = _load_json_text(text, unique_members=True)
    except _JSONProblem as problem:
        raise KeyFileError(f"the key file is not valid JSON: {problem}") from None
    if not isinstance(data, dict):
        raise KeyFileError("the key file must be a JSON object")
    if "verificationMethod" not in data and any(
        name in data for name in ("kty", "d", "private_key", "public_key", "encrypted")
    ):
        raise KeyFileError(_OLDER_FORMAT)
    unknown = sorted(set(data) - _TOP_MEMBERS)
    if unknown:
        raise KeyFileError(f"the key file has an unknown member {unknown[0]!r}")
    did = data.get("id")
    if not isinstance(did, str) or not did.startswith("did:"):
        raise KeyFileError('the key file must name its identity: "id" is a DID')
    methods = data.get("verificationMethod")
    if not isinstance(methods, list) or not methods:
        raise KeyFileError(
            'the key file\'s "verificationMethod" must be a list of Multikey objects'
        )
    seed: Optional[bytes] = None
    pq: Optional[Tuple[bytes, bytes]] = None
    for number, method in enumerate(methods, 1):
        try:
            seed, pq = _read_method(did, method, seed, pq)
        except KeyFileError as e:
            raise KeyFileError(f"key {number} of the key file: {e}") from None
    if seed is None:
        raise KeyFileError("the key file holds no Ed25519 key (#key-1)")
    return KeyFile(did=did, ed25519_seed=seed, mldsa44=pq)


def _read_method(
    did: str,
    method: Any,
    seed: Optional[bytes],
    pq: Optional[Tuple[bytes, bytes]],
) -> Tuple[Optional[bytes], Optional[Tuple[bytes, bytes]]]:
    if not isinstance(method, dict):
        raise KeyFileError("it is not an object")
    unknown = sorted(set(method) - _METHOD_MEMBERS)
    if unknown:
        raise KeyFileError(f"unknown member {unknown[0]!r}")
    if method.get("type") != "Multikey":
        raise KeyFileError('its "type" must be "Multikey"')
    if method.get("controller") != did:
        raise KeyFileError(f"its controller is not {did}")
    algorithm, raw = decode_secret(method.get("secretKeyMultibase"))
    public_text = method.get("publicKeyMultibase")
    if algorithm == "Ed25519":
        if seed is not None:
            raise KeyFileError("the key file holds two Ed25519 keys")
        if method.get("id") != f"{did}#key-1":
            raise KeyFileError(f"the Ed25519 key's id must be {did}#key-1")
        if public_text != multikey.encode_ed25519_public(_ed25519_public(raw)):
            raise KeyFileError("its publicKeyMultibase does not match its secret key")
        return raw, pq
    if pq is not None:
        raise KeyFileError("the key file holds two ML-DSA-44 keys")
    if method.get("id") != f"{did}#key-2":
        raise KeyFileError(f"the ML-DSA-44 key's id must be {did}#key-2")
    try:
        public = multikey.decode(public_text)[1] if isinstance(public_text, str) else b""
    except ValueError:
        public = b""
    if len(public) != multikey.PUBLIC_KEY_LENGTHS["ML-DSA-44"] or not _mldsa44_pair(public, raw):
        raise KeyFileError("its publicKeyMultibase does not match its secret key")
    return seed, (public, raw)


def _mldsa44_pair(public: bytes, secret: bytes) -> bool:
    """True when the ML-DSA-44 secret key signs what the public key checks."""
    from vouch.crypto.data_integrity_hybrid import _import_pqcrypto, _mldsa44_verify

    ml_dsa_44 = _import_pqcrypto()
    message = b"vouch key file check"
    try:
        signature = ml_dsa_44.sign(secret, message)
    except Exception:
        return False
    return _mldsa44_verify(ml_dsa_44, public, message, bytes(signature))


def load(path: str) -> KeyFile:
    """Read a key file from disk (a link, as in a Kubernetes Secret volume, is
    followed)."""
    from vouch.keys import IdentityDamagedError, _read_json_file

    try:
        data = _read_json_file(path, follow_links=True)
    except IdentityDamagedError as e:
        raise KeyFileError(f"the key file is damaged: {e}") from None
    return loads(json.dumps(data))


def save(path: str, keys: KeyFile) -> None:
    """Write a key file readable only by its owner. An existing file is never
    replaced."""
    text = dumps(keys)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def from_key_pair(pair: Any, did: Optional[str] = None) -> KeyFile:
    """A key file for a `vouch.keys.KeyPair` (an identity from the keystore, an
    identity file, or a bare JWK given a DID)."""
    from vouch.keys import _load_json_text, _strict_b64url

    chosen = did or pair.did
    if pair.did and did and did != pair.did:
        raise KeyFileError(f"the key is for {pair.did}, but --did is {did}")
    if not chosen:
        raise KeyFileError("this key does not name its identity: pass --did")
    seed = _strict_b64url(_load_json_text(pair.private_key_jwk)["d"])
    return KeyFile(did=chosen, ed25519_seed=seed, mldsa44=pair.mldsa44_keypair())


def from_pem(pem: str, did: Optional[str] = None) -> KeyFile:
    """A key file for a PEM Ed25519 private key, as the old signing daemon kept
    in the keyring. Without ``did`` the identity is the key's did:key."""
    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyFileError("the PEM key is not an Ed25519 key")
    seed = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    chosen = did or "did:key:" + multikey.encode_ed25519_public(_ed25519_public(seed))
    return KeyFile(did=chosen, ed25519_seed=seed)


def to_key_pair(keys: KeyFile) -> Any:
    """The `vouch.keys.KeyPair` for a key file, the form `vouch.Signer` and the
    keystore take."""
    from vouch.keys import MLDSA44, MLDSA44_KEY_ID, KeyPair, StoredKey, _ed25519_jwk_pair

    private_jwk, public_jwk = _ed25519_jwk_pair(keys.ed25519_seed)
    rows = []
    if keys.mldsa44 is not None:
        public, secret = keys.mldsa44
        rows.append(
            StoredKey(
                id=MLDSA44_KEY_ID,
                alg=MLDSA44,
                public_key=multikey.encode_mldsa44_public(public),
                private_key=secret,
            )
        )
    return KeyPair(
        private_key_jwk=private_jwk, public_key_jwk=public_jwk, did=keys.did, additional_keys=rows
    )
