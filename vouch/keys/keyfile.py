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

The Ed25519 key (``#key-1``) is required; the ML-DSA key (``#key-2``, of any
level) is optional and makes the post-quantum proof set possible. An SLH-DSA-SHA2-128s
key (``#key-3``) is optional too, and adds its proof to the set. Public keys
use the same Multikey encoding the protocol already uses in DID documents;
secret keys use the ``ed25519-priv`` (0x1300), ``mldsa-44-priv`` (0x1317),
``mldsa-65-priv`` (0x1318), ``mldsa-87-priv`` (0x1319) and
``slhdsa-sha2-128s-priv`` (0x131d) multicodecs. The Ed25519 key is base58btc
(``z``); the ML-DSA and SLH-DSA keys are base64url (``u``), as the W3C
Quantum-Resistant Cryptosuites draft writes them. The sidecar's ``--key`` reads
this file, and a keyring entry (``--key keyring:<name>``) holds the same text.

Older key files (a private Ed25519 JWK, or an identity file copied out of the
keystore) are not read here. ``vouch keys convert`` turns one into a key file,
once and on purpose.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.crypto import multikey

ED25519_SECRET_SIZE = 32
MLDSA44_SECRET_SIZE = 2560
SLHDSA128_SECRET_SIZE = 64

# The keyring service a key file is saved under; the account is the DID.
# `vouch.keys.store.KeyringKeyStore`, `vouch keys convert --to-keyring` and the
# sidecar's --key keyring:<did> all use it.
KEYRING_SERVICE = "vouch-protocol"

# The old signing daemon's keyring entry: one PEM private key.
BRIDGE_KEYRING_SERVICE = "vouch-protocol"
BRIDGE_KEYRING_ACCOUNT = "private_key"

_TOP_MEMBERS = ("@context", "id", "verificationMethod")
_METHOD_MEMBERS = ("id", "type", "controller", "publicKeyMultibase", "secretKeyMultibase")
#: A member name short and plain enough to repeat in an error.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_@-]{1,20}")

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
    # The ML-DSA key (of any level) as raw (public, secret) bytes, or None.
    mldsa: Optional[Tuple[bytes, bytes]] = field(default=None, repr=False)
    # The SLH-DSA-SHA2-128s key as raw (public, secret) bytes, or None.
    slhdsa128: Optional[Tuple[bytes, bytes]] = field(default=None, repr=False)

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


def _secret_rule(op: str, request: Dict[str, Any]) -> Dict[str, Any]:
    """Run one secret-key rule of the core; a refusal is a KeyFileError with
    the reference's text."""
    from vouch import _corecall

    try:
        return _corecall.call_secret("proof_rules", dict(request, op=op))
    except (_corecall.CoreError, TypeError, ValueError) as exc:
        raise KeyFileError(_corecall.message(exc)) from None


def encode_secret(algorithm: str, raw: bytes) -> str:
    """A secret key as a ``secretKeyMultibase`` value."""
    if not isinstance(raw, (bytes, bytearray)):
        raise KeyFileError(f"cannot encode a {len(raw)}-byte {algorithm} secret key")
    answer = _secret_rule(
        "secretMultikeyEncode",
        {"algorithm": algorithm, "secretKey": base64.b64encode(bytes(raw)).decode("ascii")},
    )
    return answer["secretKeyMultibase"]


def decode_secret(value: Any) -> Tuple[str, bytes]:
    """Read a ``secretKeyMultibase`` value: (algorithm, raw secret key)."""
    answer = _secret_rule(
        "secretMultikeyDecode",
        {"secretKeyMultibase": value if isinstance(value, str) else None},
    )
    return answer["algorithm"], base64.b64decode(answer["secretKey"])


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
    if keys.mldsa is not None:
        public, secret = keys.mldsa
        methods.append(
            {
                "id": f"{keys.did}#key-2",
                "type": "Multikey",
                "controller": keys.did,
                "publicKeyMultibase": multikey.encode_mldsa_public(public),
                "secretKeyMultibase": encode_secret(
                    multikey.decode(multikey.encode_mldsa_public(public))[0], secret
                ),
            }
        )
    if keys.slhdsa128 is not None:
        public, secret = keys.slhdsa128
        methods.append(
            {
                "id": f"{keys.did}#key-3",
                "type": "Multikey",
                "controller": keys.did,
                "publicKeyMultibase": multikey.encode_slhdsa128_public(public),
                "secretKeyMultibase": encode_secret(multikey.SLHDSA128, secret),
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
    unknown = sorted(set(data) - set(_TOP_MEMBERS))
    if unknown:
        raise KeyFileError(
            f"the key file has an unknown member {unknown[0]!r}"
            if _plain_name(unknown[0])
            else f"the key file has a member it does not know. It takes: {', '.join(_TOP_MEMBERS)}"
        )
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
    slh: Optional[Tuple[bytes, bytes]] = None
    for number, method in enumerate(methods, 1):
        try:
            if _is_slhdsa128_method(method):
                slh = _read_slhdsa128_method(did, method, slh is not None)
            else:
                seed, pq = _read_method(did, method, seed, pq)
        except KeyFileError as e:
            raise KeyFileError(f"key {number} of the key file: {e}") from None
    if seed is None:
        raise KeyFileError("the key file holds no Ed25519 key (#key-1)")
    return KeyFile(did=did, ed25519_seed=seed, mldsa=pq, slhdsa128=slh)


#: The algorithm the core names for an SLH-DSA secret key.
_SLHDSA128_ALGORITHM = "SLH-DSA-SHA2-128s"


def _is_slhdsa128_method(method: Any) -> bool:
    """True for a method whose secret key is an SLH-DSA key, by its Multikey
    header. ML-DSA keys are written in base64url ("u") too, so the spelling
    does not tell them apart. A secret that cannot be read is not one: the
    other path says why, after the checks that come first."""
    secret = method.get("secretKeyMultibase") if isinstance(method, dict) else None
    if not isinstance(secret, str):
        return False
    try:
        return decode_secret(secret)[0] == _SLHDSA128_ALGORITHM
    except (KeyFileError, ValueError):
        return False


def _plain_name(name: str) -> bool:
    """Whether a member name may be repeated in an error. Any other is not:
    it may be a key pasted in the wrong place, and errors end up in logs."""
    return _PLAIN_NAME.fullmatch(name) is not None


def _unknown_in_key(name: str) -> str:
    """The error for a key that holds a member it does not know."""
    if _plain_name(name):
        return f"unknown member {name!r}"
    return f"it has a member it does not know. A key takes: {', '.join(_METHOD_MEMBERS)}"


def _named(did: str, slot: Optional[str] = None) -> str:
    """The key file's DID (with ``#slot``) for an error, or words for it when
    the DID is long or holds odd characters: errors end up in logs, and a key
    may have been pasted in the wrong place."""
    from vouch.verifier import showable_did

    if not showable_did(did):
        return "the key file's DID" + ("" if slot is None else f" with #{slot} after it")
    return did if slot is None else f"{did}#{slot}"


def _read_slhdsa128_method(
    did: str, method: Dict[str, Any], have_one: bool = False
) -> Tuple[bytes, bytes]:
    unknown = sorted(set(method) - set(_METHOD_MEMBERS))
    if unknown:
        raise KeyFileError(_unknown_in_key(unknown[0]))
    if method.get("type") != "Multikey":
        raise KeyFileError('its "type" must be "Multikey"')
    if method.get("controller") != did:
        raise KeyFileError(f"its controller is not {_named(did)}")
    _algorithm, secret = decode_secret(method.get("secretKeyMultibase"))
    if have_one:
        raise KeyFileError("the key file holds two SLH-DSA keys")
    if method.get("id") != f"{did}#key-3":
        raise KeyFileError(f"the SLH-DSA key's id must be {_named(did, 'key-3')}")
    from vouch.crypto.data_integrity_hybrid import slhdsa128_public_key

    try:
        public = slhdsa128_public_key(secret)
    except ValueError:
        raise KeyFileError("its secret key does not hold its own public key") from None
    if method.get("publicKeyMultibase") != multikey.encode_slhdsa128_public(public):
        raise KeyFileError("its publicKeyMultibase does not match its secret key")
    return public, secret


def _read_method(
    did: str,
    method: Any,
    seed: Optional[bytes],
    pq: Optional[Tuple[bytes, bytes]],
) -> Tuple[Optional[bytes], Optional[Tuple[bytes, bytes]]]:
    if not isinstance(method, dict):
        raise KeyFileError("it is not an object")
    unknown = sorted(set(method) - set(_METHOD_MEMBERS))
    if unknown:
        raise KeyFileError(_unknown_in_key(unknown[0]))
    if method.get("type") != "Multikey":
        raise KeyFileError('its "type" must be "Multikey"')
    if method.get("controller") != did:
        raise KeyFileError(f"its controller is not {_named(did)}")
    algorithm, raw = decode_secret(method.get("secretKeyMultibase"))
    public_text = method.get("publicKeyMultibase")
    if algorithm == "Ed25519":
        if seed is not None:
            raise KeyFileError("the key file holds two Ed25519 keys")
        if method.get("id") != f"{did}#key-1":
            raise KeyFileError(f"the Ed25519 key's id must be {_named(did, 'key-1')}")
        if public_text != multikey.encode_ed25519_public(_ed25519_public(raw)):
            raise KeyFileError("its publicKeyMultibase does not match its secret key")
        return raw, pq
    if pq is not None:
        raise KeyFileError("the key file holds two ML-DSA keys")
    if method.get("id") != f"{did}#key-2":
        raise KeyFileError(f"the ML-DSA key's id must be {_named(did, 'key-2')}")
    try:
        public_alg, public = (
            multikey.decode(public_text) if isinstance(public_text, str) else ("", b"")
        )
    except ValueError as e:
        if str(e) == multikey.REASON_PQ_KEY_NOT_BASE64URL:
            raise KeyFileError(str(e)) from None
        public_alg, public = "", b""
    if public_alg != algorithm or not _mldsa_pair(public, raw):
        raise KeyFileError("its publicKeyMultibase does not match its secret key")
    return seed, (public, raw)


def _mldsa_pair(public: bytes, secret: bytes) -> bool:
    """True when the ML-DSA secret key is the one key generation makes for
    the public key (both of one level). The Rust core checks it."""
    from vouch.crypto.mldsa_check import mldsa_keys_match

    return mldsa_keys_match(public, secret)


#: Why a key file that other users can read is refused.
KEY_FILE_READABLE = (
    "the key file can be read by other users, so it is not used; make it private with chmod 600"
)
#: Why a key file that others can change is refused.
KEY_FILE_WRITABLE = (
    "the key file can be changed by other users, so it is not used; make it private with chmod 600"
)


#: Why a key file owned by another user is refused.
KEY_FILE_NOT_OWNED = (
    "the key file belongs to another user, so it is not used; it must belong to you"
)
#: Why a key file that root handed over is refused.
KEY_FILE_FROM_ROOT = (
    "the key file belongs to root and its permissions are too open, so it is not used; give it to "
    "the user that runs this program (chown) and run chmod 600 on it, or in Kubernetes set "
    "defaultMode: 0440 on the Secret and fsGroup on the pod"
)
#: Why a key file reached through another user's link is refused.
KEY_FILE_LINK_NOT_OWNED = (
    "the key file is reached through a link that belongs to another user, so it is not used"
)


#: Links followed on the way to a key file. The system stops at 40.
_MAX_LINK_HOPS = 255


def check_private_stat(st: os.stat_result) -> None:
    """The owner-only rule on an opened key file's ``fstat``: a regular file,
    owned by the current user, with no permission at all for the group or
    other users (mode 0600 or 0400). Root may hand a program its key too, as
    Kubernetes does: a file of root's that its group may read, and nobody else
    (mode 0640 or less). That holds for a program that runs as root as well,
    since many containers do. An access list on root's file shows up in the
    group's bits, and only root can set one. POSIX only.

    Raises:
      KeyFileError: the file breaks the rule.
    """
    import stat

    from vouch.policy._file import _others_can_write

    if not stat.S_ISREG(st.st_mode):
        raise KeyFileError("the key file is not a regular file")
    mode = st.st_mode
    if st.st_uid == 0:
        if mode & 0o037:
            raise KeyFileError(KEY_FILE_FROM_ROOT)
        return
    if st.st_uid != os.geteuid():
        raise KeyFileError(KEY_FILE_NOT_OWNED)
    if mode & 0o022 or _others_can_write(st):
        raise KeyFileError(KEY_FILE_WRITABLE)
    if mode & 0o077:
        raise KeyFileError(KEY_FILE_READABLE)


def said_of(what: str, path: str, problem: str) -> str:
    """``problem`` with a key file, said of another private file: ``what`` it
    is, at ``path``. Only for a path that cannot be a key somebody mistyped."""
    import shlex

    return problem.replace("the key file", f"{what} {path}", 1).replace(
        "make it private with chmod 600", f"run chmod 600 {shlex.quote(path)}"
    )


def check_link_owner(path: str) -> None:
    """A key file named through a link, or through a link to a link: each one
    must belong to the current user or to root, so nobody else can point it at
    another file. POSIX only; nothing to check when ``path`` is not a link.

    Raises:
      KeyFileError: another user owns a link on the way.
    """
    if os.name != "posix":
        return
    import stat

    for _ in range(_MAX_LINK_HOPS):
        path = path.rstrip("/") or path  # "link/" is looked at as what it leads to
        try:
            st = os.lstat(path)
            if not stat.S_ISLNK(st.st_mode):
                return
            if st.st_uid not in (0, os.geteuid()):
                raise KeyFileError(KEY_FILE_LINK_NOT_OWNED)
            path = os.path.join(os.path.dirname(path), os.readlink(path))
        except OSError:
            return  # the open that follows reports it


def read_private_file(path: str, limit: int) -> bytes:
    """Read a private key file under the owner-only rule.

    The file is opened first (without blocking on a FIFO), and the rule is
    checked on that open descriptor, so it cannot be swapped in between. A
    link is followed, as in a Kubernetes Secret volume (give the volume
    ``defaultMode: 0440``), when the link itself belongs to the current user
    or root. At most ``limit + 1`` bytes are read. The messages never name
    the path, since a mistyped ``VOUCH_KEY`` may hold the key itself. On
    Windows the file is read with no check.

    Raises:
      KeyFileError: the file breaks the rule (:func:`check_private_stat`).
      OSError: it cannot be opened or read.
    """
    if os.name != "posix":
        with open(path, "rb") as handle:
            return handle.read(limit + 1)
    check_link_owner(path)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOCTTY", 0)
    fd = os.open(path, flags)
    try:
        check_private_stat(os.fstat(fd))
        chunks: List[bytes] = []
        size = 0
        while size <= limit:
            chunk = os.read(fd, limit + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def check_key_file_mode(path: str) -> None:
    """Check who else can reach a private key file (POSIX only).

    The file is opened and :func:`check_private_stat` runs on the open
    descriptor; a link at ``path`` must belong to the current user or root.
    A reader that goes on to read the file uses :func:`read_private_file`,
    which checks the descriptor it reads from. Windows is not checked.

    Raises:
      KeyFileError: the file can be changed or read by other users, or
        belongs to another user.
    """
    if os.name != "posix":
        return
    check_link_owner(path)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags | getattr(os, "O_NOCTTY", 0))
    except OSError:
        return  # the read that follows reports it
    try:
        check_private_stat(os.fstat(fd))
    finally:
        os.close(fd)


def load(path: str) -> KeyFile:
    """Read a key file from disk (a link, as in a Kubernetes Secret volume, is
    followed). A file other users can change or read, or that belongs to
    another user, is refused (:func:`check_private_stat`)."""
    from vouch.keys import IdentityDamagedError, IdentityExposedError, _read_json_file

    try:
        data = _read_json_file(path, follow_links=True, owner_only=True)
    except IdentityExposedError as e:
        raise KeyFileError(str(e)) from None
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
    slh = getattr(pair, "slhdsa128_keypair", None)
    return KeyFile(
        did=chosen,
        ed25519_seed=seed,
        mldsa=pair.mldsa_keypair(),
        slhdsa128=slh() if callable(slh) else None,
    )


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
    from vouch.keys import (
        MLDSA_KEY_ID,
        SLHDSA128,
        SLHDSA128_KEY_ID,
        KeyPair,
        StoredKey,
        _ed25519_jwk_pair,
    )

    private_jwk, public_jwk = _ed25519_jwk_pair(keys.ed25519_seed)
    rows = []
    if keys.mldsa is not None:
        public, secret = keys.mldsa
        rows.append(
            StoredKey(
                id=MLDSA_KEY_ID,
                alg=multikey.decode(multikey.encode_mldsa_public(public))[0],
                public_key=multikey.encode_mldsa_public(public),
                private_key=secret,
            )
        )
    if keys.slhdsa128 is not None:
        public, secret = keys.slhdsa128
        rows.append(
            StoredKey(
                id=SLHDSA128_KEY_ID,
                alg=SLHDSA128,
                public_key=multikey.encode_slhdsa128_public(public),
                private_key=secret,
            )
        )
    return KeyPair(
        private_key_jwk=private_jwk, public_key_jwk=public_jwk, did=keys.did, additional_keys=rows
    )
