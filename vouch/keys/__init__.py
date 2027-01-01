"""
Vouch Protocol Key Management.

Handles secure storage, encryption, and retrieval of agent identities.
Uses Scrypt for key derivation and ChaCha20Poly1305 for authenticated encryption.
"""

import os
import re
import json
import time
import hmac
import hashlib
import contextlib
import base64
import errno
import getpass
import glob
import logging
import secrets
import sys
from dataclasses import dataclass, asdict, field
from typing import Optional, List, Dict, Any, Iterator, Mapping, Tuple

from jwcrypto import jwk
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from vouch._paths import path_as_found

logger = logging.getLogger(__name__)

# Constants
# Vouch Protocol's own folder: $VOUCH_DIR, default ~/.vouch (read at import).
VOUCH_DIR = os.path.expanduser((os.environ.get("VOUCH_DIR") or "").strip() or "~/.vouch")
KEYS_DIR = os.path.join(VOUCH_DIR, "keys")

#: The environment variables that hold the passphrase of a locked identity.
#: Both names mean the same thing; when both are set, VOUCH_KEY_PASSPHRASE is
#: used. The CLI, vouch.AgentIdentity, autosign and the sidecars all read them.
PASSPHRASE_ENV_VARS = ("VOUCH_KEY_PASSPHRASE",)


def ask_new_passphrase(
    name: str, out: Any, read: Optional[Any] = None
) -> Tuple[bool, Optional[str]]:
    """Ask the person at the terminal for the passphrase of a new identity:
    ``(answered, passphrase)``. Empty means no passphrase (None), which the
    caller refuses; a passphrase is typed twice. ``answered`` is False, and the reason is printed, when the
    two do not match, the person cancels (end of input, Ctrl-C) or gives no
    answer in time: then no identity is saved. ``vouch init`` uses this.

    ``read(prompt)`` reads one passphrase without showing it (default
    ``getpass.getpass``). It raises EOFError at the end of the input and
    TimeoutError when no answer comes in time.
    """
    read = read or getpass.getpass
    print("\n🔐 Secure Storage", file=out)
    try:
        passphrase = read(f"Enter passphrase for {name}: ")
        confirm = read("Confirm passphrase: ") if passphrase else ""
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled: no identity was saved.", file=sys.stderr)
        return False, None
    except TimeoutError:
        print("\nNo answer in time: no identity was saved.", file=sys.stderr)
        return False, None
    if passphrase != confirm:
        print("❌ Error: Passphrases do not match", file=sys.stderr)
        return False, None
    return True, passphrase or None


def passphrase_from_env(environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The identity passphrase set in the environment, or None.

    That is VOUCH_KEY_PASSPHRASE. An empty value counts as not set.
    """
    env = os.environ if environ is None else environ
    for name in PASSPHRASE_ENV_VARS:
        value = env.get(name)
        if value:
            return value
    return None


# The post-quantum key of an identity: one ML-DSA key, of one level. It sits in
# the "#key-2" slot next to the Ed25519 key in "#key-1", the same slots a DID
# document publishes them under. Its row names its level.
MLDSA44 = "ML-DSA-44"
MLDSA65 = "ML-DSA-65"
MLDSA87 = "ML-DSA-87"
MLDSA_ALGORITHMS = (MLDSA44, MLDSA65, MLDSA87)
#: Any ML-DSA level, for :meth:`KeyPair.key_for`.
MLDSA = "ML-DSA"
MLDSA_KEY_ID = "#key-2"
MLDSA44_PUBLIC_KEY_SIZE = 1312
MLDSA44_SECRET_KEY_SIZE = 2560
# The (public, secret) key sizes of each ML-DSA level (FIPS 204).
MLDSA_KEY_SIZES = {MLDSA44: (1312, 2560), MLDSA65: (1952, 4032), MLDSA87: (2592, 4896)}

# The optional second post-quantum key of an identity: SLH-DSA-SHA2-128s (the
# stateless hash-based signature of FIPS 205), in the "#key-3" slot.
SLHDSA128 = "SLH-DSA-SHA2-128s"
SLHDSA128_KEY_ID = "#key-3"
SLHDSA128_PUBLIC_KEY_SIZE = 32
SLHDSA128_SECRET_KEY_SIZE = 64

# The slot each further key of an identity is saved in.
_KEY_SLOTS = {
    MLDSA44: MLDSA_KEY_ID,
    MLDSA65: MLDSA_KEY_ID,
    MLDSA87: MLDSA_KEY_ID,
    SLHDSA128: SLHDSA128_KEY_ID,
}


@dataclass
class StoredKey:
    """One further signing key of an identity, saved next to its Ed25519 key.

    Attributes:
      id: the key's slot on the identity's DID, such as "#key-2".
      alg: the algorithm, such as "ML-DSA-44" or "ML-DSA-65".
      public_key: the public key as a Multikey string.
      private_key: the raw private key bytes.
    """

    id: str
    alg: str
    public_key: str
    private_key: bytes = field(repr=False)


@dataclass
class KeyPair:
    """An identity's keys: the Ed25519 key pair, plus any further keys.

    Example:
      ```python
      from vouch import KeyPair, generate_identity

      keys = generate_identity(domain="agent.example.com")
      print(isinstance(keys, KeyPair), keys.did)  # True did:web:agent.example.com
      ```
    """

    # Never printed: repr shows the public parts only.
    private_key_jwk: str = field(repr=False)
    public_key_jwk: str
    did: Optional[str] = None
    additional_keys: List[StoredKey] = field(default_factory=list)
    # Rows of key types this release does not know, kept so a save does not
    # drop them.
    other_keys: List[Dict[str, Any]] = field(default_factory=list, repr=False)

    def key_for(self, alg: str) -> Optional[StoredKey]:
        """Return this identity's key for ``alg``, or None if it has none.
        ``MLDSA`` ("ML-DSA") finds its ML-DSA key, whatever its level."""
        for key in self.additional_keys:
            if key.alg == alg or (alg == MLDSA and key.alg in MLDSA_ALGORITHMS):
                return key
        return None

    def mldsa_keypair(self) -> Optional[Tuple[bytes, bytes]]:
        """The saved ML-DSA key (of any level) as raw (public, secret) bytes,
        or None."""
        from vouch.crypto import multikey

        key = self.key_for(MLDSA)
        if key is None:
            return None
        return multikey.decode(key.public_key)[1], key.private_key

    def slhdsa128_keypair(self) -> Optional[Tuple[bytes, bytes]]:
        """The saved SLH-DSA-SHA2-128s key as raw (public, secret) bytes, or
        None."""
        from vouch.crypto import multikey

        key = self.key_for(SLHDSA128)
        if key is None:
            return None
        return multikey.decode(key.public_key)[1], key.private_key


def new_slhdsa128_key() -> StoredKey:
    """Generate a fresh SLH-DSA-SHA2-128s key for an identity's "#key-3"
    slot."""
    from vouch.crypto import data_integrity_hybrid, multikey

    public, secret = data_integrity_hybrid.generate_slhdsa128_keypair()
    return StoredKey(
        id=SLHDSA128_KEY_ID,
        alg=SLHDSA128,
        public_key=multikey.encode_slhdsa128_public(public),
        private_key=secret,
    )


def new_post_quantum_key(suite: str = "mldsa44-jcs-2024") -> StoredKey:
    """Generate a fresh ML-DSA key for an identity's "#key-2" slot, for
    ``suite``: "mldsa44-jcs-2024" (ML-DSA-44, the default) or
    "mldsa65-jcs-2024" (ML-DSA-65).

    Raises:
      ValueError: ``suite`` is not one of the two ("mldsa87-jcs-2024" is
        refused while it is switched off).
    """
    from vouch.crypto import data_integrity_hybrid, multikey

    level = data_integrity_hybrid.mldsa_level_of_suite(suite)
    public, secret = data_integrity_hybrid.generate_mldsa_keypair(level)
    return StoredKey(
        id=MLDSA_KEY_ID,
        alg=f"ML-DSA-{level}",
        public_key=multikey.encode_mldsa_public(public),
        private_key=secret,
    )


class IdentityError(ValueError):
    """A saved identity cannot be used as it is."""


class IdentityLockedError(IdentityError):
    """The identity is locked with a passphrase and none was given."""


class WrongPasswordError(IdentityError):
    """The passphrase does not open the identity."""


class IdentityDamagedError(IdentityError):
    """The identity file was altered or is broken. Nothing is replaced on its own."""


class IdentityExposedError(IdentityError):
    """The identity file holds a private key that other users can read or
    change, or it belongs to another user. It is not used."""


class IdentityVaultError(IdentityError):
    """The OS vault that keeps the identity's lock did not give it back (a
    locked keyring, say, or a file copied from another computer). It may open
    later, once the vault does."""


class IdentityBusyError(IdentityError):
    """Another program is changing the identity file right now."""


class IdentityExistsError(IdentityError):
    """An identity file is already saved under this name."""


def _check_stored_key(key: StoredKey) -> None:
    """Check that a saved key is whole and that its two halves belong together.

    The halves are checked by recomputing the public key from the private key
    (vouch.crypto.mldsa_check), the same way every time and with no post-quantum
    package needed.

    Raises:
      IdentityDamagedError: the key is the wrong size, or its private half is
        not the one key generation makes for its public half.
    """
    from vouch.crypto import multikey
    from vouch.crypto.mldsa_check import mldsa_keys_match

    if key.alg == SLHDSA128:
        _check_slhdsa128_key(key)
        return
    if key.alg not in MLDSA_ALGORITHMS:
        return
    public_size, secret_size = MLDSA_KEY_SIZES[key.alg]
    try:
        alg, public = multikey.decode(key.public_key)
    except ValueError as e:
        if str(e) == multikey.REASON_PQ_KEY_NOT_BASE64URL:
            # An ML-DSA key in the retired base58btc form is named plainly.
            raise IdentityDamagedError(f"saved {key.alg} public key: {e}") from None
        raise IdentityDamagedError(f"saved {key.alg} public key is not a Multikey") from None
    if alg != key.alg or len(public) != public_size:
        raise IdentityDamagedError(f"saved {key.alg} public key is not an {key.alg} key")
    if not isinstance(key.private_key, (bytes, bytearray)) or len(key.private_key) != secret_size:
        raise IdentityDamagedError(f"saved {key.alg} private key is the wrong size")
    if not mldsa_keys_match(public, bytes(key.private_key)):
        raise IdentityDamagedError(f"saved {key.alg} public key does not match its private key")


def _check_slhdsa128_key(key: StoredKey) -> None:
    """Check a saved SLH-DSA-SHA2-128s key: the sizes, and that the public key
    is the one the secret key makes (the Rust core derives it again).

    Raises:
      IdentityDamagedError: the key is the wrong size, or its halves do not
        belong together.
    """
    from vouch.crypto import data_integrity_hybrid, multikey

    try:
        alg, public = multikey.decode(key.public_key)
    except ValueError:
        raise IdentityDamagedError(f"saved {key.alg} public key is not a Multikey") from None
    if alg != SLHDSA128 or len(public) != SLHDSA128_PUBLIC_KEY_SIZE:
        raise IdentityDamagedError(f"saved {key.alg} public key is not an {SLHDSA128} key")
    if (
        not isinstance(key.private_key, (bytes, bytearray))
        or len(key.private_key) != SLHDSA128_SECRET_KEY_SIZE
    ):
        raise IdentityDamagedError(f"saved {key.alg} private key is the wrong size")
    try:
        made = data_integrity_hybrid.slhdsa128_public_key(bytes(key.private_key))
    except ValueError:
        made = b""
    if made != public:
        raise IdentityDamagedError(f"saved {key.alg} public key does not match its private key")


def _row_binding(did: str, key_id: str, alg: str, public_key: str) -> bytes:
    """What an encrypted key row is bound to. Changing the DID, the slot, the
    algorithm or the stated public key makes the row fail to decrypt."""
    return json.dumps(
        {"did": did, "id": key_id, "alg": alg, "public_key": public_key},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


class _NotJSON(ValueError):
    """NaN or Infinity, which strict JSON does not have."""


def _refuse_constant(name: str) -> Any:
    raise _NotJSON(name)


def _is_version_one(data: Dict[str, Any]) -> bool:
    """True for a file without key lists: no "v", or "v" exactly the number 1."""
    version = data.get("v", 1)
    return type(version) is int and version == 1


def _digest(private_key: bytes) -> str:
    """The check value stored beside an unlocked private key, so damage to
    any of its bytes is noticed when it is read back."""
    return hashlib.sha256(private_key).hexdigest()


def _shown_did(did: str) -> str:
    """The DID asked for, as a message repeats it: whole when it is a plain
    one, else words for it. It may come from a command line or a request."""
    from vouch.verifier import shown_did

    return shown_did(did)


def _damaged(what: str) -> IdentityDamagedError:
    return IdentityDamagedError(f"identity file is damaged: {what}")


def _read_rows(
    data: Dict[str, Any], cipher: Optional[ChaCha20Poly1305]
) -> Tuple[List[StoredKey], List[Dict[str, Any]]]:
    """Read the further keys of an identity file and check each one.

    Returns the keys this release knows, and the rows of key types it does not
    know, unchanged, so a later save carries them through. A row in the
    ML-DSA slot ("#key-2"), or one that names a post-quantum algorithm
    (ML-DSA-44, -65 or -87, SLH-DSA-SHA2-128s), must be exactly that algorithm's key in
    its own slot: anything else in it is damage, never an unknown key. A row
    in "#key-3" that names another algorithm is still an unknown key, as it
    was before that slot had an owner.

    Raises:
      IdentityDamagedError: the list or a known row is malformed or altered.
    """
    rows = data.get("keys")
    if rows is None:
        if "keys" in data or not _is_version_one(data):
            raise _damaged("its key list is missing")
        return [], []
    if not isinstance(rows, list):
        raise _damaged("its key list is not a list")

    loaded: List[StoredKey] = []
    unknown: List[Dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise _damaged("a key entry is not an object")
        alg, key_id, public_key = row.get("alg"), row.get("id"), row.get("public_key")
        known_alg = isinstance(alg, str) and alg in _KEY_SLOTS
        if not known_alg and key_id != MLDSA_KEY_ID:
            # A key type this release does not know. Keep it as it is.
            unknown.append(row)
            continue
        # The algorithm the row is read as: the one it names, else ML-DSA
        # (a row in its slot).
        name = alg if known_alg else MLDSA
        if not known_alg or _KEY_SLOTS[alg] != key_id or not isinstance(public_key, str):
            raise _damaged(f"its {name} entry is malformed")
        is_mldsa = alg in MLDSA_ALGORITHMS
        if any(key.alg == alg or (is_mldsa and key.alg in MLDSA_ALGORITHMS) for key in loaded):
            raise _damaged(f"it holds two {MLDSA if is_mldsa else name} keys")
        try:
            if cipher is not None:
                # A locked file keeps every private key locked: a row that
                # also carries one in the clear has been altered.
                if "private_key" in row or "private_key_sha256" in row:
                    raise ValueError("unlocked key in a locked file")
                sealed = row["cipher"]
                private_key = cipher.decrypt(
                    _canonical_b64(sealed["nonce"], "bad nonce"),
                    _canonical_b64(sealed["ciphertext"], "bad ciphertext"),
                    _row_binding(data["id"], key_id, alg, public_key),
                )
            else:
                if "cipher" in row:
                    raise ValueError("locked key in an unlocked file")
                encoded = row["private_key"]
                private_key = base64.b64decode(encoded, validate=True)
                if base64.b64encode(private_key).decode("ascii") != encoded:
                    raise ValueError("not canonical base64")
                digest = row["private_key_sha256"]
                if not isinstance(digest, str) or not hmac.compare_digest(
                    digest.lower(), _digest(private_key)
                ):
                    raise ValueError("check value does not match")
        except Exception:
            raise _damaged(f"its {name} key cannot be read") from None
        key = StoredKey(
            id=key_id,
            alg=alg,
            public_key=public_key,
            private_key=private_key,
        )
        _check_stored_key(key)
        loaded.append(key)
    return loaded, unknown


# Limits every reader of identity files shares (Python, Go, TypeScript).
_MAX_IDENTITY_FILE_BYTES = 1 << 20
_MAX_SCRYPT_MEMORY = 256 << 20  # bytes: scrypt needs 128 * N * r
_MAX_SCRYPT_WORK = 1 << 24  # N * r * p

# How deeply JSON text may nest objects and lists, in identity files, key
# files, the JWK texts inside them, allow-lists and sidecar requests. The Go
# and TypeScript readers use the same limit and the same scan.
_MAX_JSON_DEPTH = 64
_TOO_DEEP_TEXT = f"it is nested too deeply (more than {_MAX_JSON_DEPTH} levels)"
# CPython reads at most 4300 digits into an int; every reader refuses longer
# integers the same way.
_MAX_INTEGER_DIGITS = 4300
_NUMBER_TOO_LONG_TEXT = "it holds a number that is too long"
_NOT_JSON_TEXT = "it is not valid JSON"
_REPEATS_TEXT = "it repeats a member name"

# A JSON string, written out to its end even when its closing quote is missing.
_JSON_STRING_TEXT = re.compile(r'(?s)"(?:[^"\\]+|\\.)*"?')
_JSON_STRING_BYTES = re.compile(rb'(?s)"(?:[^"\\]+|\\.)*"?')
_BRACKET_STEP = [0] * 256
for _byte, _step in ((0x5B, 1), (0x7B, 1), (0x5D, -1), (0x7D, -1)):  # [ { ] }
    _BRACKET_STEP[_byte] = _step
_NOT_BRACKETS = bytes(b for b in range(256) if b not in b"[]{}")


def _json_too_deep(text: Any, limit: int = _MAX_JSON_DEPTH) -> bool:
    """Whether JSON text nests objects and lists more than ``limit`` deep.

    One scan of the raw text, before it is parsed: every "[" or "{" outside a
    string adds a level and every "]" or "}" takes one away (escapes inside
    strings are honoured). The answer does not depend on what else is wrong
    with the text, nor on the reader's recursion limit.

    Args:
      text: the JSON text, as str or as UTF-8 bytes. Anything else is not
        JSON text at all, and is left for the parser to refuse.
      limit: the deepest nesting allowed.
    """
    if isinstance(text, (bytes, bytearray)):
        stripped = _JSON_STRING_BYTES.sub(b"", bytes(text))
    elif isinstance(text, str):
        stripped = _JSON_STRING_TEXT.sub("", text).encode("ascii", "ignore")
    else:
        return False
    brackets = stripped.translate(None, _NOT_BRACKETS)
    depth = 0
    for byte in brackets:
        depth += _BRACKET_STEP[byte]
        if depth > limit:
            return True
    return False


class _JSONProblem(ValueError):
    """Why a JSON text cannot be read, said the way a damaged file is described."""


class _RepeatedMember(ValueError):
    """An object names the same member twice."""


class _NumberTooLong(ValueError):
    """An integer with more digits than every reader can hold."""


def _unique_members(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """json.loads hook: readers differ on which copy of a repeated member
    wins, so a repeated member is refused."""
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _RepeatedMember(key)
        result[key] = value
    return result


def _bounded_integer(text: str) -> int:
    """json.loads hook: an integer of at most 4300 digits."""
    if len(text) - text.startswith("-") > _MAX_INTEGER_DIGITS:
        raise _NumberTooLong(text[:16])
    try:
        return int(text)
    except ValueError:  # a lower limit set for this interpreter
        raise _NumberTooLong(text[:16]) from None


def _load_json_text(text: str, unique_members: bool = False) -> Any:
    """Parse JSON text the strict way every identity reader shares.

    Depth comes first, then the text is parsed: NaN and Infinity are refused,
    and so are integers longer than 4300 digits and, with ``unique_members``,
    repeated member names. The first problem met in the text decides.

    Raises:
      _JSONProblem: with the reason the text cannot be read.
    """
    if not isinstance(text, str):
        raise _JSONProblem(_NOT_JSON_TEXT)
    if _json_too_deep(text):
        raise _JSONProblem(_TOO_DEEP_TEXT)
    try:
        return json.loads(
            text,
            parse_constant=_refuse_constant,
            parse_int=_bounded_integer,
            object_pairs_hook=_unique_members if unique_members else None,
        )
    except _NumberTooLong:
        raise _JSONProblem(_NUMBER_TOO_LONG_TEXT) from None
    except _RepeatedMember:
        raise _JSONProblem(_REPEATS_TEXT) from None
    except (ValueError, TypeError, RecursionError):
        raise _JSONProblem(_NOT_JSON_TEXT) from None


def _is_locked_data(data: Dict[str, Any]) -> bool:
    """Whether a file is locked with a passphrase. "encrypted" must be absent,
    true or false. A file whose lock is in the OS vault is not: it opens
    without one."""
    from vouch.keys import vault

    encrypted = data.get("encrypted", False)
    if type(encrypted) is not bool:
        raise _damaged("its 'encrypted' member is not true or false")
    return encrypted and not vault.is_vault_locked(data)


def _read_whole(fd: int, limit: int) -> bytes:
    """Read from ``fd`` until its end, or until more than ``limit`` bytes."""
    chunks: List[bytes] = []
    size = 0
    while size <= limit:
        chunk = os.read(fd, limit + 1 - size)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def _file_problem(path: str, named: bool = False) -> Optional[str]:
    """Why an identity file does not count: it cannot be opened, or its text
    was cut short, say. None for one that is fine, or that is none. Any link
    counts under the name of the identity that is looked for (``named``)."""
    try:
        if os.path.islink(path):
            if not named and _link_is_harmless(path):
                return None
            if not os.access(path, os.R_OK):  # it leads nowhere, or to what cannot be opened
                return f"the identity file {path} {_LEADS_NOWHERE}"
            return f"the identity file {path} {_IS_A_LINK}"
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            json.loads(f.read().decode("utf-8"))
    except OSError as e:
        return f"the identity file {path} cannot be opened: {e.strerror or e}"
    except (ValueError, RecursionError):
        return f"the identity file {path} cannot be read. Restore it from a backup"
    return None


def _link_is_harmless(path: str) -> bool:
    """Whether a link among the saved identities hides none: it leads to
    another file here, which counts itself, or to something that holds no
    private key, such as a note or a DID document. One that leads nowhere, to
    what cannot be opened, or to JSON text that cannot be read may hide one.
    The Go sidecar uses the same rule (linkIsHarmless)."""
    import stat

    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return True
    except OSError:
        return False
    target = os.path.realpath(path)
    folder, name = os.path.split(target)
    if folder == os.path.realpath(os.path.dirname(path)):
        if name.endswith(".json") and not name.startswith("."):
            return True
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            raw = _read_whole(fd, _MAX_IDENTITY_FILE_BYTES)
        finally:
            os.close(fd)
    except OSError:
        return False
    text = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
    text = text.lstrip(b" \t\r\n")
    if not text or text.startswith((b"\xff\xfe", b"\xfe\xff")):
        return False  # emptied, or UTF-16: it may be a saved identity that was damaged
    if not text.startswith(b"{"):
        return True
    if len(raw) > _MAX_IDENTITY_FILE_BYTES:
        return False
    try:
        data = _load_json_text(raw.decode("utf-8"))
    except (_JSONProblem, UnicodeDecodeError):
        return False  # a saved identity cut short, say
    return not _holds_a_private_key(data)


#: Members that only a file holding a private key has: an identity file
#: (open or locked), a key file, or a JWK.
_PRIVATE_MEMBERS = ("private_key", "cipher", "secretKeyMultibase", "privateKeyJwk")


def _holds_a_private_key(data: Any) -> bool:
    """Whether JSON data holds a private key, at any depth."""
    waiting, seen = [data], 0
    while waiting:
        if seen == 100_000:
            return True  # too much to look through: it may hold one
        item = waiting.pop()
        seen += 1
        if isinstance(item, dict):
            if any(name in item for name in _PRIVATE_MEMBERS) or ("kty" in item and "d" in item):
                return True
            waiting.extend(item.values())
        elif isinstance(item, list):
            waiting.extend(item)
    return False


#: What is said of a link among the saved identities.
_IS_A_LINK = "is a link, and links are not followed there. Put the file itself in its place"

#: What is said of one that leads to no file that can be opened.
_LEADS_NOWHERE = "is a link that leads to no file that can be opened. Put the file itself in its place, or remove the link"

#: What a program that also reads VOUCH_KEY adds to the first.
_OR_CONVERT_IT = (
    ", or convert it with `vouch keys convert <file> --out <key file>` and set VOUCH_KEY to "
    "the new file, which has no passphrase"
)


def with_key_advice(problem: str) -> str:
    """``problem``, with how to sign with a linked identity as it is, for a
    program that reads VOUCH_KEY."""
    return problem + _OR_CONVERT_IT if problem.endswith(_IS_A_LINK) else problem


def _how_bad(problem: str) -> int:
    """0 for a damaged file, 1 for one that cannot be opened, 2 for a link."""
    if problem.endswith((_IS_A_LINK, _LEADS_NOWHERE)):
        return 2
    return int("cannot be opened" in problem)


def keystore_problem(did: Optional[str] = None, links: bool = True) -> Optional[str]:
    """Why the saved identities, or the one for ``did``, cannot be told: the
    folder cannot be used, or a file in it cannot be read. None when nothing
    is wrong, also when no identity was ever saved. Without ``links``, a link
    in place of a file is no reason."""
    try:
        found = KeyManager().file_problem(did)
        return None if found is not None and not links and _how_bad(found) == 2 else found
    except OSError as e:
        above = os.path.dirname(KEYS_DIR)
        shut = os.path.isdir(above) and not os.access(above, os.X_OK)
        return (e.strerror or str(e)) if shut or os.path.lexists(KEYS_DIR) else None


def _read_json_file(
    path: str, follow_links: bool = False, owner_only: bool = False
) -> Dict[str, Any]:
    """Read an identity file: a regular file of at most 1 MiB, holding UTF-8
    JSON text that is an object.

    Files found in the keystore are never read through a link. A path the
    user names (``follow_links``), such as a Kubernetes Secret volume where
    every file is a link, is resolved first; the file it leads to gets the
    same checks, and the link itself must belong to the current user or root
    when ``owner_only`` is set.

    With ``owner_only`` (a file read for its private key), the opened file
    must belong to the current user and give the group and other users no
    permission at all (POSIX; checked on the open descriptor).

    Raises:
      FileNotFoundError: there is no file at ``path``.
      IdentityExposedError: ``owner_only`` and the file breaks that rule.
      IdentityDamagedError: anything else is wrong with it.
    """
    import stat

    from vouch.keys.keyfile import (
        KeyFileError,
        check_link_owner,
        check_private_stat,
        said_of,
    )

    expected: Optional[os.stat_result] = None
    target = path
    if owner_only and follow_links:
        try:
            check_link_owner(path)
        except KeyFileError as e:
            raise IdentityExposedError(str(e)) from None
    if follow_links:
        try:  # what the system cannot open is not opened here, such as "file/."
            os.stat(path.rstrip("/") or path)
        except OSError as e:
            if e.errno == errno.ELOOP:
                raise _damaged("it is not a regular file") from None
            raise
        target = os.path.realpath(path)
        expected = os.lstat(target)  # FileNotFoundError when the link leads nowhere
        if not stat.S_ISREG(expected.st_mode):
            # Not even opened: opening a device or a FIFO can have effects.
            raise _damaged("it is not a regular file")
    # Open without following a link and without blocking on a FIFO, then
    # check the file that was opened, so it cannot be swapped in between.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        raise
    except OSError:
        if os.path.islink(target):
            raise _damaged("it is not a regular file") from None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _damaged("it is not a regular file")
        if expected is not None and (info.st_dev, info.st_ino) != (
            expected.st_dev,
            expected.st_ino,
        ):
            raise _damaged("it was replaced while it was being read")
        if owner_only and os.name == "posix":
            try:
                check_private_stat(info)
            except KeyFileError as e:
                said = str(e) if follow_links else said_of("the identity file", path, str(e))
                raise IdentityExposedError(said) from None
        if info.st_size > _MAX_IDENTITY_FILE_BYTES:
            raise _damaged("it is too large")
        raw = _read_whole(fd, _MAX_IDENTITY_FILE_BYTES)
    finally:
        os.close(fd)
    if len(raw) > _MAX_IDENTITY_FILE_BYTES:
        raise _damaged("it is too large")
    if _json_too_deep(raw):
        raise _damaged(_TOO_DEEP_TEXT)
    try:
        data = _load_json_text(raw.decode("utf-8"), unique_members=True)
    except UnicodeDecodeError:
        raise _damaged("it is not UTF-8 text") from None
    except _JSONProblem as problem:
        raise _damaged(str(problem)) from None
    if not isinstance(data, dict):
        raise _damaged("it is not a JSON object")
    stack: List[Any] = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                raise _damaged("it holds text that is not valid Unicode") from None
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return data


def _scrypt_settings(params: Any) -> Tuple[bytes, int, int, int]:
    """The salt and scrypt cost a locked file names, refused when they are
    malformed or would take too much memory or time."""
    if not isinstance(params, dict):
        raise _damaged("its passphrase settings are malformed")
    n, r, p = params.get("n"), params.get("r"), params.get("p")
    if not all(type(v) is int for v in (n, r, p)):
        raise _damaged("its passphrase settings are malformed")
    if n < 2 or n & (n - 1) or r < 1 or p < 1:
        raise _damaged("its passphrase settings are malformed")
    # scrypt (RFC 7914) needs N < 2^(128 * r / 8). OpenSSL and Node refuse a
    # larger N, so every reader does.
    if 16 * r < 64 and n >= 1 << (16 * r):
        raise _damaged("its passphrase settings are malformed")
    # scrypt keeps 128 * N * r bytes for its table and 128 * r * p for its
    # blocks; both are limited, and so is the work N * r * p.
    if (
        128 * n * r > _MAX_SCRYPT_MEMORY
        or 128 * r * p > _MAX_SCRYPT_MEMORY
        or n * r * p > _MAX_SCRYPT_WORK
    ):
        raise _damaged("its passphrase settings ask for too much memory or time")
    salt = _canonical_b64(params.get("salt"), "its passphrase settings are malformed")
    return salt, n, r, p


def _b64url_text(raw: bytes) -> str:
    """Unpadded base64url, the one way a JWK member is written."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _ed25519_jwk_pair(seed: bytes) -> Tuple[str, str]:
    """The private and public JWK texts of an Ed25519 seed, written exactly as
    generate_identity writes them.

    Raises:
      ValueError: the seed is not 32 bytes.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("an Ed25519 seed is 32 bytes")
    public = (
        Ed25519PrivateKey.from_private_bytes(bytes(seed))
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    # Built from its members, not with JWK.from_pyca, which adds a "kid".
    key = jwk.JWK(kty="OKP", crv="Ed25519", d=_b64url_text(bytes(seed)), x=_b64url_text(public))
    return key.export_private(), key.export_public()


def _strict_b64url(value: Any) -> bytes:
    """Strict base64url (a JWK member), unpadded or with exactly the padding
    its length needs, written the canonical way, as every reader takes it."""
    text = value.rstrip("=") if isinstance(value, str) else ""
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("not base64url")
    if len(value) - len(text) not in (0, -len(text) % 4) or len(text) % 4 == 1:
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        raise ValueError("not canonical base64url")
    return raw


def _canonical_b64(text: Any, what: str) -> bytes:
    """Standard, padded base64 written the one canonical way, else damage."""
    if not isinstance(text, str):
        raise _damaged(what)
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, TypeError):
        raise _damaged(what) from None
    if base64.b64encode(raw).decode("ascii") != text:
        raise _damaged(what)
    return raw


def _check_ed25519_halves(private_jwk: Any, public_jwk: Any) -> None:
    """The stated public key must be the one the private key makes."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if not isinstance(private_jwk, str) or not isinstance(public_jwk, str):
        raise _damaged("its Ed25519 key cannot be read")
    try:
        # The JWK texts are read as strictly as the file around them.
        private = _load_json_text(private_jwk)
        public = _load_json_text(public_jwk)
    except _JSONProblem as problem:
        if str(problem) in (_TOO_DEEP_TEXT, _NUMBER_TOO_LONG_TEXT):
            raise _damaged(str(problem)) from None
        raise _damaged("its Ed25519 key cannot be read") from None
    try:
        seed = _strict_b64url(private["d"])
        derived = (
            Ed25519PrivateKey.from_private_bytes(seed)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        x = base64.urlsafe_b64encode(derived).rstrip(b"=").decode("ascii")
    except Exception:
        raise _damaged("its Ed25519 key cannot be read") from None
    if (
        not isinstance(public, dict)
        or public.get("kty") != "OKP"
        or public.get("crv") != "Ed25519"
        or public.get("x") != x
        or ("x" in private and private["x"] != x)
    ):
        raise _damaged("its public key does not match its private key")


def _unpadded_private_jwk(private_jwk: str) -> str:
    """The private JWK text with its "d" written without padding.

    A "d" with the padding its length needs is read, but jwcrypto 1.6 refuses
    one, so the text handed on is written the canonical way. Text without
    padding is handed on exactly as saved.
    """
    private = _load_json_text(private_jwk)
    if not private["d"].endswith("="):
        return private_jwk
    private["d"] = private["d"].rstrip("=")
    return json.dumps(private, sort_keys=True, separators=(",", ":"))


def _identity_from_data(data: Dict[str, Any], did: str, password: Optional[str]) -> KeyPair:
    """Open the keys of an identity file already read as JSON (see
    KeyManager.load_identity for the rules and the errors)."""

    from vouch.keys import vault

    cipher: Optional[ChaCha20Poly1305] = None
    public_key = data.get("public_key")
    if not isinstance(public_key, str) or not public_key:
        raise _damaged("it has no public key")
    if vault.is_vault_locked(data):
        # The lock is in the OS vault; a passphrase given with it is not used.
        cipher_info = data.get("cipher")
        if not isinstance(cipher_info, dict) or not all(
            isinstance(cipher_info.get(name), str) for name in ("nonce", "ciphertext")
        ):
            raise _damaged("its locked key is missing")
        nonce = _canonical_b64(cipher_info["nonce"], "its locked key is malformed")
        ciphertext = _canonical_b64(cipher_info["ciphertext"], "its locked key is malformed")
        try:
            lock = vault.get(did, data["kdf"].get("params"))
        except vault.VaultError as e:
            message = str(e)
            if "malformed" in message:
                raise _damaged("its OS vault settings are malformed") from None
            raise IdentityVaultError(message) from None
        cipher = ChaCha20Poly1305(lock)
        try:
            private_key_jwk = cipher.decrypt(nonce, ciphertext, None).decode("utf-8")
        except Exception:
            raise _damaged(
                "the lock the OS vault keeps does not open it, so it was changed, or its lock "
                "was replaced"
            ) from None
    elif _is_locked_data(data):
        if not password:
            raise IdentityLockedError("Password required to decrypt identity")

        # Check the cheap parts first, so a crafted file cannot make the
        # reader run scrypt before it can say no.
        kdf_info = data.get("kdf")
        salt, n_cost, r_block, p_parallel = _scrypt_settings(
            kdf_info.get("params") if isinstance(kdf_info, dict) else None
        )
        cipher_info = data.get("cipher")
        if not isinstance(cipher_info, dict) or not all(
            isinstance(cipher_info.get(name), str) for name in ("nonce", "ciphertext")
        ):
            raise _damaged("its locked key is missing")
        nonce = _canonical_b64(cipher_info["nonce"], "its locked key is malformed")
        ciphertext = _canonical_b64(cipher_info["ciphertext"], "its locked key is malformed")
        try:
            # Derive key
            kdf = Scrypt(salt=salt, length=32, n=n_cost, r=r_block, p=p_parallel)
            key = kdf.derive(password.encode())

            # Decrypt
            cipher = ChaCha20Poly1305(key)
            private_key_jwk = cipher.decrypt(nonce, ciphertext, None).decode("utf-8")

        except Exception as e:
            raise WrongPasswordError(
                "Decryption failed. Invalid password or corrupted file."
            ) from e
    else:
        if password:
            raise WrongPasswordError(
                f"the identity file for {_shown_did(did)} is not locked, but a passphrase was "
                "given. "
                "If it was saved without a passphrase, unset VOUCH_KEY_PASSPHRASE. Otherwise "
                "it may have been replaced; check it before using it"
            )
        try:
            private_key_jwk = data["private_key"]
        except KeyError:
            raise _damaged("it has no private key") from None

    _check_ed25519_halves(private_key_jwk, public_key)
    rows, others = _read_rows(data, cipher)
    try:
        return KeyPair(
            did=data["id"],
            public_key_jwk=public_key,
            private_key_jwk=_unpadded_private_jwk(private_key_jwk),
            additional_keys=rows,
            other_keys=others,
        )
    except KeyError as e:
        raise _damaged(f"it has no {e.args[0]!r} field") from None


def load_identity_file(path: str, password: Optional[str] = None) -> KeyPair:
    """
    Open an identity file by its path, such as one copied out of the keystore.

    Reads what `vouch init` writes (locked or unlocked, with its key list), with
    the same checks as KeyManager.load_identity. A file holding only a private
    Ed25519 JWK is accepted too, and gives a KeyPair without a DID. A link at
    ``path`` (a Kubernetes Secret volume, say) is followed to the file it
    names.

    Raises:
      FileNotFoundError: there is no file at ``path``.
      IdentityError: locked without a password, wrong password, or damaged,
        or (IdentityExposedError) other users can read or change it.
    """
    data = _read_json_file(path, follow_links=True, owner_only=True)
    if "id" not in data:
        if data.get("kty") != "OKP" or data.get("crv") != "Ed25519" or not data.get("d"):
            raise _damaged("it is neither an identity file nor an Ed25519 private JWK")
        if password:
            raise WrongPasswordError("a passphrase was given for a key file that is not locked")
        try:
            private_jwk, public_jwk = _ed25519_jwk_pair(_strict_b64url(data["d"]))
        except (ValueError, TypeError):
            raise _damaged("its private key is not a 32-byte Ed25519 key") from None
        # "x" is compared as exact, unpadded text, as every reader does.
        if "x" in data and data["x"] != json.loads(public_jwk)["x"]:
            raise _damaged("its public key does not match its private key")
        return KeyPair(private_key_jwk=private_jwk, public_key_jwk=public_jwk, did=None)
    if not isinstance(data["id"], str):
        raise _damaged("its 'id' is not a DID")
    return _identity_from_data(data, data["id"], password)


def _try_lock(fd: int) -> None:
    """Take an exclusive lock on an open file without waiting. The operating
    system drops it when the holder exits, so a stopped program never leaves
    the identity locked."""
    if os.name == "nt":  # pragma: no cover - exercised on Windows only
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock(fd: int) -> None:
    if os.name == "nt":  # pragma: no cover - exercised on Windows only
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


class KeyManager:
    """Manages secure storage and retrieval of Vouch identities."""

    def __init__(self, key_dir: str = KEYS_DIR):
        self.key_dir = key_dir
        self._ensure_dir()

    def _ensure_dir(self):
        """Ensure keys directory exists with secure permissions.

        Raises:
          OSError: the keystore folder cannot be made or used, for example a
            link in its place that loops or leads nowhere. The message names
            the folder.
        """
        if os.path.isdir(self.key_dir):
            return
        # Looked at once more: another process may have made the folder since.
        if os.path.lexists(self.key_dir) and not os.path.isdir(self.key_dir):
            raise OSError(
                errno.ENOTDIR,
                f"cannot use the keystore {self.key_dir}: it is not a folder, or it is a "
                "link that loops or leads nowhere",
            )
        try:
            os.makedirs(self.key_dir, mode=0o700, exist_ok=True)
        except OSError as e:
            raise OSError(
                e.errno, f"cannot use the keystore {self.key_dir}: {e.strerror or e}"
            ) from None

    def _get_filename(self, did: str) -> str:
        """
        Convert a DID to a safe filename. Whitelists filename characters so a
        crafted DID (containing '/', '\\', or '..') cannot escape the key
        directory via path traversal. For normal DIDs this matches the historic
        scheme (':' becomes '-'), so existing files keep their names.
        """
        path = self._path_named_for(did)
        if os.path.islink(path):
            said = _IS_A_LINK if os.access(path, os.R_OK) else _LEADS_NOWHERE
            raise IdentityError(f"the identity file {path} {said}")
        # Defense in depth: the resolved path must stay inside key_dir.
        if os.path.dirname(os.path.realpath(path)) != os.path.realpath(self.key_dir):
            raise ValueError(f"unsafe key path for DID {did!r}")
        return path

    def _path_named_for(self, did: str) -> str:
        """The path before links are looked at, for telling what is there."""
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "-", did).strip(".")
        if not safe_name:
            raise ValueError(f"DID does not yield a safe filename: {did!r}")
        return os.path.join(self.key_dir, f"{safe_name}.json")

    def save_identity(
        self, identity: KeyPair, password: Optional[str] = None, plain: bool = False
    ) -> str:
        """
        Save identity to disk, and say how it is locked.

        The lock, in this order: ``password`` when one is given; none at all
        with ``plain`` (``vouch init --no-passphrase``); a random lock kept in
        the OS vault (see :mod:`vouch.keys.vault`); ``VOUCH_KEY_PASSPHRASE``.
        Saving again makes a new lock, and the old one is taken out of the
        vault once the new file is in place, as the Rust core does. With none
        of these
        the save is refused with :class:`vouch.keys.vault.NoVaultError`, whose
        message says how to go on.

        The Ed25519 key keeps the fields it has always had, so earlier readers
        still open the file. Any further keys (see ``KeyPair.additional_keys``)
        go into a "keys" list, one row per key. The file is written to a
        temporary name and moved into place, so an interrupted save leaves the
        previous file intact.
        """
        if not identity.did:
            raise ValueError("Cannot save identity without a DID")
        rows = list(identity.additional_keys)
        others = list(identity.other_keys)
        if len({row.alg for row in rows}) != len(rows) or len({row.id for row in rows}) != len(
            rows
        ):
            raise ValueError("an identity holds one key per algorithm and per key id")
        for row in rows:
            _check_stored_key(row)

        from vouch.keys import vault

        filename = self._get_filename(identity.did)
        # The vault lock of the file there now, taken out once the new file
        # is in place.
        old_params = self._old_vault_params(identity.did, filename)
        lock = None
        if not password and not plain:
            try:
                lock = vault.put(identity.did)
            except vault.NoVaultError:
                password = passphrase_from_env()
                if not password:
                    raise

        data: Dict[str, Any] = {
            "v": 2 if rows or others else 1,
            "id": identity.did,
            "algo": "Ed25519",
            "public_key": identity.public_key_jwk,
            "encrypted": False,
        }

        if lock is not None or password:
            if lock is not None:
                key = lock.key
                kdf_info: Dict[str, Any] = {"algo": vault.ALGO, "params": lock.params}
            else:
                key, kdf_info = self._passphrase_key(password)

            # Encryption: ChaCha20-Poly1305
            nonce = os.urandom(12)
            cipher = ChaCha20Poly1305(key)
            ciphertext = cipher.encrypt(nonce, identity.private_key_jwk.encode(), None)

            data["encrypted"] = True
            data["kdf"] = kdf_info
            data["cipher"] = {
                "algo": "chacha20-poly1305",
                "nonce": base64.b64encode(nonce).decode("utf-8"),
                "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
            }
            # Each further key is encrypted on its own, under the same derived
            # key and a fresh nonce, bound to this DID and to its own slot.
            encrypted_rows = []
            for row in rows:
                row_nonce = os.urandom(12)
                sealed = cipher.encrypt(
                    row_nonce,
                    row.private_key,
                    _row_binding(identity.did, row.id, row.alg, row.public_key),
                )
                encrypted_rows.append(
                    {
                        "id": row.id,
                        "alg": row.alg,
                        "public_key": row.public_key,
                        "cipher": {
                            "algo": "chacha20-poly1305",
                            "nonce": base64.b64encode(row_nonce).decode("utf-8"),
                            "ciphertext": base64.b64encode(sealed).decode("utf-8"),
                        },
                    }
                )
            if encrypted_rows or others:
                data["keys"] = encrypted_rows + others
        else:
            # Plaintext storage, asked for with plain=True (--no-passphrase).
            logger.warning(
                "Saving identity %s WITHOUT a password: the private key is "
                "stored in plaintext. Provide a password to encrypt it.",
                identity.did,
            )
            data["private_key"] = identity.private_key_jwk
            if rows or others:
                data["keys"] = [
                    {
                        "id": row.id,
                        "alg": row.alg,
                        "public_key": row.public_key,
                        "private_key": base64.b64encode(row.private_key).decode("utf-8"),
                        "private_key_sha256": _digest(row.private_key),
                    }
                    for row in rows
                ] + others

        self._sweep_temporary_files(filename)
        try:
            self._write_owner_only(filename, json.dumps(data, indent=2))
        except BaseException:
            if lock is not None:
                # A new lock the file never got: take it out again.
                vault.forget(lock.params)
            raise
        if old_params is not None:
            vault.forget(old_params)
        if lock is not None:
            return f"locked by {lock.words}"
        return "encrypted" if password else "plaintext"

    @staticmethod
    def _write_owner_only(filename: str, text: str) -> None:
        """Put ``text`` at ``filename`` through a temporary file only its
        owner can read or change, moved into place once it is on the disk, so
        there is no moment when the keys are readable by others."""
        if os.name == "nt":  # pragma: no cover - exercised on Windows only
            # A file mode does nothing there: the core gives the file an
            # access list that names this user alone.
            from vouch.keys import vault

            vault.write_owner_only(filename, text)
            return
        temporary = f"{filename}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, filename)
        except BaseException:
            if os.path.exists(temporary):
                os.remove(temporary)
            raise
        os.chmod(filename, 0o600)

    @staticmethod
    def _passphrase_key(password: str) -> Tuple[bytes, Dict[str, Any]]:
        """The key a passphrase makes, under a fresh salt, and the ``kdf``
        member that says how."""
        salt = os.urandom(16)
        # KDF: Scrypt (Standard params for interactive login)
        n_cost = 16384  # 2^14
        r_block = 8
        p_parallel = 1
        kdf = Scrypt(salt=salt, length=32, n=n_cost, r=r_block, p=p_parallel)
        return kdf.derive(password.encode()), {
            "algo": "scrypt",
            "params": {
                "n": n_cost,
                "r": r_block,
                "p": p_parallel,
                "salt": base64.b64encode(salt).decode("utf-8"),
            },
        }

    def _old_vault_params(self, did: str, filename: str) -> Any:
        """The params of the vault lock of the file saved for ``did`` now, or
        None. Only a file that is this user's alone and names this very
        identity counts: a file planted there, naming the lock of another
        identity, must not make a save forget that lock."""
        from vouch.keys import vault

        try:
            data = _read_json_file(filename, owner_only=True)
        except (OSError, IdentityError):
            return None
        if data.get("id") != did or not vault.is_vault_locked(data):
            return None
        return data["kdf"].get("params")

    @staticmethod
    def _sweep_temporary_files(filename: str) -> None:
        """Remove temporary files a stopped save left behind. They hold private
        keys, so they are not left lying around. A save takes milliseconds,
        so a temporary file older than a minute belongs to no live save."""
        for leftover in glob.glob(glob.escape(filename) + ".*.tmp"):
            try:
                if time.time() - os.path.getmtime(leftover) > 60:
                    os.remove(leftover)
            except OSError:
                continue

    def _read_file(self, did: str) -> Dict[str, Any]:
        filename = self._get_filename(did)
        if not os.path.lexists(filename):
            raise FileNotFoundError(f"Identity {did} not found")
        # The file holds a private key: only its owner may read or change it.
        return _read_json_file(filename, owner_only=True)

    def _read_identity(self, did: str) -> Dict[str, Any]:
        """The file saved for ``did``. It has to name this exact DID.

        Raises:
          IdentityError: it names another DID.
        """
        data = self._read_file(did)
        if "id" in data and data["id"] != did:
            raise IdentityError(
                f"the keystore file for {_shown_did(did)} names a different identity"
            )
        return data

    def load_identity(self, did: str, password: Optional[str] = None) -> KeyPair:
        """
        Load identity from disk. Decrypts if encrypted.

        Raises:
          FileNotFoundError: no identity is saved for ``did``.
          IdentityLockedError: the identity is locked and no password was given.
          WrongPasswordError: the password does not open it, or a password was
            given for a file that is not locked (it may have been replaced).
          IdentityDamagedError: the file or a saved key is damaged. A damaged
            key is never replaced with a new one on its own.
          IdentityError: the file names another DID than ``did``.
        """
        return _identity_from_data(self._read_identity(did), did, password)

    @contextlib.contextmanager
    def _identity_lock(self, did: str, timeout: float = 10.0) -> Iterator[None]:
        """Hold the identity's lock while its file is created or changed.

        The lock is held by the operating system on a ".lock" file next to the
        identity, so it is released when the holder exits, even after a crash.

        Raises:
          IdentityBusyError: another program held it for longer than ``timeout``.
          OSError: the lock file cannot be created (for example, a read-only
            keystore).
        """
        path = self._get_filename(did) + ".lock"
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    _try_lock(fd)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise IdentityBusyError(
                            f"the identity for {did} is busy; try again"
                        ) from None
                    time.sleep(0.05)
            try:
                yield
            finally:
                _unlock(fd)
        finally:
            os.close(fd)

    def create_identity(
        self, identity: KeyPair, password: Optional[str] = None, plain: bool = False
    ) -> str:
        """
        Save a new identity, refusing to replace any file already saved under
        its name. It is locked as :meth:`save_identity` locks it, and what
        comes back says how. Two programs creating the same identity at once: one saves,
        the other gets IdentityExistsError.

        A new identity also gets its lineage file (see ``start_lineage``), so
        the agent's first heartbeat session starts at "genesis" with a history
        that is known from the start. Without the file, a restarted agent
        could not tell a lost history from a fresh key.

        Raises:
          IdentityExistsError: a file is already saved under this name.
          LineageError: the lineage file could not be made.
        """
        if not identity.did:
            raise ValueError("Cannot save identity without a DID")
        with self._identity_lock(identity.did):
            if os.path.exists(self._get_filename(identity.did)):
                raise IdentityExistsError(f"an identity is already saved for {identity.did}")
            how = self.save_identity(identity, password, plain)
            self.start_lineage(identity.did)
        return how

    def lineage_dir(self) -> str:
        """Where this keystore keeps its agents' lineage files: ``lineage/``
        inside the key folder (the default heartbeat location for the default
        keystore)."""
        return os.path.join(self.key_dir, "lineage")

    def start_lineage(self, did: str) -> str:
        """Make the lineage file of a newly created identity, recording that
        its session chain starts at "genesis" (``AgentLineageStore`` with
        ``create=True``). An existing lineage file is kept as it is. Call it
        once, when the key is made; ``create_identity`` does.

        Returns:
          The path of the lineage file.

        Raises:
          LineageError: another process holds this DID's lineage, or the file
            is damaged or belongs to another DID.
        """
        from vouch.heartbeat.lineage import AgentLineageStore

        store = AgentLineageStore(did, self.lineage_dir(), create=True)
        try:
            return store.path
        finally:
            store.close()

    def ensure_post_quantum_key(
        self,
        did: str,
        password: Optional[str] = None,
        timeout: float = 10.0,
        suite: str = "mldsa44-jcs-2024",
    ) -> KeyPair:
        """
        Make sure the identity has a saved ML-DSA key (ML-DSA-44), and return the identity.

        An identity created before post-quantum keys were saved (a file with no
        key list) gains one here, once, and keeps it. Its Ed25519 key is left as
        it is. A file that has a key list but no post-quantum key has been
        altered, and is refused rather than given a new key. Two programs that
        call this at the same moment end up with the same key. ``suite``
        picks the level of a new key: "mldsa44-jcs-2024" (the default) or
        "mldsa65-jcs-2024".

        Raises:
          FileNotFoundError: no identity is saved for ``did``.
          IdentityError: locked, wrong password, damaged, or busy.
          OSError: the keystore cannot be written.
        """
        self._sweep_temporary_files(self._get_filename(did))
        identity = self.load_identity(did, password)
        if identity.key_for(MLDSA) is not None:
            return identity
        with self._identity_lock(did, timeout):
            identity = self.load_identity(did, password)
            if identity.key_for(MLDSA) is not None:
                return identity
            data = self._read_identity(did)
            if "keys" in data or not _is_version_one(data):
                raise _damaged(
                    "it has a key list but no post-quantum key, so it was altered. "
                    "Restore it from a backup"
                )
            identity.additional_keys.append(new_post_quantum_key(suite))
            self.save_identity(identity, password)
            logger.warning(
                "Added a post-quantum key (#key-2) to the saved identity %s. Publish it in the "
                "DID document before relying on post-quantum proofs.",
                did,
            )
            return self.load_identity(did, password)

    def ensure_slhdsa128_key(
        self, did: str, password: Optional[str] = None, timeout: float = 10.0
    ) -> KeyPair:
        """
        Make sure the identity has a saved SLH-DSA-SHA2-128s key (the "#key-3"
        slot), and return the identity. Its other keys are left as they are.
        Two programs that call this at the same moment end up with the same
        key.

        Raises:
          FileNotFoundError: no identity is saved for ``did``.
          IdentityError: locked, wrong password, damaged, or busy.
          OSError: the keystore cannot be written.
        """
        self._sweep_temporary_files(self._get_filename(did))
        identity = self.load_identity(did, password)
        if identity.key_for(SLHDSA128) is not None:
            return identity
        with self._identity_lock(did, timeout):
            identity = self.load_identity(did, password)
            if identity.key_for(SLHDSA128) is not None:
                return identity
            identity.additional_keys.append(new_slhdsa128_key())
            self.save_identity(identity, password)
            logger.warning(
                "Added an SLH-DSA key (#key-3) to the saved identity %s. Publish it in the "
                "DID document before relying on its proofs.",
                did,
            )
            return self.load_identity(did, password)

    def slhdsa128_public_key(self, did: str, password: Optional[str] = None) -> Optional[str]:
        """
        The identity's saved SLH-DSA-SHA2-128s public key (a Multikey), or
        None. As :meth:`post_quantum_public_key`: only after the identity has
        been fully read and checked, and None for a locked identity without
        its passphrase.
        """
        try:
            identity = self.load_identity(did, password)
        except IdentityLockedError:
            return None
        key = identity.key_for(SLHDSA128)
        return key.public_key if key else None

    def is_locked(self, did: str) -> bool:
        """True when the identity file for ``did`` is locked with a passphrase."""
        try:
            return _is_locked_data(self._read_identity(did))
        except (FileNotFoundError, IdentityError):
            return False

    def post_quantum_public_key(self, did: str, password: Optional[str] = None) -> Optional[str]:
        """
        The identity's saved ML-DSA public key (a Multikey), or None.

        The key is returned only after the identity has been fully read and
        checked, so a locked identity needs its passphrase. Without it the
        answer is None: a stated key that cannot be checked is never published.

        Raises:
          FileNotFoundError: no identity is saved for ``did``.
          WrongPasswordError, IdentityDamagedError: as for load_identity.
        """
        try:
            identity = self.load_identity(did, password)
        except IdentityLockedError:
            return None
        key = identity.key_for(MLDSA)
        return key.public_key if key else None

    def get_public_key(self, did: str) -> Optional[str]:
        """
        Return the public key JWK stored for ``did``, or None if this keystore
        does not hold that identity.

        The public key is stored in the clear even when the private key is
        encrypted, so no password is needed.
        """
        try:
            filename = self._get_filename(did)
        except ValueError:
            return None
        try:
            data = _read_json_file(filename)
        except (OSError, IdentityError):
            return None
        # Different DIDs can map to the same filename, so the file has to name
        # this exact DID before its key is used for it.
        if not isinstance(data, dict) or data.get("id") != did:
            return None
        public_key = data.get("public_key")
        return public_key if isinstance(public_key, str) and public_key else None

    def file_problem(self, did: Optional[str] = None) -> Optional[str]:
        """What is wrong with the identity file for ``did``, in words, or None.
        Without ``did``: with the first of all the files here that has a
        problem: a damaged one, else one that cannot be opened, else a link."""
        if not os.access(self.key_dir, os.R_OK | os.X_OK):
            return f"the folder {self.key_dir} cannot be opened: Permission denied"
        try:
            paths = [self._path_named_for(did)] if did else self._files()
        except ValueError:
            return None
        found = [_file_problem(path, named=bool(did)) for path in paths]
        return min(filter(None, found), key=_how_bad, default=None)

    def damaged(self) -> Optional[str]:
        """The first damaged identity file, in words, or None. While there is
        one, no signer starts with a saved identity."""
        found = self.file_problem()
        return None if found is None or _how_bad(found) else found

    def _files(self) -> List[str]:
        # The folder's own name is not a pattern: a HOME such as "/home/a[1]"
        # must still list its identities.
        return sorted(glob.glob(os.path.join(glob.escape(self.key_dir), "*.json")))

    def list_identities(self) -> List[Dict[str, Any]]:
        """List all stored identities."""
        import stat

        identities = []
        for filepath in self._files():
            try:
                # Anything that is not a regular file (a directory, a link, a
                # FIFO) is not an identity; it is passed over like a hidden file.
                if not stat.S_ISREG(os.lstat(filepath).st_mode):
                    continue
                data = _read_json_file(filepath)
                if not isinstance(data.get("id"), str) or not data["id"]:
                    continue
                identities.append(
                    {"did": data["id"], "encrypted": _is_locked_data(data), "file": filepath}
                )
            except (OSError, IdentityError):
                continue
        return identities


def _did_key_of_public_jwk(public_key_jwk: str) -> str:
    """The did:key of an Ed25519 public key JWK."""
    from vouch.crypto import multikey

    x = json.loads(public_key_jwk)["x"]
    raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    return "did:key:" + multikey.encode_ed25519_public(raw)


def generate_identity(
    domain: Optional[str] = None,
    post_quantum: bool = True,
    post_quantum_suite: str = "mldsa44-jcs-2024",
) -> KeyPair:
    """Generate a new identity: an Ed25519 key pair and, by default, an
    ML-DSA key for post-quantum signing.

    With a ``domain`` the identity is ``did:web:<domain>``, whose DID document
    is then hosted at that domain. Without one it is a ``did:key``: the DID
    carries its own public key, so what it signs verifies offline with
    nothing hosted.

    The identity also gets an ML-DSA key, so that both keys are saved, and
    can be published, from the start. ``post_quantum_suite`` picks its level:
    "mldsa44-jcs-2024" (ML-DSA-44, the default) or "mldsa65-jcs-2024"
    (ML-DSA-65). ``post_quantum=False`` makes an Ed25519-only identity, for
    the rare case that needs one: it then signs only with post_quantum=False.

    Example:
      ```python
      from vouch import generate_identity

      keys = generate_identity(domain="agent.example.com")
      print(keys.did)  # did:web:agent.example.com
      level_65 = generate_identity(post_quantum_suite="mldsa65-jcs-2024")
      ```

    Raises:
      ValueError: ``post_quantum_suite`` is not one of the two
        ("mldsa87-jcs-2024" is refused while it is switched off).
    """
    key = jwk.JWK.generate(kty="OKP", crv="Ed25519")
    private_key = key.export_private()
    public_key = key.export_public()
    did = f"did:web:{domain}" if domain else _did_key_of_public_jwk(public_key)
    identity = KeyPair(private_key_jwk=private_key, public_key_jwk=public_key, did=did)
    if post_quantum:
        identity.additional_keys.append(new_post_quantum_key(post_quantum_suite))
    return identity


class _DropPlaintextNotice(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return "WITHOUT a password" not in str(record.msg)


@contextlib.contextmanager
def quiet_plaintext_log() -> Iterator[None]:
    """Hold back the keystore's log line about a key saved without a
    passphrase, for a caller that says it in its own words."""
    target = logging.getLogger(__name__)
    notice = _DropPlaintextNotice()
    target.addFilter(notice)
    try:
        yield
    finally:
        target.removeFilter(notice)


def new_keys(did: Optional[str] = None, post_quantum_suite: str = "mldsa44-jcs-2024") -> KeyPair:
    """The keys of a new identity, as ``vouch init`` makes them: an Ed25519
    key and an ML-DSA key (ML-DSA-44 unless ``post_quantum_suite`` names
    "mldsa65-jcs-2024"). The identity is the did:web ``did`` names, else a
    did:key."""
    domain = did[len("did:web:") :] if did and did.startswith("did:web:") else None
    return generate_identity(domain, post_quantum_suite=post_quantum_suite)


def key_file_path(km: "KeyManager", did: str) -> str:
    """Where an identity's key file goes: ``keyfiles/`` beside the keystore
    folder, named like the identity's keystore entry."""
    folder = os.path.join(os.path.dirname(path_as_found(km.key_dir)), "keyfiles")
    return os.path.join(folder, os.path.basename(km._get_filename(did)))


def write_key_file(km: "KeyManager", keys: KeyPair) -> Tuple[Optional[str], Optional[str]]:
    """Write the identity as a key file (the Multikey format ``VOUCH_KEY`` and
    the sidecar's ``--key`` read), readable only by its owner. A file already
    there is kept. Returns ``(path, None)``, or ``(None, why)`` when it could
    not be written."""
    from vouch.keys import keyfile

    path = key_file_path(km, keys.did)
    try:
        if os.path.exists(path):
            return path, None
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        keyfile.save(path, keyfile.from_key_pair(keys))
    except FileExistsError:
        return path, None
    except Exception as e:  # noqa: BLE001 - the identity is saved; say why the copy is not
        return None, str(e)
    return path, None


@dataclass
class NewIdentity:
    """An identity :func:`make_identity` saved."""

    keys: KeyPair
    #: Where it is saved in the keystore.
    path: str
    #: Locked with a passphrase.
    locked: bool = False
    #: The OS vault that keeps its lock, in plain words, or None.
    vault: Optional[str] = None
    #: Its key file, written only when it is saved with no lock at all.
    key_file: Optional[str] = None
    #: Why no key file was written, when one should have been.
    key_file_problem: Optional[str] = None


def make_identity(
    passphrase: Optional[str] = None,
    km: Optional["KeyManager"] = None,
    keys: Optional[KeyPair] = None,
    key_file: bool = True,
    plain: bool = False,
) -> NewIdentity:
    """Make a new identity and save it, the way ``vouch init`` does.

    ``keys`` are made with :func:`new_keys` when not given (a did:key with its
    post-quantum key). They are saved in the keystore (``km``, default the
    usual one), together with the start of their heartbeat lineage. The lock
    is ``passphrase`` when there is one; none at all with ``plain``; else a
    random lock kept in the OS vault; else VOUCH_KEY_PASSPHRASE (see
    :meth:`KeyManager.save_identity`). Only with ``plain`` is a key file
    written too (unless ``key_file`` is False): any other lock would be
    pointless next to a copy of the key in the clear. The passphrase is only
    used here: it is never kept, logged or put in the environment. The
    keystore's log line about a key saved without a passphrase is held back:
    the caller says it.

    Raises:
      IdentityExistsError: an identity is already saved under that name.
      vouch.keys.vault.NoVaultError: no vault and no passphrase, and not
        ``plain``; the message says how to go on.
      Exception: whatever saving it raised (for example OSError).
    """
    km = km if km is not None else KeyManager()
    keys = keys if keys is not None else new_keys()
    with quiet_plaintext_log():
        how = km.create_identity(keys, passphrase or None, plain=plain and not passphrase)
    made = NewIdentity(
        keys=keys,
        path=km._get_filename(keys.did),
        locked=how == "encrypted",
        vault=how[len("locked by ") :] if how.startswith("locked by ") else None,
    )
    if key_file and how == "plaintext":
        made.key_file, made.key_file_problem = write_key_file(km, keys)
    return made
