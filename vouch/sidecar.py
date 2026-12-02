"""
Vouch Protocol signing sidecar (Python).

A small local HTTP server that holds the agent's signing key in its own process,
so the model that asks for signatures never has the key. It speaks the same HTTP
contract as the Go sidecar (``go-sidecar/cmd/vouch-sidecar``), so a tool wrapper
written for one works with the other.

Run it::

    vouch sidecar                                   # the identity `vouch init` saved
    vouch sidecar --allowlist vouch-allowlist.json  # only sign the listed actions
    vouch sidecar --default-validity 10m --max-validity 2h
    vouch sidecar --did did:web:localhost --dev     # throwaway key, local testing
    vouch sidecar --kms aws:alias/vouch-agent       # sign with an Ed25519 key in AWS KMS

Endpoints:

    POST /sign         sign an intent, return a Verifiable Credential
    POST /sign/hybrid  the same, with the post-quantum proof set
    GET  /health       readiness, the agent DID, the last signature time
    GET  /did          the agent DID and its verification method
    GET  /pubkey       the public keys in Multikey form
    GET  /.well-known/did.json  the DID document for the signing key

The caller chooses how long each credential lasts with ``validSeconds``. The
default applies when the caller names none, and the maximum is the longest it
may ask for; both are set when the sidecar starts.

The server listens on 127.0.0.1 by default. To listen on another address, set
``VOUCH_SIDECAR_TOKEN``; the signing endpoints then need the header
``Authorization: Bearer <token>``.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, TextIO, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.keys import (
    MLDSA44,
    IdentityDamagedError,
    IdentityError,
    IdentityLockedError,
    KeyManager,
    KeyPair,
    WrongPasswordError,
    generate_identity,
    passphrase_from_env,
)
from vouch.keys import _MAX_JSON_DEPTH, _JSONProblem, _json_too_deep, _load_json_text
from vouch.keys import _read_rows as read_key_rows
from vouch.signer import Signer

SEED_ENV = "VOUCH_ED25519_SEED"
PRIVATE_KEY_ENV = "VOUCH_PRIVATE_KEY"
DID_ENV = "VOUCH_DID"
PASSPHRASE_ENV = "VOUCH_KEY_PASSPHRASE"
# The same setting under the name vouch.Agent reads; PASSPHRASE_ENV wins when
# both are set.
PASSWORD_ENV = "VOUCH_KEY_PASSWORD"
TOKEN_ENV = "VOUCH_SIDECAR_TOKEN"
HOST_ENV = "VOUCH_SIDECAR_HOST"
DEFAULT_VALIDITY_ENV = "VOUCH_SIDECAR_DEFAULT_VALIDITY"
MAX_VALIDITY_ENV = "VOUCH_SIDECAR_MAX_VALIDITY"
KMS_ENV = "VOUCH_SIDECAR_KMS"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8877
DEFAULT_VALIDITY = "5m"
DEFAULT_MAX_VALIDITY = "1h"

MAX_BODY_BYTES = 1 << 20
MAX_LOGGED_TEXT = 128

KEY_FROM_FILE = "key file"
KEY_FROM_ENV = "environment"
KEY_FROM_KEYSTORE = "keystore"
KEY_EPHEMERAL = "ephemeral"
KEY_FROM_CLOUD = "cloud key"

PQ_SAVED = "saved"
PQ_PER_RUN = "per-run"
PQ_NONE = "none"
# The Go sidecar sends the same text.
_CLOUD_DID_NOT_SIGN = "signing failed: the cloud key service did not sign"

# The Go sidecar sends the same text.
_NO_PQ_WITH_CLOUD_KEY = (
    "this sidecar signs with a cloud key, which has no post-quantum key. "
    "Use /sign, or start the sidecar on a saved identity with --hybrid for post-quantum proofs"
)

# The Go sidecar sends the same text. The flags it names do not exist in
# releases that would replace the identity, so an older `vouch` stops with an
# error instead of making a new identity.
_NO_SAVED_PQ_KEY = (
    "this identity has no saved post-quantum key. Upgrade the Python package "
    "(pip install -U vouch-protocol), then run `vouch init --did <your DID> "
    "--add-post-quantum-key`: it keeps your key and adds the post-quantum one"
)


def _upgrade_advice(did: str) -> str:
    """_NO_SAVED_PQ_KEY with the identity's own DID filled in (as Go's upgradeAdvice)."""
    if not did:
        return _NO_SAVED_PQ_KEY
    return (
        "this identity has no saved post-quantum key. Upgrade the Python package "
        f"(pip install -U vouch-protocol), then run `vouch init --did {did} "
        "--add-post-quantum-key`: it keeps your key and adds the post-quantum one"
    )


# What to do about a missing post-quantum key, by where the key came from.
_NO_PQ_KEY_BY_SOURCE = {
    KEY_FROM_ENV: (
        "--hybrid needs a post-quantum key, and a key given in the environment carries none. "
        "Use the identity `vouch init` saved instead, or pass its file with --key"
    ),
    KEY_FROM_FILE: (
        "--hybrid needs a post-quantum key, and this key file carries none. Pass an identity "
        "file from ~/.vouch/keys made by `vouch init` instead"
    ),
}


def _no_pq_key_message(source: str, did: str, file_names_identity: bool) -> str:
    """What to do about a missing post-quantum key, for this identity."""
    if source == KEY_FROM_FILE and file_names_identity:
        return (
            f"--hybrid needs a post-quantum key, and this identity file carries none. Run "
            f"`vouch init --did {did} --add-post-quantum-key` to add one, or start the "
            f"sidecar with `--did {did}` instead of --key, which adds it"
        )
    return _NO_PQ_KEY_BY_SOURCE.get(source) or _upgrade_advice(did)


PROOF_CLASSICAL = "eddsa-jcs-2022"
PROOF_HYBRID = "eddsa-jcs-2022+mldsa44-jcs-2024"


# Numbers every sidecar can carry exactly: JavaScript and Go hold JSON numbers
# as doubles, so a larger one would be signed as a different value.
_MAX_SAFE_INTEGER = (1 << 53) - 1
_NUMBER_LIMIT_TEXT = (
    f"numbers in an intent must be between -{_MAX_SAFE_INTEGER} and {_MAX_SAFE_INTEGER}"
)


class _NumberTooLarge(ValueError):
    pass


class _RepeatedRequestMember(ValueError):
    pass


def _unique_request_members(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """Readers differ on which copy of a repeated member wins, so a request
    that repeats one is refused, as in the Go and TypeScript sidecars."""
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _RepeatedRequestMember(key)
        result[key] = value
    return result


def _bounded_int(text: str) -> int:
    if len(text.lstrip("-")) > 16:  # 2^53-1 has 16 digits
        raise _NumberTooLarge(text)
    value = int(text)
    if abs(value) > _MAX_SAFE_INTEGER:
        raise _NumberTooLarge(text)
    return value


def _bounded_float(text: str) -> float:
    value = float(text)
    if not abs(value) <= _MAX_SAFE_INTEGER:
        raise _NumberTooLarge(text)
    return value


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


# How deeply a request may nest objects and lists. The Go and TypeScript
# sidecars use the same limit, checked the same way: one scan of the raw body
# before it is parsed (vouch.keys._json_too_deep).
MAX_REQUEST_DEPTH = _MAX_JSON_DEPTH
_TOO_DEEP_TEXT = f"the request is nested too deeply (more than {MAX_REQUEST_DEPTH} levels)"
_NOT_UNICODE_TEXT = "cannot sign this intent: it contains text that is not valid Unicode"


def _request_problem(value: Any) -> Optional[str]:
    """Why a decoded request cannot be signed exactly, or None: a string that
    is not valid Unicode (a lone surrogate, keys included). Depth was checked
    on the raw body already."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return _NOT_UNICODE_TEXT
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return None


class SidecarError(ValueError):
    """A problem with how the sidecar was configured or started."""


# ---------------------------------------------------------------------------
# Durations
# ---------------------------------------------------------------------------

_DURATION_PART = re.compile(r"(\d+)([hms])")


def parse_duration(text: str) -> int:
    """Turn ``"90"``, ``"90s"``, ``"5m"`` or ``"1h30m"`` into whole seconds.

    Raises:
      SidecarError: the text is not a duration.
    """
    raw = (text or "").strip().lower()
    if raw.isdigit():
        return int(raw)
    parts = _DURATION_PART.findall(raw)
    if not parts or "".join(n + unit for n, unit in parts) != raw:
        raise SidecarError(f"{text!r} is not a duration. Use a form such as 30s, 5m or 1h")
    scale = {"h": 3600, "m": 60, "s": 1}
    return sum(int(n) * scale[unit] for n, unit in parts)


def validity_window(default_validity: str, max_validity: str) -> Tuple[int, int]:
    """Check the two validity settings and return them in seconds."""
    default_seconds = parse_duration(default_validity)
    max_seconds = parse_duration(max_validity)
    if default_seconds < 1:
        raise SidecarError("--default-validity must be at least one second, for example 5m")
    if max_seconds < default_seconds:
        raise SidecarError(
            f"--default-validity ({default_validity}) is longer than --max-validity "
            f"({max_validity}): raise the maximum or lower the default"
        )
    return default_seconds, max_seconds


# ---------------------------------------------------------------------------
# Which identity to sign as
# ---------------------------------------------------------------------------


@dataclass
class ResolvedIdentity:
    """The agent the sidecar signs as, and the key it signs with."""

    did: str
    private_jwk: str = field(repr=False)
    source: str = ""
    # The identity's saved ML-DSA-44 key as raw (public, secret) bytes, or None.
    mldsa44: Optional[Tuple[bytes, bytes]] = field(default=None, repr=False)
    # True when the post-quantum key was created and saved just now.
    added_post_quantum_key: bool = False
    # True when a key file names its identity (an identity file, not a bare JWK).
    file_names_identity: bool = False


def _b64url_decode(value: str) -> bytes:
    """Strict base64url, unpadded or with exactly the padding its length
    needs, written the canonical way (as the Go and TypeScript sidecars read
    it)."""
    text = value.rstrip("=") if isinstance(value, str) else ""
    padding = len(value) - len(text) if isinstance(value, str) else 0
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+", text):
        raise ValueError("not base64url")
    if padding not in (0, -len(text) % 4) or len(text) % 4 == 1:
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64url_encode(raw) != text:
        raise ValueError("not canonical base64url")
    return raw


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _public_from_seed(seed: bytes) -> bytes:
    return (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )


def _checked_private_jwk(raw: Any) -> str:
    """Validate a private Ed25519 JWK and return it as a compact JSON string.

    The public half stated in the JWK must match the private half.
    """
    try:
        # As strict as an identity file: no NaN, no 4301-digit integers.
        jwk = _load_json_text(raw) if isinstance(raw, str) else raw
    except _JSONProblem as problem:
        if str(problem).startswith("it is not valid JSON"):
            raise SidecarError("the private key is not a JWK") from None
        raise SidecarError(f"the private key is not a JWK: {problem}") from None
    if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise SidecarError("the key must be an Ed25519 JWK (kty OKP, crv Ed25519)")
    d = jwk.get("d")
    if not isinstance(d, str) or not d:
        raise SidecarError('the key has no private part (the JWK "d" member is missing)')
    try:
        seed = _b64url_decode(d)
    except (ValueError, TypeError):
        seed = b""
    if len(seed) != 32:
        raise SidecarError("the private key must be 32 bytes, base64url-encoded")
    public = _public_from_seed(seed)
    stated = jwk.get("x")
    # "x" is compared as exact, unpadded base64url text, as every reader does.
    if "x" in jwk and stated != _b64url_encode(public):
        raise SidecarError("the public key in the key file does not match its private key")
    # Written the one canonical way: jwcrypto 1.6 refuses a padded "d".
    return json.dumps(
        {"kty": "OKP", "crv": "Ed25519", "d": _b64url_encode(seed), "x": _b64url_encode(public)},
        separators=(",", ":"),
    )


def _identity_from_key_file(path: str, did: Optional[str]) -> ResolvedIdentity:
    from vouch.keys import _check_ed25519_halves, _damaged, _read_json_file

    try:
        # A path named on the command line may be a link (a Kubernetes
        # Secret volume): it is followed, and the file it leads to is checked.
        data = _read_json_file(path, follow_links=True)
    except OSError as e:
        raise SidecarError(f"cannot read the key file: {e.strerror or e}") from None
    except IdentityDamagedError as e:
        raise SidecarError(f"the key file is damaged: {e}") from None

    file_did = data.get("id") if isinstance(data.get("id"), str) else None
    if type(data.get("encrypted", False)) is not bool:
        raise SidecarError("the key file is damaged: its 'encrypted' member is not true or false")
    if data.get("encrypted", False):
        raise SidecarError(
            "the key file is locked with a passphrase. Keep it in the keystore and start "
            "the sidecar with --did, which asks for the passphrase"
        )
    private = data["private_key"] if "private_key" in data else data
    if isinstance(private, str):
        # The JWK text inside the file is held to the same rules as the file.
        try:
            _load_json_text(private)
        except _JSONProblem as problem:
            if not str(problem).startswith("it is not valid JSON"):
                raise SidecarError(f"the key file is damaged: {_damaged(str(problem))}") from None
    private_jwk = _checked_private_jwk(private)
    if file_did is not None:
        # An identity file states its public key; it must be this key's.
        public_key = data.get("public_key")
        try:
            if not isinstance(public_key, str) or not public_key:
                raise _damaged("it has no public key")
            _check_ed25519_halves(private_jwk, public_key)
        except IdentityDamagedError as e:
            raise SidecarError(f"the key file is damaged: {e}") from None

    if did and file_did and did != file_did:
        raise SidecarError(f"the key file is for {file_did}, but --did is {did}")
    chosen = did or file_did
    if not chosen:
        raise SidecarError("--did is required: this key file does not name an identity")
    try:
        rows, _ = read_key_rows({**data, "id": file_did or chosen}, None)
    except IdentityError as e:
        raise SidecarError(f"the key file is damaged: {e}") from None
    saved = KeyPair(private_jwk, "", chosen, rows).mldsa44_keypair()
    return ResolvedIdentity(
        did=chosen,
        private_jwk=private_jwk,
        source=KEY_FROM_FILE,
        mldsa44=saved,
        file_names_identity=bool(file_did),
    )


def _no_key_error(did: Optional[str]) -> SidecarError:
    if did:
        return SidecarError(
            f"no signing key for {did}: create it with `vouch init`, or pass --key <file>. "
            "For local testing, --dev uses a throwaway key"
        )
    return SidecarError(
        "no signing key found: create an identity with `vouch init`, "
        "or pass --key <file>. For local testing, --did did:web:localhost --dev uses a "
        "throwaway key"
    )


def _identity_from_keystore(
    did: Optional[str],
    environ: Mapping[str, str],
    ask_passphrase: Optional[Callable[[str], str]],
    need_post_quantum: bool = False,
) -> ResolvedIdentity:
    try:
        km = KeyManager()
    except OSError as e:
        raise SidecarError(e.strerror or str(e)) from None
    stored = sorted({entry["did"] for entry in km.list_identities()})
    if not did:
        if not stored:
            raise _no_key_error(None)
        if len(stored) > 1:
            raise SidecarError(
                f"several identities found ({', '.join(stored)}): choose one with --did"
            )
        did = stored[0]
    try:
        stored = km._read_file(did)
    except FileNotFoundError:
        raise _no_key_error(did) from None
    except IdentityDamagedError as e:
        raise SidecarError(f"the identity for {did} is damaged: {e}") from None
    except ValueError:  # a DID that makes no usable file name
        raise _no_key_error(did) from None
    except OSError as e:
        raise SidecarError(f"cannot read the identity for {did}: {e.strerror or e}") from None
    if stored.get("id") != did:
        raise SidecarError(f"the keystore file for {did} names a different identity")

    # A passphrase set in the environment (VOUCH_KEY_PASSPHRASE, or
    # VOUCH_KEY_PASSWORD) is always used, so a locked file swapped for an
    # unlocked one is noticed instead of loaded.
    passphrase = passphrase_from_env(environ) or ""
    try:
        try:
            keys = km.load_identity(did, passphrase or None)
        except IdentityLockedError:
            passphrase = ask_passphrase(did) if ask_passphrase else ""
            if not passphrase:
                raise SidecarError(
                    f"the identity for {did} is locked with a passphrase. Run the sidecar in a "
                    f"terminal to be asked for it, or set {PASSPHRASE_ENV}"
                ) from None
            keys = km.load_identity(did, passphrase)
    except WrongPasswordError as e:
        if "not locked" in str(e):
            raise SidecarError(str(e)) from None
        raise SidecarError(f"wrong passphrase for {did}") from None
    except IdentityDamagedError as e:
        raise SidecarError(f"the identity for {did} is damaged: {e}") from None
    if keys.did != did:
        raise SidecarError(f"the keystore file for {did} names a different identity")
    added = False
    if need_post_quantum and keys.key_for(MLDSA44) is None:
        # An identity from before post-quantum keys were saved gains one here,
        # once. Its Ed25519 key is left as it is.
        try:
            keys = km.ensure_post_quantum_key(did, passphrase or None)
        except IdentityError as e:
            raise SidecarError(f"cannot add the post-quantum key for {did}: {e}") from None
        except OSError as e:
            raise SidecarError(
                f"cannot save the post-quantum key for {did}: {e.strerror or e}"
            ) from None
        except ImportError:
            raise SidecarError(
                "--hybrid needs the post-quantum package: pip install pqcrypto"
            ) from None
        added = True
    return ResolvedIdentity(
        did=did,
        private_jwk=_checked_private_jwk(keys.private_key_jwk),
        source=KEY_FROM_KEYSTORE,
        mldsa44=keys.mldsa44_keypair(),
        added_post_quantum_key=added,
    )


def resolve_identity(*args: Any, **kwargs: Any) -> ResolvedIdentity:
    """Work out which agent to sign as and load its key (see
    _resolve_identity). A --did that is the did:key of a different key is
    refused, because every credential would fail to verify."""
    identity = _resolve_identity(*args, **kwargs)
    if identity.did.startswith("did:key:"):
        from .multikey import encode_ed25519_public

        jwk = json.loads(identity.private_jwk)
        own = "did:key:" + encode_ed25519_public(_public_from_seed(_b64url_decode(jwk["d"])))
        if identity.did != own:
            raise SidecarError(
                f"--did {identity.did} is the did:key of a different key; this key's did:key is {own}"
            )
    return identity


def _resolve_identity(
    *,
    did: Optional[str] = None,
    key_path: Optional[str] = None,
    dev: bool = False,
    environ: Optional[Mapping[str, str]] = None,
    ask_passphrase: Optional[Callable[[str], str]] = None,
    need_post_quantum: bool = False,
) -> ResolvedIdentity:
    """Work out which agent to sign as and load its key.

    With nothing configured the keystore is used: the identity for ``did``, or
    the only identity there when ``did`` is not given. An explicit key file or
    an environment key takes its place, and ``dev`` swaps in a random key for
    one run. When none of these yields a key this raises: the sidecar never
    invents a lasting key.

    Raises:
      SidecarError: no usable key, or the settings contradict each other.
    """
    env = os.environ if environ is None else environ
    env_jwk = env.get(PRIVATE_KEY_ENV, "")
    env_seed = env.get(SEED_ENV, "")
    did = did or None

    explicit = [name for name, value in (("--key", key_path), (PRIVATE_KEY_ENV, env_jwk)) if value]
    if env_seed:
        explicit.append(SEED_ENV)
    if len(explicit) > 1:
        raise SidecarError(f"set only one of {' and '.join(explicit)}")

    if key_path:
        return _identity_from_key_file(key_path, did)

    if env_jwk or env_seed:
        chosen = did or env.get(DID_ENV)
        if not chosen:
            raise SidecarError(f"--did is required with {explicit[0]}")
        if env_jwk:
            return ResolvedIdentity(chosen, _checked_private_jwk(env_jwk), KEY_FROM_ENV)
        text = env_seed.strip()
        seed = bytes.fromhex(text) if re.fullmatch(r"[0-9a-fA-F]{64}", text) else b""
        if len(seed) != 32:
            # The value is not echoed: it is a secret.
            raise SidecarError(f"{SEED_ENV} must be 64 hex characters")
        jwk = {"kty": "OKP", "crv": "Ed25519", "d": _b64url_encode(seed)}
        return ResolvedIdentity(chosen, _checked_private_jwk(jwk), KEY_FROM_ENV)

    if dev:
        if not did:
            raise SidecarError("--did is required with --dev, for example --did did:web:localhost")
        return ResolvedIdentity(did, generate_identity().private_key_jwk, KEY_EPHEMERAL)

    # VOUCH_DID names the saved identity when --did does not.
    return _identity_from_keystore(
        did or env.get(DID_ENV) or None, env, ask_passphrase, need_post_quantum
    )


# ---------------------------------------------------------------------------
# Listening address and allow-list
# ---------------------------------------------------------------------------


def is_loopback_host(host: str) -> bool:
    """True when ``host`` only accepts connections from this machine."""
    if host.lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    # ::ffff:127.0.0.1 is 127.0.0.1. Whether CPython says so on its own
    # depends on its patch level, so the IPv4 address is checked instead.
    mapped = getattr(address, "ipv4_mapped", None)
    return (address if mapped is None else mapped).is_loopback


def _host_name(host_header: str) -> Optional[str]:
    """The host name a Host header names, or None when the header is malformed.

    A port, when there is one, must be exactly ":" and 1 to 5 digits up to
    65535. A zone id ([::1%25lo]) is refused: it names an interface, which a
    local request has no reason to send.
    """
    host = host_header
    rest = ""
    if host.startswith("["):  # [::1]:8877
        host, closed, rest = host[1:].partition("]")
        if not closed:
            return None
    elif host.count(":") == 1:  # name:port
        host, _, port = host.partition(":")
        rest = ":" + port
    if rest:
        port_match = re.fullmatch(r":([0-9]{1,5})", rest)
        if not port_match or int(port_match.group(1)) > 65535:
            return None
    if "%" in host:
        return None
    return host


def check_exposure(host: str, token: str) -> None:
    """Refuse a listening address other machines can reach unless a token is set."""
    if is_loopback_host(host) or token:
        return
    raise SidecarError(
        f"refusing to listen on {host!r} without {TOKEN_ENV}: other machines could ask this "
        f"sidecar to sign. Set {TOKEN_ENV}, or keep the default --host {DEFAULT_HOST}"
    )


def load_allowlist(path: str, did: str) -> FrozenSet[str]:
    """Read the action names from an allow-list file such as vouch-allowlist.json."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise SidecarError(f"cannot read the allow-list: {e.strerror or e}") from None
    # The same strict reading as identity files: depth first, then no NaN or
    # Infinity, and no integer longer than every reader can hold.
    if _json_too_deep(raw):
        raise SidecarError(
            f"{path} cannot be used: it is nested too deeply (more than {_MAX_JSON_DEPTH} levels)"
        )
    try:
        doc = _load_json_text(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise SidecarError(f"{path} is not valid JSON") from None
    except _JSONProblem as problem:
        if str(problem).startswith("it is not valid JSON"):
            raise SidecarError(f"{path} is not valid JSON") from None
        raise SidecarError(f"{path} cannot be used: {problem}") from None
    if not isinstance(doc, dict):
        raise SidecarError(f"{path} is not an allow-list")
    issuer = doc.get("issuer")
    if "issuer" in doc and not isinstance(issuer, str):
        raise SidecarError(f"{path} cannot be used: its issuer is not a DID")
    if issuer and issuer != did:
        raise SidecarError(f"{path} is for {issuer}, but this sidecar signs as {did}")
    actions = doc.get("actions")
    names = frozenset(
        a["name"]
        for a in (actions if isinstance(actions, list) else [])
        if isinstance(a, dict) and isinstance(a.get("name"), str) and a["name"]
    )
    if not names:
        raise SidecarError(f"{path} names no actions")
    return names


# ---------------------------------------------------------------------------
# The sidecar itself: one request in, one response out
# ---------------------------------------------------------------------------


@dataclass
class SidecarConfig:
    """How one sidecar behaves."""

    did: str
    key_source: str = KEY_FROM_KEYSTORE
    token: str = ""
    allowed_actions: Optional[FrozenSet[str]] = None
    default_valid_seconds: int = 300
    max_valid_seconds: int = 3600
    hybrid: bool = False
    # Where the ML-DSA-44 key comes from: "saved" with the identity, "per-run"
    # (generated for this process, as --dev does), or "none".
    post_quantum: str = PQ_PER_RUN
    loopback_only: bool = True
    verbose: bool = False


@dataclass
class Response:
    """What the sidecar answers."""

    status: int
    body: bytes
    content_type: str = "application/json"
    www_authenticate: bool = False

    def json(self) -> Any:
        return json.loads(self.body)


class _Refusal(Exception):
    def __init__(self, status: int, reason: str, challenge: bool = False) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.challenge = challenge


def _clip(text: str) -> str:
    return text if len(text) <= MAX_LOGGED_TEXT else text[:MAX_LOGGED_TEXT]


class Sidecar:
    """Holds the signer and answers requests.

    ``handle`` takes a request in plain values and returns a :class:`Response`,
    so it can be driven by any HTTP server, or by a test, without a socket.
    """

    def __init__(
        self, signer: Signer, config: SidecarConfig, log_stream: Optional[TextIO] = None
    ) -> None:
        if config.default_valid_seconds < 1 or config.max_valid_seconds < 1:
            raise SidecarError("validity settings must be at least one second")
        if config.default_valid_seconds > config.max_valid_seconds:
            raise SidecarError("the default validity is longer than the maximum")
        self._signer = signer
        self._cfg = config
        self._log_stream = log_stream
        self._log_lock = threading.Lock()
        self._last_signed_at: Optional[str] = None
        self._public_multikey = signer.get_public_key_multikey()
        self._pq_multikey: Optional[str] = None
        if config.post_quantum not in (PQ_SAVED, PQ_PER_RUN, PQ_NONE):
            raise SidecarError("post_quantum must be saved, per-run or none")
        if config.hybrid and config.post_quantum == PQ_NONE:
            raise SidecarError(_upgrade_advice(config.did))
        if config.post_quantum != PQ_NONE:
            # Have the ML-DSA-44 key ready now, so /pubkey lists it from the
            # start (a per-run key, as --dev makes, included). With --hybrid,
            # a missing package stops startup instead of failing every request.
            try:
                if config.hybrid:
                    from vouch import data_integrity_hybrid

                    data_integrity_hybrid._import_pqcrypto()
                self._pq_multikey = signer.public_key_mldsa44_multikey()
            except ImportError:
                if config.hybrid:
                    raise SidecarError(
                        "--hybrid needs the post-quantum package: pip install pqcrypto"
                    ) from None
                # Without the package no per-run key can be made; /pubkey
                # lists the Ed25519 key alone.

    # -- public surface -----------------------------------------------------

    @property
    def config(self) -> SidecarConfig:
        return self._cfg

    def handle(self, method: str, target: str, headers: Mapping[str, str], body: bytes) -> Response:
        """Answer one HTTP request. Never raises."""
        # Header values are used with the spaces and tabs around them removed,
        # as in the Go and TypeScript sidecars.
        lowered = {k.lower(): v.strip(" \t") for k, v in headers.items()}
        # The path is the raw request target up to any query, compared as it
        # is: no percent-decoding and no tidying of "//" or "/./".
        path = target.partition("?")[0]
        signing = path in ("/sign", "/sign/hybrid")
        info: Dict[str, Any] = {}
        try:
            if not path.startswith("/"):
                raise _Refusal(400, "the request target must be a path")
            self._guard_host(lowered.get("host", ""))
            response = self._route(method, path, lowered, body, info)
        except _Refusal as refusal:
            response = Response(
                refusal.status,
                (refusal.reason + "\n").encode("utf-8"),
                "text/plain; charset=utf-8",
                www_authenticate=refusal.challenge,
            )
            info["reason"] = refusal.reason
        except Exception as e:  # noqa: BLE001 - never drop the connection without an answer
            reason = f"internal error: {type(e).__name__}"
            response = Response(500, (reason + "\n").encode("utf-8"), "text/plain; charset=utf-8")
            info["reason"] = reason

        if self._cfg.verbose:
            self._log("DEBUG", "request", method=method, path=_clip(path), status=response.status)
        if signing and response.status == 200:
            self._log(
                "INFO",
                "signed",
                did=self._cfg.did,
                action=info.get("action", ""),
                credential_id=info.get("credential_id", ""),
                valid_until=info.get("valid_until", ""),
                proof=info.get("proof", ""),
            )
        elif signing:
            self._log(
                "WARN",
                "refused",
                status=response.status,
                reason=info.get("reason", ""),
                action=info.get("action", ""),
            )
        return response

    # -- routing ------------------------------------------------------------

    def _route(
        self,
        method: str,
        path: str,
        headers: Mapping[str, str],
        body: bytes,
        info: Dict[str, Any],
    ) -> Response:
        if path == "/sign":
            return self._sign(method, headers, body, info, post_quantum=self._cfg.hybrid)
        if path == "/sign/hybrid":
            return self._sign(method, headers, body, info, post_quantum=True)
        if path == "/health":
            return self._json(self._health())
        if path == "/did":
            return self._json({"did": self._cfg.did, "verificationMethod": self._method_id()})
        if path == "/pubkey":
            return self._json(self._pubkey())
        if path == "/.well-known/did.json":
            return self._json(self._did_document())
        raise _Refusal(404, "not found")

    def _guard_host(self, host_header: str) -> None:
        if not self._cfg.loopback_only:
            return
        host = _host_name(host_header)
        if host is None or not is_loopback_host(host):
            raise _Refusal(403, "this sidecar only answers local requests")

    def _authorized(self, headers: Mapping[str, str]) -> bool:
        if not self._cfg.token:
            return True
        header = headers.get("authorization", "")
        if not header.startswith("Bearer "):
            return False
        # Compare digests so the check takes the same time whatever was sent.
        got = hashlib.sha256(header[len("Bearer ") :].encode("utf-8")).digest()
        want = hashlib.sha256(self._cfg.token.encode("utf-8")).digest()
        return hmac.compare_digest(got, want)

    # -- signing ------------------------------------------------------------

    def _sign(
        self,
        method: str,
        headers: Mapping[str, str],
        body: bytes,
        info: Dict[str, Any],
        post_quantum: bool,
    ) -> Response:
        if method != "POST":
            raise _Refusal(405, "method not allowed")
        if not self._authorized(headers):
            raise _Refusal(401, "a valid bearer token is required", challenge=True)
        media_type = headers.get("content-type", "").split(";", 1)[0].strip(" \t").lower()
        if media_type != "application/json":
            raise _Refusal(415, "Content-Type must be application/json")
        if len(body) > MAX_BODY_BYTES:
            raise _Refusal(413, "the request is too large")
        # Depth first, on the raw body, whatever else is wrong with it.
        if _json_too_deep(body, MAX_REQUEST_DEPTH):
            raise _Refusal(400, _TOO_DEEP_TEXT)
        try:
            request = json.loads(
                body.decode("utf-8"),
                parse_int=_bounded_int,
                parse_float=_bounded_float,
                parse_constant=_no_constant,
                object_pairs_hook=_unique_request_members,
            )
        except _NumberTooLarge:
            raise _Refusal(400, _NUMBER_LIMIT_TEXT) from None
        except _RepeatedRequestMember:
            raise _Refusal(400, "invalid request: the body repeats a member name") from None
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
            raise _Refusal(400, "invalid request: the body is not JSON") from None
        # Unicode before the shape, in the order the Go and TypeScript
        # sidecars check them too.
        problem = _request_problem(request)
        if problem is not None:
            raise _Refusal(400, problem)
        if not isinstance(request, dict):
            raise _Refusal(400, "invalid request: the body must be a JSON object")

        intent = request.get("intent")
        if request.get("payload") is not None:
            raise _Refusal(400, "this sidecar signs an intent; the payload form is not served here")
        if not isinstance(intent, dict):
            raise _Refusal(400, "the request needs an intent with action, target and resource")
        # Checked here, after the intent is known to be an object and before its
        # members are, in the same place as the Go and TypeScript sidecars.
        if post_quantum and self._cfg.post_quantum == PQ_NONE:
            raise _Refusal(
                409,
                _NO_PQ_WITH_CLOUD_KEY
                if self._cfg.key_source == KEY_FROM_CLOUD
                else _upgrade_advice(self._cfg.did),
            )
        for name in ("action", "target", "resource"):
            if not isinstance(intent.get(name), str) or not intent[name]:
                raise _Refusal(400, f"intent.{name} is required and must be a string")
        info["action"] = _clip(intent["action"])
        allowed = self._cfg.allowed_actions
        if allowed is not None and intent["action"] not in allowed:
            raise _Refusal(403, "this sidecar does not sign that action")

        valid_seconds = self._validity(request)
        options: Dict[str, Any] = {"intent": intent, "valid_seconds": valid_seconds}
        score = request.get("reputationScore")
        if score is not None:
            if isinstance(score, bool) or not isinstance(score, int):
                raise _Refusal(400, "reputationScore must be a whole number")
            options["reputation_score"] = max(0, min(100, score))
        chain = request.get("delegationChain")
        if chain:
            if not isinstance(chain, list) or not all(isinstance(link, dict) for link in chain):
                raise _Refusal(400, "delegationChain must be a list of objects")
            options["delegation_chain"] = chain
        status = request.get("credentialStatus")
        if status is not None:
            if not isinstance(status, dict):
                raise _Refusal(400, "credentialStatus must be an object")
            options["credential_status"] = status
        try:
            if post_quantum:
                info["proof"] = PROOF_HYBRID
                credential = self._signer.sign_hybrid(**options)
                self._pq_multikey = self._signer.public_key_mldsa44_multikey()
            else:
                info["proof"] = PROOF_CLASSICAL
                credential = self._signer.sign(**options)
        except ImportError:
            raise _Refusal(
                501, "post-quantum signing needs the pqcrypto package on the sidecar"
            ) from None
        except RecursionError:
            raise _Refusal(400, _TOO_DEEP_TEXT) from None
        except Exception as e:  # noqa: BLE001 - sorted below
            from .kms import KMSError

            if isinstance(e, KMSError) or self._cfg.key_source == KEY_FROM_CLOUD:
                # The key service failed, not the request. The caller gets a
                # fixed text (the service's own error can name accounts and
                # roles); the detail goes to this sidecar's log only. The Go
                # sidecar sends the same text.
                self._log(
                    "ERROR",
                    "the cloud key service did not sign",
                    error=_clip(f"{type(e).__name__}: {e}"),
                )
                raise _Refusal(500, _CLOUD_DID_NOT_SIGN) from None
            if isinstance(e, ValueError):
                raise _Refusal(400, f"cannot sign this intent: {e}") from None
            raise _Refusal(500, f"internal error: {type(e).__name__}") from None

        info["credential_id"] = credential.get("id", "")
        info["valid_until"] = credential.get("validUntil", "")
        self._last_signed_at = _utc_now()
        return self._json(credential)

    def _validity(self, request: Dict[str, Any]) -> int:
        """How long the credential lasts. The caller chooses; none means the default."""
        requested = request.get("validSeconds") or request.get("valid_seconds") or 0
        if isinstance(requested, bool) or not isinstance(requested, int):
            raise _Refusal(400, "validSeconds must be a whole number of seconds")
        if requested == 0:
            return self._cfg.default_valid_seconds
        if requested < 0 or requested > self._cfg.max_valid_seconds:
            raise _Refusal(
                400,
                f"validity must be between 1 and {self._cfg.max_valid_seconds} seconds; "
                f"leave it out for the default of {self._cfg.default_valid_seconds}",
            )
        return requested

    # -- read-only endpoints ------------------------------------------------

    def _method_id(self) -> str:
        return self._signer.verification_method_id()

    def _health(self) -> Dict[str, Any]:
        return {
            "status": "operational",
            "ready": True,
            "mode": "standard",
            "did": self._cfg.did,
            "key": self._cfg.key_source,
            "hybrid": self._cfg.hybrid,
            "postQuantumKey": self._cfg.post_quantum,
            "defaultValiditySeconds": self._cfg.default_valid_seconds,
            "maxValiditySeconds": self._cfg.max_valid_seconds,
            "lastSignedAt": self._last_signed_at,
        }

    def _pubkey(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "verificationMethod": self._method_id(),
            "publicKeyMultibase": self._public_multikey,
        }
        if self._pq_multikey:
            out["mldsa44"] = {
                "verificationMethod": self._signer.mldsa44_verification_method_id(),
                "publicKeyMultibase": self._pq_multikey,
            }
        return out

    def _did_document(self) -> Dict[str, Any]:
        method = self._method_id()
        methods: List[Dict[str, str]] = [
            {
                "id": method,
                "type": "Multikey",
                "controller": self._cfg.did,
                "publicKeyMultibase": self._public_multikey,
            }
        ]
        assertion = [method]
        if self._cfg.hybrid and self._pq_multikey:
            pq_method = self._signer.mldsa44_verification_method_id()
            methods.append(
                {
                    "id": pq_method,
                    "type": "Multikey",
                    "controller": self._cfg.did,
                    "publicKeyMultibase": self._pq_multikey,
                }
            )
            assertion.append(pq_method)
        return {
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1",
            ],
            "id": self._cfg.did,
            "verificationMethod": methods,
            "assertionMethod": assertion,
            "authentication": [method],
        }

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _json(value: Any) -> Response:
        return Response(200, (json.dumps(value) + "\n").encode("utf-8"))

    def _log(self, level: str, message: str, **fields: Any) -> None:
        """Write one JSON line. Logs carry the action and credential ID, never
        the key, the token, or the request body."""
        stream = self._log_stream
        if stream is None:
            return
        line = json.dumps({"time": _utc_now(), "level": level, "msg": message, **fields})
        with self._log_lock:
            stream.write(line + "\n")
            stream.flush()

    def log_startup(self, address: str) -> None:
        self._log(
            "INFO",
            "vouch-sidecar listening",
            address=address,
            did=self._cfg.did,
            key=self._cfg.key_source,
            public_key=self._public_multikey,
            hybrid=self._cfg.hybrid,
            post_quantum_key=self._cfg.post_quantum,
            default_validity_seconds=self._cfg.default_valid_seconds,
            max_validity_seconds=self._cfg.max_valid_seconds,
        )
        if self._cfg.key_source == KEY_EPHEMERAL:
            self._log("WARN", "dev mode: using a random key for this run only")


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------


# How long a client has to send its request, as in the Go sidecar
# (ReadHeaderTimeout, ReadTimeout and WriteTimeout): the request line and
# headers within HEADER_SECONDS of the connection opening, the whole request
# within REQUEST_SECONDS. Each limit counts in total, not per read.
HEADER_SECONDS = 5
REQUEST_SECONDS = 15
WRITE_SECONDS = 15
# How many connections are served at once. Each holds a thread until it is
# answered or its time runs out; more are answered 503 and closed at once.
MAX_CONNECTIONS = 64
_BUSY_TEXT = "the sidecar is busy: too many connections at once. Try again"


def _unfold(value: str) -> str:
    """A header value with folded lines (obs-fold: a line break followed by a
    space or tab) joined by one space, as Go reads them."""
    return re.sub(r"[ \t]*\r?\n[ \t]*", " ", value)


class _DeadlineReader(io.RawIOBase):
    """Reads a client's socket, giving up when the request's time runs out.

    A socket timeout bounds each read on its own, so a client sending one
    byte every few seconds could hold a connection, and a thread, forever.
    Before every read the timeout is set to the time left instead.
    """

    def __init__(self, connection: Any) -> None:
        super().__init__()
        self._connection = connection
        self.deadline = time.monotonic() + HEADER_SECONDS

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("the request took too long to arrive")
        self._connection.settimeout(left)
        return self._connection.recv_into(buffer)


class _TimedWriter(io.BufferedIOBase):
    """Writes the answer, each write given WRITE_SECONDS at most."""

    def __init__(self, connection: Any) -> None:
        super().__init__()
        self._connection = connection

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        self._connection.settimeout(WRITE_SECONDS)
        self._connection.sendall(data)
        return len(data)


class _RequestHandler(BaseHTTPRequestHandler):
    server_version = "vouch-sidecar"
    sys_version = ""
    timeout = HEADER_SECONDS

    def setup(self) -> None:
        super().setup()
        # Replace the plain socket files with ones that keep to the deadlines.
        # The file setup() made is closed first, so the socket is really
        # closed when the request ends.
        self.rfile.close()
        self._reader = _DeadlineReader(self.connection)
        self.rfile = io.BufferedReader(self._reader)
        self.wfile = _TimedWriter(self.connection)
        self._request_deadline = time.monotonic() + REQUEST_SECONDS

    def handle_one_request(self) -> None:
        started = time.monotonic()
        self._reader.deadline = started + HEADER_SECONDS
        self._request_deadline = started + REQUEST_SECONDS
        super().handle_one_request()

    def __getattr__(self, name: str) -> Any:
        # Every method reaches _dispatch (OPTIONS, TRACE, names http.server
        # does not know, lowercase ones), so each gets the sidecar's own
        # answer, as in the Go sidecar, instead of http.server's 501 page.
        if name.startswith("do_"):
            return self._dispatch
        raise AttributeError(name)

    def _raw_target(self) -> str:
        """The request target exactly as sent. http.server tidies self.path
        (it turns "//sign" into "/sign"), and paths are matched as sent."""
        words = self.requestline.split()
        return words[1] if len(words) >= 2 else self.path

    def _dispatch(self) -> None:
        sidecar: Sidecar = self.server.sidecar  # type: ignore[attr-defined]
        target = self._raw_target()
        if not self.headers.get_all("Host"):
            self._refuse_early(sidecar, target, "invalid request: the request has no Host header")
            return
        # Readers differ on which copy of a repeated header counts.
        for name in ("Host", "Content-Type", "Content-Length", "Authorization"):
            if len(self.headers.get_all(name) or []) > 1:
                self._refuse_early(
                    sidecar, target, f"invalid request: the request repeats the {name} header"
                )
                return
        if self.headers.get_all("Transfer-Encoding"):
            self._refuse_early(
                sidecar, target, "invalid request: send the body with a Content-Length header"
            )
            return
        if not target.startswith("/"):
            # An absolute-form target (http://host/sign) names its own host;
            # only paths are served here.
            self._refuse_early(sidecar, target, "the request target must be a path")
            return
        declared = _unfold(self.headers.get("Content-Length") or "").strip(" \t")
        if declared and not re.fullmatch(r"[0-9]+", declared):
            self._refuse_early(
                sidecar, target, "invalid request: the Content-Length header is not a number"
            )
            return
        if len(declared) > 16 or int(declared or 0) > MAX_BODY_BYTES:
            # Refused before any of the body is read.
            self._refuse_early(sidecar, target, "the request is too large", status=413)
            return
        length = int(declared or 0)
        # The headers are in; the body has until the request's own deadline.
        self._reader.deadline = self._request_deadline
        try:
            body = self.rfile.read(length) if length else b""
        except socket.timeout:
            body = b""
        if len(body) != length:
            # The client stopped sending, or closed its side: what arrived
            # is not what it meant to send, so it is never signed.
            self._refuse_early(
                sidecar,
                target,
                "invalid request: the body is shorter than its Content-Length header",
            )
            return
        headers = {name: _unfold(value) for name, value in self.headers.items()}
        self._send(sidecar.handle(self.command, target, headers, body))

    def _refuse_early(
        self, sidecar: "Sidecar", target: str, reason: str, status: int = 400
    ) -> None:
        """Answer before the request reaches the sidecar, logged like any other
        refusal. The body was not read, so the connection is closed after."""
        sidecar._log("WARN", "refused", status=status, reason=reason, path=_clip(target))
        self.close_connection = True
        self._send(Response(status, (reason + "\n").encode("utf-8"), "text/plain; charset=utf-8"))

    def _send(self, response: Response) -> None:
        self.send_response(response.status)
        self.send_header("Content-Type", response.content_type)
        self.send_header("Content-Length", str(len(response.body)))
        if response.www_authenticate:
            self.send_header("WWW-Authenticate", "Bearer")
        self.end_headers()
        if self.command != "HEAD":  # a HEAD answer has the headers only
            self.wfile.write(response.body)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """The sidecar writes its own JSON log lines."""


class _SidecarServer(ThreadingHTTPServer):
    """One thread per connection, MAX_CONNECTIONS at most."""

    daemon_threads = True
    # A burst of clients waits in the listen queue instead of being reset.
    request_queue_size = 128

    def __init__(self, address: Tuple[str, int], sidecar: Sidecar) -> None:
        super().__init__(address, _RequestHandler)
        self.sidecar = sidecar
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            self._turn_away(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def _turn_away(self, request: Any) -> None:
        """Answer 503 without a thread, and close."""
        self.sidecar._log("WARN", "refused", status=503, reason=_BUSY_TEXT)
        body = (_BUSY_TEXT + "\n").encode("utf-8")
        head = (
            "HTTP/1.0 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        try:
            request.settimeout(1)
            request.sendall(head + body)
        except OSError:
            pass
        self.shutdown_request(request)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A client that goes away mid-answer is logged in one line, not with
        a traceback on stderr."""
        error = sys.exc_info()[1]
        self.sidecar._log(
            "WARN", "connection ended early", error=type(error).__name__ if error else ""
        )


def make_server(sidecar: Sidecar, host: str, port: int) -> ThreadingHTTPServer:
    """Bind the HTTP server. Call ``serve_forever()`` on the result."""
    return _SidecarServer((host, port), sidecar)


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _port_number(text: str) -> int:
    """argparse type for --port: a whole number from 0 to 65535 (0 picks a free port)."""
    try:
        port = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port number (use 0 to 65535)")
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port {port} is out of range (use 0 to 65535)")
    return port


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """The flags of `vouch sidecar`, shared with `vouch-bridge --did ...`."""
    env = os.environ
    parser.add_argument(
        "--did",
        help=(
            "Agent DID (default: VOUCH_DID). Optional when the keystore holds exactly one identity"
        ),
    )
    parser.add_argument(
        "--host", default=env.get(HOST_ENV, DEFAULT_HOST), help="Address to listen on"
    )
    parser.add_argument(
        "--port",
        type=_port_number,
        default=DEFAULT_PORT,
        help="HTTP listen port (0 to 65535; 0 picks a free port)",
    )
    parser.add_argument(
        "--key",
        help="Path to a private Ed25519 JWK file or an identity file, in place of the keystore",
    )
    parser.add_argument(
        "--dev", action="store_true", help="Use a random key for this run only (local testing)"
    )
    parser.add_argument(
        "--allowlist", help="Path to an allow-list JSON file; only the actions it names are signed"
    )
    parser.add_argument(
        "--default-validity",
        dest="default_validity",
        default=env.get(DEFAULT_VALIDITY_ENV, DEFAULT_VALIDITY),
        help="How long a credential lasts when the caller does not say, for example 5m",
    )
    parser.add_argument(
        "--max-validity",
        dest="max_validity",
        default=env.get(MAX_VALIDITY_ENV, DEFAULT_MAX_VALIDITY),
        help="Longest validity a caller may ask for, for example 1h",
    )
    parser.add_argument(
        "--hybrid",
        action="store_true",
        help="Sign with the post-quantum proof set (Ed25519 plus ML-DSA-44)",
    )
    parser.add_argument(
        "--kms",
        default=env.get(KMS_ENV) or None,
        help="Sign with a cloud key instead of a saved identity: aws:<key id, ARN or alias> "
        "or gcp:<key version name>. The key must be Ed25519. AWS takes its region from a key "
        "ARN or from AWS_REGION; both use the service's usual credentials",
    )
    parser.add_argument("--verbose", action="store_true", help="Log every request")


def cloud_provider(spec: str, did: Optional[str]) -> Any:
    """The cloud key provider for a --kms value: "aws:<key>" or "gcp:<key version>".

    Raises:
      SidecarError: the value names no supported service.
    """
    from . import kms

    service, _, key = spec.partition(":")
    if not key:
        raise SidecarError("--kms needs aws:<key id> or gcp:<key version name>")
    try:
        if service == "aws":
            return kms.AWSKMSProvider(key_id=key, did=did)
        if service == "gcp":
            if "/cryptoKeyVersions/" not in key:
                raise SidecarError(
                    "--kms gcp: needs the full name of a key version, ending in /cryptoKeyVersions/<n>"
                )
            return kms.GCPKMSProvider(key_name=key, did=did)
        if service == "azure":
            raise kms.KMSError(kms._AZURE_HAS_NO_ED25519)
    except ValueError as e:
        raise SidecarError(str(e)) from None
    raise SidecarError(f"--kms names an unknown service {service!r}: use aws: or gcp:")


def _build_cloud_signer(args: argparse.Namespace, default_seconds: int) -> Tuple[Any, str]:
    """A Signer backed by the cloud key named by --kms, and the DID it signs as."""
    from . import kms

    clashes = [name for name, given in (("--key", args.key), ("--dev", args.dev)) if given]
    clashes += [name for name in (SEED_ENV, PRIVATE_KEY_ENV) if os.environ.get(name)]
    if clashes:
        raise SidecarError(f"--kms signs with a cloud key, so leave out {' and '.join(clashes)}")
    if args.hybrid:
        raise SidecarError(
            "--hybrid needs the post-quantum key saved with an identity; a cloud key signs "
            "Ed25519 proofs only. Leave out --kms to sign with the saved identity"
        )
    provider = cloud_provider(args.kms, args.did)
    try:
        signer = provider.signer(default_expiry_seconds=default_seconds)
    except ImportError as e:
        raise SidecarError(str(e)) from None
    except kms.KMSError as e:
        raise SidecarError(str(e)) from None
    except Exception as e:  # noqa: BLE001 - a cloud SDK error, shown as it is
        if type(e).__name__ == "NoRegionError":
            raise SidecarError(
                "no AWS region is set: set AWS_REGION, or name the key by its full ARN"
            ) from None
        raise SidecarError(f"cannot use the cloud key: {e}") from None
    return signer, signer.did


def _ask_passphrase(did: str) -> str:
    if not sys.stdin.isatty():
        return ""
    return getpass.getpass(f"Passphrase for {did}: ")


def build_sidecar(args: argparse.Namespace, log_stream: Optional[TextIO] = None) -> Sidecar:
    """Turn parsed flags and the environment into a ready :class:`Sidecar`.

    Raises:
      SidecarError: the settings are unusable or no key was found.
    """
    token = os.environ.get(TOKEN_ENV, "")
    check_exposure(args.host, token)
    default_seconds, max_seconds = validity_window(args.default_validity, args.max_validity)
    if getattr(args, "kms", None):
        signer, did = _build_cloud_signer(args, default_seconds)
        for name in (PASSPHRASE_ENV, PASSWORD_ENV, TOKEN_ENV):
            os.environ.pop(name, None)
        return Sidecar(
            signer,
            SidecarConfig(
                did=did,
                key_source=KEY_FROM_CLOUD,
                token=token,
                allowed_actions=load_allowlist(args.allowlist, did) if args.allowlist else None,
                default_valid_seconds=default_seconds,
                max_valid_seconds=max_seconds,
                hybrid=False,
                post_quantum=PQ_NONE,
                loopback_only=is_loopback_host(args.host),
                verbose=args.verbose,
            ),
            log_stream=log_stream,
        )
    identity = resolve_identity(
        did=args.did,
        key_path=args.key,
        dev=args.dev,
        ask_passphrase=_ask_passphrase,
        need_post_quantum=args.hybrid,
    )
    if identity.mldsa44 is not None:
        post_quantum = PQ_SAVED
    elif identity.source == KEY_EPHEMERAL:
        post_quantum = PQ_PER_RUN
    else:
        post_quantum = PQ_NONE
    if args.hybrid and post_quantum == PQ_NONE:
        raise SidecarError(
            _no_pq_key_message(identity.source, identity.did, identity.file_names_identity)
        )
    # The secrets have been read; drop them so nothing this process starts
    # later inherits them.
    for name in (SEED_ENV, PRIVATE_KEY_ENV, PASSPHRASE_ENV, PASSWORD_ENV, TOKEN_ENV):
        os.environ.pop(name, None)

    allowed = load_allowlist(args.allowlist, identity.did) if args.allowlist else None
    try:
        signer = Signer(
            private_key=identity.private_jwk,
            did=identity.did,
            default_expiry_seconds=default_seconds,
            mldsa44_keypair=identity.mldsa44,
        )
    except Exception as e:  # noqa: BLE001 - shown as a startup problem, never a traceback
        raise SidecarError(f"cannot use the signing key: {e}") from None
    sidecar = Sidecar(
        signer,
        SidecarConfig(
            did=identity.did,
            key_source=identity.source,
            token=token,
            allowed_actions=allowed,
            default_valid_seconds=default_seconds,
            max_valid_seconds=max_seconds,
            hybrid=args.hybrid,
            post_quantum=post_quantum,
            loopback_only=is_loopback_host(args.host),
            verbose=args.verbose,
        ),
        log_stream=log_stream,
    )
    if identity.added_post_quantum_key:
        sidecar._log(
            "INFO",
            "added a post-quantum key to the saved identity",
            did=identity.did,
            public_key=sidecar._pq_multikey,
        )
    return sidecar


def run(args: argparse.Namespace) -> int:
    """Start the sidecar and serve until interrupted. Returns an exit code."""
    try:
        sidecar = build_sidecar(args, log_stream=sys.stdout)
    except SidecarError as e:
        print(f"vouch sidecar: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        # Only listening is reported as a listening problem.
        print(f"vouch sidecar: cannot start: {e.strerror or e}", file=sys.stderr)
        return 1
    try:
        server = make_server(sidecar, args.host, args.port)
    except OSError as e:
        print(f"vouch sidecar: cannot listen on {args.host}:{args.port}: {e}", file=sys.stderr)
        return 1

    sidecar.log_startup(f"{args.host}:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vouch sidecar",
        description="Run the Vouch Protocol signing sidecar: it holds the agent's key and "
        "signs what the agent is about to do.",
    )
    add_arguments(parser)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
