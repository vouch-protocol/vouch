"""
What the Python servers share: the identity a server signs as, durations,
and which addresses count as this machine.

The signing sidecar itself is the Go binary (see `vouch.servers.sidecar`);
the heartbeat vitals service and the other Python servers use these helpers.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vouch.keys import (
    MLDSA44,
    IdentityDamagedError,
    IdentityExposedError,
    IdentityLockedError,
    KeyManager,
    WrongPasswordError,
    generate_identity,
    passphrase_from_env,
    with_key_advice,
)
from vouch.keys import IdentityError, _JSONProblem, _load_json_text

KEY_ENV = "VOUCH_KEY"
# Removed in release 4.0 (VOUCH_KEY replaces them); kept as names so a server
# can drop them from its environment.
SEED_ENV = "VOUCH_ED25519_SEED"
PRIVATE_KEY_ENV = "VOUCH_PRIVATE_KEY"
DID_ENV = "VOUCH_DID"
PASSPHRASE_ENV = "VOUCH_KEY_PASSPHRASE"
# The same setting under the name vouch.AgentIdentity reads; PASSPHRASE_ENV wins when
# both are set.
PASSWORD_ENV = "VOUCH_KEY_PASSWORD"

KEY_FROM_FILE = "key file"
KEY_FROM_ENV = "environment"
KEY_FROM_KEYSTORE = "keystore"
KEY_EPHEMERAL = "ephemeral"


class SetupError(ValueError):
    """A problem with how a server was configured or started. ``help`` says
    what to do next, or is None when the help table has nothing for it."""

    @property
    def help(self) -> Optional[str]:
        """What to do next, or None. Fixed text, found from the message."""
        from vouch._help import help_for_group, help_for_message

        found = help_for_message(str(self))
        return None if found == help_for_group("unexpected-error") else found


# ---------------------------------------------------------------------------
# Durations
# ---------------------------------------------------------------------------

_DURATION_PART = re.compile(r"(\d+)([dhms])")


def parse_duration(text: str) -> int:
    """Turn ``"90"``, ``"90s"``, ``"5m"``, ``"1h30m"`` or ``"30d"`` into whole seconds.

    Raises:
      SetupError: the text is not a duration.
    """
    raw = (text or "").strip().lower()
    if raw.isdigit():
        return int(raw)
    parts = _DURATION_PART.findall(raw)
    if not parts or "".join(n + unit for n, unit in parts) != raw:
        raise SetupError(f"{text!r} is not a duration. Use a form such as 30s, 5m, 1h or 30d")
    scale = {"d": 86400, "h": 3600, "m": 60, "s": 1}
    return sum(int(n) * scale[unit] for n, unit in parts)


# ---------------------------------------------------------------------------
# Which identity to sign as
# ---------------------------------------------------------------------------


@dataclass
class ResolvedIdentity:
    """The identity a server signs as, and the key it signs with."""

    did: str
    private_jwk: str = field(repr=False)
    source: str = ""
    # The identity's saved ML-DSA-44 key as raw (public, secret) bytes, or None.
    mldsa44: Optional[Tuple[bytes, bytes]] = field(default=None, repr=False)
    # The SLH-DSA-SHA2-128s key as raw (public, secret) bytes, or None.
    slhdsa128: Optional[Tuple[bytes, bytes]] = field(default=None, repr=False)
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
            raise SetupError("the private key is not a JWK") from None
        raise SetupError(f"the private key is not a JWK: {problem}") from None
    if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise SetupError("the key must be an Ed25519 JWK (kty OKP, crv Ed25519)")
    d = jwk.get("d")
    if not isinstance(d, str) or not d:
        raise SetupError('the key has no private part (the JWK "d" member is missing)')
    try:
        seed = _b64url_decode(d)
    except (ValueError, TypeError):
        seed = b""
    if len(seed) != 32:
        raise SetupError("the private key must be 32 bytes, base64url-encoded")
    public = _public_from_seed(seed)
    stated = jwk.get("x")
    # "x" is compared as exact, unpadded base64url text, as every reader does.
    if "x" in jwk and stated != _b64url_encode(public):
        raise SetupError("the public key in the key file does not match its private key")
    # Written the one canonical way: jwcrypto 1.6 refuses a padded "d".
    return json.dumps(
        {"kty": "OKP", "crv": "Ed25519", "d": _b64url_encode(seed), "x": _b64url_encode(public)},
        separators=(",", ":"),
    )


def _identity_from_key_file(path: str, did: Optional[str]) -> ResolvedIdentity:
    """The identity in a key file (the Multikey format of `vouch.keys.keyfile`)."""
    from vouch.keys import keyfile

    try:
        keys = keyfile.load(path)
    except OSError as e:
        raise SetupError(f"cannot read the key file: {e.strerror or e}") from None
    except keyfile.KeyFileError as e:
        raise SetupError(str(e)) from None
    if did and did != keys.did:
        raise SetupError(f"the key file is for {keys.did}, but --did is {did}")
    return ResolvedIdentity(
        did=keys.did,
        private_jwk=keys.private_jwk(),
        source=KEY_FROM_FILE,
        mldsa44=keys.mldsa44,
        slhdsa128=keys.slhdsa128,
        file_names_identity=True,
    )


def _no_key_error(did: Optional[str]) -> SetupError:
    if did:
        return SetupError(
            f"no signing key for {did}: create it with `vouch init`, or pass --key <file>. "
            "For local testing, --dev uses a throwaway key"
        )
    return SetupError(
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
        raise SetupError(e.strerror or str(e)) from None
    stored = sorted({entry["did"] for entry in km.list_identities()})
    if not did:
        if not stored:
            problem = km.file_problem()
            raise _no_key_error(None) if problem is None else SetupError(with_key_advice(problem))
        if len(stored) > 1:
            raise SetupError(
                f"several identities found ({', '.join(stored)}): choose one with --did"
            )
        did = stored[0]
    try:
        stored = km._read_file(did)
    except FileNotFoundError:
        raise _no_key_error(did) from None
    except IdentityExposedError as e:
        raise SetupError(str(e)) from None
    except IdentityDamagedError as e:
        raise SetupError(f"the identity for {did} is damaged: {e}") from None
    except ValueError:  # its file is a link, or the DID makes no usable file name
        problem = km.file_problem(did)
        raise (SetupError(with_key_advice(problem)) if problem else _no_key_error(did)) from None
    except OSError as e:
        raise SetupError(f"cannot read the identity for {did}: {e.strerror or e}") from None
    if stored.get("id") != did:
        raise SetupError(f"the keystore file for {did} names a different identity")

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
                raise SetupError(
                    f"the identity for {did} is locked with a passphrase. Run the server in a "
                    f"terminal to be asked for it, or set {PASSPHRASE_ENV}"
                ) from None
            keys = km.load_identity(did, passphrase)
    except WrongPasswordError as e:
        if "not locked" in str(e):
            raise SetupError(str(e)) from None
        raise SetupError(f"wrong passphrase for {did}") from None
    except IdentityDamagedError as e:
        raise SetupError(f"the identity for {did} is damaged: {e}") from None
    except IdentityError as e:  # the file is not the one that was read above
        raise SetupError(str(e)) from None
    added = False
    if need_post_quantum and keys.key_for(MLDSA44) is None:
        # An identity from before post-quantum keys were saved gains one here,
        # once. Its Ed25519 key is left as it is.
        try:
            keys = km.ensure_post_quantum_key(did, passphrase or None)
        except IdentityError as e:
            raise SetupError(f"cannot add the post-quantum key for {did}: {e}") from None
        except OSError as e:
            raise SetupError(
                f"cannot save the post-quantum key for {did}: {e.strerror or e}"
            ) from None
        except ImportError:
            raise SetupError(
                "signing.hybrid in the policy file needs the post-quantum package, which "
                "installs with vouch-protocol: pip install --upgrade vouch-protocol"
            ) from None
        added = True
    return ResolvedIdentity(
        did=did,
        private_jwk=_checked_private_jwk(keys.private_key_jwk),
        source=KEY_FROM_KEYSTORE,
        mldsa44=keys.mldsa44_keypair(),
        slhdsa128=keys.slhdsa128_keypair(),
        added_post_quantum_key=added,
    )


def resolve_identity(*args: Any, **kwargs: Any) -> ResolvedIdentity:
    """Work out which agent to sign as and load its key (see
    _resolve_identity). A --did that is the did:key of a different key is
    refused, because every credential would fail to verify."""
    identity = _resolve_identity(*args, **kwargs)
    if identity.did.startswith("did:key:"):
        from vouch.crypto.multikey import encode_ed25519_public

        jwk = json.loads(identity.private_jwk)
        own = "did:key:" + encode_ed25519_public(_public_from_seed(_b64url_decode(jwk["d"])))
        if identity.did != own:
            raise SetupError(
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
    one run. When none of these yields a key this raises: a server never
    invents a lasting key.

    Raises:
      SetupError: no usable key, or the settings contradict each other.
    """
    from vouch.keys.source import KeySourceError, did_key_for, key_spec, load_private_key

    env = os.environ if environ is None else environ
    did = did or None
    try:
        spec = key_spec(env)
    except KeySourceError as e:
        raise SetupError(str(e)) from None
    if spec is not None and spec.kind in ("kms", "ephemeral"):
        raise SetupError(f"{KEY_ENV}={spec.kind}: is not a key this server signs with")
    if key_path and spec is not None:
        raise SetupError(f"set only one of --key and {KEY_ENV}")

    if key_path:
        return _identity_from_key_file(key_path, did)

    if spec is not None:
        try:
            jwk, file_did = load_private_key(spec, env.get(PASSPHRASE_ENV) or None)
            chosen = did or env.get(DID_ENV) or file_did or did_key_for(jwk, spec)
        except KeySourceError as e:
            raise SetupError(str(e)) from None
        return ResolvedIdentity(chosen, _checked_private_jwk(jwk), KEY_FROM_ENV)

    if dev:
        if not did:
            raise SetupError("--did is required with --dev, for example --did did:web:localhost")
        return ResolvedIdentity(did, generate_identity().private_key_jwk, KEY_EPHEMERAL)

    # VOUCH_DID names the saved identity when --did does not.
    return _identity_from_keystore(
        did or env.get(DID_ENV) or None, env, ask_passphrase, need_post_quantum
    )


# ---------------------------------------------------------------------------
# Listening address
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


def host_name(host_header: str) -> Optional[str]:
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
