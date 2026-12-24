# vouch/servers/media/config.py
"""
Media server configuration (``vouch media serve``).

The media server signs and checks C2PA images and audio. Its settings:

- ``VOUCH_MEDIA_TOKEN``: the bearer token every endpoint except the health
  checks requires. Without it the server keeps its own token in
  ``$VOUCH_DIR/media-token`` (made on first start, readable only by your
  account) and serves only this machine: it binds to 127.0.0.1, refuses to
  start on any other address, and serves a request only when it carries the
  token, comes from a loopback address, names a local Host, carries no
  Origin and no proxy headers, and (for a POST) is JSON.
- ``VOUCH_MEDIA_HOST`` / ``VOUCH_MEDIA_PORT``: where to listen (default
  127.0.0.1:21001). ``--host`` and ``--port`` win over them. On any address
  other than loopback the token must be at least 32 characters. The token
  comes only from ``VOUCH_MEDIA_TOKEN`` or the token file, never from the
  command line, where other accounts can read it.
- ``VOUCH_KEY`` (and ``VOUCH_DID``): the identity the server signs for, in
  any of the forms ``VOUCH_KEY`` takes (a key file, ``keyring:<did>``, the key
  inline, or ``ephemeral``). The server signs only for that DID.
- The policy file (``--policy``, ``VOUCH_POLICY`` or ./vouch-policy.json,
  when one exists): ``network.allowedOrigins`` names the web origins whose
  requests are served, and ``network.allowedHosts`` the Host names the server
  answers besides localhost.
- ``--trust-anchors FILE``: a PEM file of CA certificates that ``/verify`` and
  ``/audio/detect`` trust for C2PA manifests. Unset, nothing extra is trusted.
  With c2pa 0.29 and later every manifest whose CA is not in this file is
  reported invalid (``signingCredential.untrusted``), so give it the PEM file
  of the C2PA trust list (plus your own CA) to verify real files.
- ``--max-body-bytes N``: the largest request body read (default 33554432,
  32 MiB, which holds about 24 MB of base64 media).
"""

import ipaddress
import json
import os
import secrets
import stat
import time
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

#: The environment names the media server reads.
HOST_ENV = "VOUCH_MEDIA_HOST"
PORT_ENV = "VOUCH_MEDIA_PORT"
TOKEN_ENV = "VOUCH_MEDIA_TOKEN"
#: The media server's default port.
DEFAULT_PORT = 21001
#: The shortest token accepted on an address other than loopback.
MIN_TOKEN_LENGTH = 32

#: The file, inside $VOUCH_DIR, where the server keeps its token when none is set.
TOKEN_FILE_NAME = "media-token"
#: The largest request body the server reads by default (32 MiB).
DEFAULT_MAX_BODY_BYTES = 32 * 1024 * 1024
#: The display name a signature carries when a request names none.
DEFAULT_DISPLAY_NAME = "Vouch Signer"
#: Settings removed in release 4.0, and what replaces each. A removed name
#: that is still set stops the server, so it is never silently ignored.
REMOVED_ENVS = {
    "VOUCH_MEDIA_BRIDGE_SECRET": TOKEN_ENV,
    "VOUCH_MEDIA_BRIDGE_HOST": HOST_ENV,
    "VOUCH_MEDIA_BRIDGE_PORT": PORT_ENV,
    "VOUCH_MEDIA_BRIDGE_KEYS_FILE": "VOUCH_KEY (and VOUCH_DID)",
    "VOUCH_MEDIA_BRIDGE_DEFAULT_DID": "VOUCH_DID",
    "VOUCH_MEDIA_BRIDGE_DEFAULT_DISPLAY_NAME": "display_name in each request",
    "VOUCH_MEDIA_BRIDGE_TOKEN_FILE": "$VOUCH_DIR/media-token",
    "VOUCH_MEDIA_BRIDGE_MAX_BODY_BYTES": "--max-body-bytes",
    "VOUCH_MEDIA_BRIDGE_TRUST_ANCHORS": "--trust-anchors",
    "VOUCH_BRIDGE_SECRET": TOKEN_ENV,
    "VOUCH_BRIDGE_KEYS_FILE": "VOUCH_KEY (and VOUCH_DID)",
    "VOUCH_BRIDGE_DEFAULT_DID": "VOUCH_DID",
    "VOUCH_BRIDGE_DEFAULT_DISPLAY_NAME": "display_name in each request",
}

#: What ``vouch media serve`` was started with (its flags and policy). Set by
#: :func:`configure` before the server loads its settings.
_OPTIONS: Dict[str, Any] = {}


def configure(
    *,
    host: Optional[str] = None,
    port: Optional[int] = None,
    trust_anchors: Optional[str] = None,
    max_body_bytes: Optional[int] = None,
    policy: Any = None,
) -> None:
    """Set the server's flags and policy (``vouch media serve`` calls this).
    A flag given here wins over its environment variable."""
    _OPTIONS.clear()
    for name, value in (
        ("host", host),
        ("port", port),
        ("trust_anchors", trust_anchors),
        ("max_body_bytes", max_body_bytes),
        ("policy", policy),
    ):
        if value is not None:
            _OPTIONS[name] = value


def removed_envs_set(env: Optional[Dict[str, str]] = None) -> List[str]:
    """The removed media settings that are still set."""
    source = os.environ if env is None else env
    return [name for name in REMOVED_ENVS if source.get(name)]


class BridgeConfigError(ValueError):
    """The bridge configuration is not usable."""


def is_loopback_host(host: str) -> bool:
    """True for an address that only this machine can reach."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _private_jwk_json(did: str, value: Any) -> str:
    """The JWK for ``did`` as a JSON string, after checking it is an Ed25519
    private key (and, for a did:key, the DID's own key)."""
    from jwcrypto import jwk
    from jwcrypto.common import base64url_decode

    from vouch.crypto import multikey

    text = value if isinstance(value, str) else json.dumps(value)
    try:
        key = jwk.JWK.from_json(text)
        usable = key.get("kty") == "OKP" and key.get("crv") == "Ed25519" and key.has_private
        raw_public = base64url_decode(key.get("x")) if usable else b""
    except Exception:
        raise BridgeConfigError(f"the key for {did} is not a JWK") from None
    if not usable:
        raise BridgeConfigError(f"the key for {did} is not an Ed25519 private key")
    if did.startswith("did:key:"):
        if "did:key:" + multikey.encode_ed25519_public(raw_public) != did:
            raise BridgeConfigError(f"the key given for {did} is not that DID's key")
    return text


def load_held_key(env: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, str], str]:
    """The identity ``VOUCH_KEY`` (and ``VOUCH_DID``) names, as
    ``({did: private JWK}, did)``; ``({}, "")`` when VOUCH_KEY is not set.

    Raises:
        BridgeConfigError: VOUCH_KEY names no key this server can hold (a KMS
            key, a file that holds no key), or a removed key setting is set.
    """
    from vouch.keys.source import (
        DID_ENV,
        KeySourceError,
        did_key_for,
        key_spec,
        load_private_key,
    )
    from vouch.keys import passphrase_from_env

    source = os.environ if env is None else env
    try:
        spec = key_spec(source)
    except KeySourceError as e:
        raise BridgeConfigError(str(e)) from None
    if spec is None:
        return {}, ""
    named = (source.get(DID_ENV) or "").strip()
    if spec.kind == "ephemeral":
        from vouch.keys import generate_identity

        pair = generate_identity(domain=spec.value or None)
        did = named or pair.did
        return {did: _private_jwk_json(did, pair.private_key_jwk)}, did
    if spec.kind == "kms":
        raise BridgeConfigError(
            "VOUCH_KEY=kms:... is not read by the media server: C2PA signing needs the key "
            "itself; use a key file or keyring:<did>"
        )
    try:
        jwk_text, file_did = load_private_key(spec, passphrase_from_env())
        did = named or file_did or did_key_for(jwk_text, spec)
    except KeySourceError as e:
        raise BridgeConfigError(str(e)) from None
    return {did: _private_jwk_json(did, jwk_text)}, did


def load_trust_anchors(path: str) -> str:
    """Read the PEM CA certificates in ``path`` ("" for none), returned as
    PEM text of the certificates alone (any text around them is dropped).

    Raises:
        BridgeConfigError: the file cannot be read or holds no PEM certificate.
    """
    if not path:
        return ""
    from cryptography import x509

    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        raise BridgeConfigError("--trust-anchors: the file cannot be read") from None
    try:
        certificates = x509.load_pem_x509_certificates(raw)
    except ValueError:
        certificates = []
    if not certificates:
        raise BridgeConfigError("--trust-anchors: the file must hold PEM certificates")
    from cryptography.hazmat.primitives import serialization

    # Written back out from the parsed certificates, so text around them (a
    # comment in any language, say) is dropped rather than failing to decode.
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode("ascii") for c in certificates)


def _port() -> int:
    if "port" in _OPTIONS:
        text, where = str(_OPTIONS["port"]), "--port"
    else:
        text, where = os.getenv(PORT_ENV, str(DEFAULT_PORT)), PORT_ENV
    try:
        port = int(text)
    except ValueError:
        raise BridgeConfigError(f"{where} is not a port number") from None
    if not 0 < port <= 65535:
        raise BridgeConfigError(f"{where} must be between 1 and 65535")
    return port


def _max_body() -> int:
    size = _OPTIONS.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES)
    if isinstance(size, bool) or not isinstance(size, int):
        raise BridgeConfigError("--max-body-bytes is not a whole number")
    if size < 1024:
        raise BridgeConfigError("--max-body-bytes must be at least 1024")
    return size


def _token_file() -> str:
    from vouch.policy import vouch_dir

    return os.path.join(vouch_dir(), TOKEN_FILE_NAME)


def _network() -> Tuple[List[str], List[str]]:
    """``network.allowedOrigins`` and ``network.allowedHosts`` of the policy
    the server was given, else of the policy file found by the search order
    (VOUCH_POLICY, ./vouch-policy.json), else none."""
    from vouch.policy import find_policy_file, load_policy, resolve_policy
    from vouch.exceptions import PolicyError

    given = _OPTIONS.get("policy")
    if given is not None:
        policy = resolve_policy(given)
    else:
        # Only a policy file that is genuinely absent means "no policy"; a
        # file that is there but does not load stops the start.
        file = find_policy_file(None, os.environ)
        if file is None:
            return [], []
        try:
            policy = load_policy(file)
        except PolicyError as e:
            raise BridgeConfigError(str(e)) from None
    return list(policy.network.allowed_origins), list(policy.network.allowed_hosts)


def _read_token(path: str) -> str:
    """The token in the file at ``path``, under the rules for a key file: only
    this account can read it, or root handed it over, as Kubernetes does."""
    from vouch.keys.keyfile import KeyFileError, read_private_file, said_of

    until = time.monotonic() + _TOKEN_SECONDS
    while True:
        try:
            raw = read_private_file(path, _MAX_TOKEN_BYTES)
        except KeyFileError as e:
            raise BridgeConfigError(said_of("the media server token file", path, str(e))) from None
        if len(raw) > _MAX_TOKEN_BYTES:
            raise BridgeConfigError(f"the media server token file {path} is too large for a token")
        token = raw.decode("utf-8").strip()
        if token:
            return token
        # Another process may have made it a moment ago and be writing it now.
        if time.monotonic() > until:
            raise BridgeConfigError(f"the media server token file {path} is empty")
        time.sleep(0.02)


_MAX_TOKEN_BYTES = 64 * 1024
_TOKEN_SECONDS = 1.0


def load_or_create_token(path: str) -> str:
    """The bridge token saved in ``path``, made on first use.

    A new token file is created readable and writable by this account only
    (mode 600, in a directory of mode 700). An existing one is used only when
    no other account can read it, or when root handed it to one group.

    Raises:
        BridgeConfigError: the token file cannot be made or read, or other
            accounts can read it.
    """
    cannot = f"the media server token file {path} cannot be read"
    try:
        return _read_token(path)
    except FileNotFoundError:
        if os.path.islink(path):
            raise BridgeConfigError(f"{cannot}: it is a link that leads nowhere") from None
    except (OSError, UnicodeDecodeError):
        raise BridgeConfigError(cannot) from None
    token = secrets.token_urlsafe(32)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            try:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            except FileExistsError:  # a file, or a link that leads nowhere
                raise BridgeConfigError(
                    f"the media server token file {path} cannot be made: {parent} is not a folder"
                ) from None
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
    except FileExistsError:
        # Another process made it first: use theirs.
        return load_or_create_token(path)
    except OSError:
        raise BridgeConfigError(f"the media server token file {path} cannot be made") from None
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(token + "\n")
    if os.name != "nt":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return token


class BridgeSettings(BaseModel):
    """Configuration for the Vouch Protocol media server."""

    # Auth secret: required on every endpoint except the health checks.
    # When VOUCH_MEDIA_TOKEN is not set, it is the token saved in
    # ``token_file`` and ``uses_token_file`` is True.
    bridge_secret: str = Field(
        default_factory=lambda: os.getenv(TOKEN_ENV, ""),
    )
    token_file: str = Field(default_factory=_token_file)
    uses_token_file: bool = False

    # The largest request body the server reads
    max_body_bytes: int = Field(default_factory=_max_body)

    # Server (loopback by default; another address needs a token)
    bridge_port: int = Field(default_factory=_port)
    bridge_host: str = Field(
        default_factory=lambda: _OPTIONS.get("host") or os.getenv(HOST_ENV, "127.0.0.1"),
    )

    # The DID this server holds a key for (VOUCH_KEY), the only one it signs for
    held_keys: Dict[str, str] = Field(default_factory=dict)
    default_did: str = ""
    default_display_name: str = DEFAULT_DISPLAY_NAME

    # PEM CA certificates trusted for C2PA verification ("" for none)
    trust_anchors: str = Field(
        default_factory=lambda: load_trust_anchors(_OPTIONS.get("trust_anchors", "")),
    )

    # From the policy: web origins served, and Host names answered besides localhost
    allowed_origins: List[str] = Field(default_factory=list)
    allowed_hosts: List[str] = Field(default_factory=list)

    # The domain verification links point to (a constant of the media profile)
    shortlink_domain: str = "https://vch.sh"

    @property
    def auth_enabled(self) -> bool:
        """Whether a bearer token is set. Settings from :func:`load_settings`
        always have one; the bridge refuses every request without one."""
        return bool(self.bridge_secret)

    @property
    def local_only(self) -> bool:
        """True when no secret was given: the bridge then serves only
        requests made on this machine, and they must carry the token from
        the token file."""
        return self.uses_token_file


def load_settings() -> BridgeSettings:
    """Load the settings: the flags given to :func:`configure`, the
    environment, VOUCH_KEY and the policy file.

    With no VOUCH_MEDIA_TOKEN, the bearer token is the one saved in
    ``$VOUCH_DIR/media-token`` (made on first use) and ``uses_token_file``
    is True.

    Raises:
        BridgeConfigError: a setting is not usable, a removed setting is still
            set, the policy does not load, or the token file cannot be made or
            read, or other accounts can read it.
    """
    stale = removed_envs_set()
    if stale:
        name = stale[0]
        raise BridgeConfigError(f"{name} was removed in release 4.0: use {REMOVED_ENVS[name]}")
    settings = BridgeSettings()
    settings.held_keys, settings.default_did = load_held_key()
    settings.allowed_origins, settings.allowed_hosts = _network()
    if (
        settings.bridge_secret
        and not is_loopback_host(settings.bridge_host)
        and len(settings.bridge_secret) < MIN_TOKEN_LENGTH
    ):
        raise BridgeConfigError(
            f"{TOKEN_ENV} is shorter than {MIN_TOKEN_LENGTH} characters, too short for a "
            "server other machines can reach"
        )
    if not settings.bridge_secret:
        settings.bridge_secret = load_or_create_token(settings.token_file)
        settings.uses_token_file = True
    return settings
