"""Where the signing key is: the ``VOUCH_KEY`` environment variable.

``VOUCH_KEY`` is the one place the environment names a signing key. It says
where the key is, in one of these forms:

- a file path: a key file, the one key file format (a JSON object with ``id``
  and ``verificationMethod`` Multikey entries carrying ``secretKeyMultibase``,
  see :mod:`vouch.keys.keyfile`; ``vouch keys convert`` writes one), or a text file
  holding a private Multikey;
- ``keyring:<did>``: the key file kept in the OS keyring (service
  ``vouch-protocol``, account the DID), as the Go sidecar reads it;
- ``kms:aws:<key-arn>`` or ``kms:gcp:<resource>``: an Ed25519 key held in a
  cloud key service;
- a private Multikey given inline (``z3u2...``, the ``ed25519-priv`` codec),
  or a private JWK given inline (``{"kty": "OKP", ...}``);
- ``ephemeral`` or ``ephemeral:<domain>``: a throwaway development identity,
  made fresh each run.

``VOUCH_KEY_PASSPHRASE`` unlocks a locked identity in the keystore folder, and
``VOUCH_DID`` says which identity to use. With ``VOUCH_KEY`` unset, the
identity ``vouch init`` saved in ``$VOUCH_DIR/keys`` is used (the one
``VOUCH_DID`` names, or the only one).

The old names (``VOUCH_PRIVATE_KEY``, ``VOUCH_ED25519_SEED``,
``VOUCH_PRIVATE_SEED``, ``VOUCH_KEYSTORE``, ``VOUCH_SIDECAR_KMS``,
``VOUCH_AUTO_IDENTITY``, ``VOUCH_KEY_PASSWORD``) are gone in release 4.0.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Mapping, Optional, Tuple

if TYPE_CHECKING:
    from vouch.keys.keyfile import KeyFile

KEY_ENV = "VOUCH_KEY"
DID_ENV = "VOUCH_DID"
PASSPHRASE_ENV = "VOUCH_KEY_PASSPHRASE"

#: Names release 4.0 removed, with what to use instead. A process that still
#: sets one is told so instead of silently ignoring it.
REMOVED_KEY_ENVS = {
    "VOUCH_PRIVATE_KEY": "VOUCH_KEY (the key inline, or a file path)",
    "VOUCH_ED25519_SEED": "VOUCH_KEY (a private Multikey inline, or a file path)",
    "VOUCH_PRIVATE_SEED": "VOUCH_KEY (a private Multikey inline, or a file path)",
    "VOUCH_KEYSTORE": "VOUCH_KEY=keyring:<did> or a file path",
    "VOUCH_SIDECAR_KMS": "VOUCH_KEY=kms:aws:<key-arn> or kms:gcp:<resource>",
    "VOUCH_AUTO_IDENTITY": "VOUCH_KEY=ephemeral or ephemeral:<domain>",
    "VOUCH_AUTO_IDENTITY_DOMAIN": "VOUCH_KEY=ephemeral:<domain>",
    "VOUCH_KEY_PASSWORD": "VOUCH_KEY_PASSPHRASE",
}


#: Verification settings release 4.0 removed, with what to use instead. These
#: and the key settings above stop the commands that would have read them.
REMOVED_VERIFY_ENVS = {
    "VOUCH_TRUSTED_ISSUERS": "trust.issuers in the policy",
    "VOUCH_TRUSTED_ROOTS": "trust.roots in the policy, or --trust on the command line",
    "VOUCH_TRUSTED_ROOT": "trust.roots in the policy, or --trust on the command line",
    "VOUCH_PUBLIC_KEY": "--key, or trust.keys in the policy",
    "VOUCH_RULES": "rules in the policy",
    "VOUCH_TARGET": "target in the policy",
    "VOUCH_REQUIRE_CHAIN": "checks.chain in the policy",
    "VOUCH_CHECK_REVOCATION": "checks.revocation in the policy",
    "VOUCH_MAX_CREDENTIAL_SECONDS": "credential.maxLifetime in the policy",
    "VOUCH_AUTHORITY_EPOCH_MAX_STEP": "freshness.authorityEpochMaxStep in the policy",
}


def removed_settings(env: Optional[Mapping[str, str]] = None) -> Mapping[str, str]:
    """Every removed setting (key or verification) that is still set, with its
    replacement."""
    source = os.environ if env is None else env
    table = dict(REMOVED_KEY_ENVS)
    table.update(REMOVED_VERIFY_ENVS)
    return {name: new for name, new in table.items() if source.get(name)}


class KeySourceError(ValueError):
    """``VOUCH_KEY`` does not name a usable key."""


@dataclass(frozen=True)
class KeySpec:
    """What ``VOUCH_KEY`` names.

    Attributes:
      kind: ``"inline"`` (``value`` is a private JWK or a key file, as
        JSON), ``"file"`` (``value`` is the path), ``"keyring"`` (``value``
        is the DID of an OS keyring entry),
        ``"kms"`` (``value`` is ``aws:<arn>`` or ``gcp:<resource>``) or
        ``"ephemeral"`` (``value`` is the domain, or empty).
      value: see ``kind``.
    """

    kind: str
    value: str


def removed_key_envs(env: Optional[Mapping[str, str]] = None) -> Mapping[str, str]:
    """The removed key settings that are still set, with their replacements."""
    source = os.environ if env is None else env
    return {name: new for name, new in REMOVED_KEY_ENVS.items() if source.get(name)}


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def private_multikey_to_jwk(text: str) -> str:
    """A private Ed25519 Multikey (``ed25519-priv``, 32-byte seed) as a JWK.

    Raises:
      KeySourceError: it is not one.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from vouch.crypto.multikey import ED25519_PRIV_PREFIX, _b58decode

    value = text.strip()
    try:
        if not value.startswith("z"):
            raise ValueError
        decoded = _b58decode(value[1:])
    except Exception:  # noqa: BLE001 - one plain error
        raise KeySourceError("VOUCH_KEY is not a private Ed25519 Multikey") from None
    if decoded[:2] != ED25519_PRIV_PREFIX or len(decoded) != 34:
        raise KeySourceError("VOUCH_KEY is not a private Ed25519 Multikey")
    seed = decoded[2:]
    public = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return json.dumps(
        {"kty": "OKP", "crv": "Ed25519", "d": _b64url(seed), "x": _b64url(public)},
        separators=(",", ":"),
    )


def private_jwk_to_multikey(jwk_json: str) -> str:
    """The private Multikey form of a private Ed25519 JWK."""
    from vouch.crypto.multikey import ED25519_PRIV_PREFIX, _b58encode

    data = json.loads(jwk_json)
    d = data["d"]
    seed = base64.urlsafe_b64decode(d + "=" * (-len(d) % 4))
    return "z" + _b58encode(ED25519_PRIV_PREFIX + seed)


#: What raw key material looks like: a hex seed (64 hex characters), or 43 to
#: 88 characters of the base64 or base64url alphabet (a seed or a whole key,
#: with or without padding). A value like this that is not an existing file is
#: refused rather than read as a path, so it never lands in an error message.
_HEX_SEED = re.compile(r"[0-9A-Fa-f]{64}")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{43,88}={0,2}")

#: The one message for a value that looks like a raw key. It names the forms
#: VOUCH_KEY accepts and never repeats the value.
RAW_KEY_MESSAGE = (
    "VOUCH_KEY looks like raw key material, which it does not accept: give a key file "
    "path, keyring:<did>, kms:aws:<key-arn>, kms:gcp:<resource>, a private Multikey "
    "(z...), a private JWK ({...}), or ephemeral"
)


def _looks_like_raw_key(text: str) -> bool:
    if "\n" in text or "\r" in text or text.startswith("-----BEGIN"):
        return True
    return bool(_HEX_SEED.fullmatch(text) or _BASE64_RUN.fullmatch(text))


def parse_key_spec(value: str) -> KeySpec:
    """Read one ``VOUCH_KEY`` value.

    Raises:
      KeySourceError: the value is none of the accepted forms.
    """
    text = value.strip()
    if not text:
        raise KeySourceError("VOUCH_KEY is empty")
    if text == "ephemeral":
        return KeySpec("ephemeral", "")
    if text.startswith("ephemeral:"):
        domain = text[len("ephemeral:") :].strip()
        if not domain:
            raise KeySourceError("VOUCH_KEY=ephemeral: needs a domain after the colon")
        return KeySpec("ephemeral", domain)
    if text.startswith("keyring:"):
        did = text[len("keyring:") :].strip()
        if not did.startswith("did:"):
            raise KeySourceError("VOUCH_KEY=keyring: needs a DID, like keyring:did:web:a.example")
        return KeySpec("keyring", did)
    if text.startswith("kms:"):
        rest = text[len("kms:") :]
        provider, _, ref = rest.partition(":")
        if provider not in ("aws", "gcp") or not ref:
            raise KeySourceError("VOUCH_KEY=kms: needs kms:aws:<key-arn> or kms:gcp:<resource>")
        return KeySpec("kms", f"{provider}:{ref}")
    if text.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            raise KeySourceError("VOUCH_KEY looks like a JWK but is not valid JSON") from None
        if not isinstance(data, dict) or not (data.get("d") or data.get("verificationMethod")):
            raise KeySourceError("VOUCH_KEY is neither a private JWK nor a key file")
        return KeySpec("inline", text)
    if text.startswith("z") and os.sep not in text and not os.path.exists(text):
        return KeySpec("inline", private_multikey_to_jwk(text))
    path = os.path.expanduser(text)
    if _looks_like_raw_key(text) and not os.path.exists(path):
        raise KeySourceError(RAW_KEY_MESSAGE)
    return KeySpec("file", path)


def key_spec(env: Optional[Mapping[str, str]] = None) -> Optional[KeySpec]:
    """What ``VOUCH_KEY`` names, or None when it is not set.

    Raises:
      KeySourceError: it is set but names no usable key, or a removed setting
        (``VOUCH_PRIVATE_KEY`` and the rest) is still set.
    """
    source = os.environ if env is None else env
    stale = removed_key_envs(source)
    if stale:
        name, new = next(iter(stale.items()))
        raise KeySourceError(f"{name} was removed in release 4.0: use {new}")
    value = source.get(KEY_ENV)
    if value is None or not value.strip():
        return None
    return parse_key_spec(value)


#: A post-quantum key pair as raw (public, secret) bytes.
_Pair = Optional[Tuple[bytes, bytes]]


def _from_key_file_text(
    text: str, where: str, setting: str = KEY_ENV
) -> Tuple[str, Optional[KeyFile]]:
    """The private JWK a key's text holds (a key file, a private JWK or a
    private Multikey), and the key file it is (None for a bare key). Errors
    start with ``setting`` and never quote the text."""
    from vouch.keys import keyfile

    stripped = text.strip()
    if stripped.startswith("z"):
        try:
            return private_multikey_to_jwk(stripped), None
        except KeySourceError:
            raise KeySourceError(f"{setting}: {where} is not a private Ed25519 Multikey") from None
    try:
        data = json.loads(stripped)
    except ValueError:
        raise KeySourceError(f"{setting}: {where} holds no key") from None
    if isinstance(data, dict) and data.get("kty") == "OKP" and data.get("d"):
        return stripped, None
    try:
        keys = keyfile.loads(stripped)
    except keyfile.KeyFileError as e:
        if str(e) == keyfile._OLDER_FORMAT:  # fixed text: it says what to do
            raise KeySourceError(f"{setting}: {where}: {e}") from None
        raise KeySourceError(f"{setting}: {where} is not a key file ({type(e).__name__})") from None
    except Exception as e:  # noqa: BLE001 - one plain error, never echoing the text
        raise KeySourceError(f"{setting}: {where} is not a key file ({type(e).__name__})") from None
    return keys.private_jwk(), keys


def _jwk_and_did(text: str, where: str) -> Tuple[str, Optional[str], _Pair, _Pair]:
    """The private JWK, the DID the key file names, and its ML-DSA and
    SLH-DSA pairs (None for a bare key)."""
    private_jwk, keys = _from_key_file_text(text, where)
    if keys is None:
        return private_jwk, None, None, None
    return private_jwk, keys.did, keys.mldsa, keys.slhdsa128


def load_private_key(spec: KeySpec, passphrase: Optional[str] = None) -> Tuple[str, Optional[str]]:
    """The private JWK an inline, file or keyring ``VOUCH_KEY`` holds, and the
    DID its key file names (None for a bare key).

    Raises:
      KeySourceError: the key cannot be read, or ``spec`` is another kind.
    """
    return load_keys(spec, passphrase)[:2]


def load_keys(
    spec: KeySpec, passphrase: Optional[str] = None
) -> Tuple[str, Optional[str], _Pair, _Pair]:
    """What :func:`load_private_key` gives, and the post-quantum keys the key
    file or keyring entry holds: ``(private JWK, DID, ML-DSA pair, SLH-DSA
    pair)``, each pair raw ``(public, secret)`` bytes or None. A bare key
    holds no post-quantum key.

    Raises:
      KeySourceError: the key cannot be read, or ``spec`` is another kind.
    """
    if spec.kind == "inline":
        return _jwk_and_did(spec.value, "the inline value")
    if spec.kind == "keyring":
        from vouch.keys.store import KeyringKeyStore

        try:
            pair = KeyringKeyStore().load(spec.value)
        except Exception as e:  # noqa: BLE001 - one plain error, fixed text
            raise KeySourceError(
                f"VOUCH_KEY: the OS keyring entry cannot be read ({type(e).__name__})"
            ) from None
        return (
            pair.private_key_jwk,
            pair.did or spec.value,
            pair.mldsa_keypair(),
            pair.slhdsa128_keypair(),
        )
    if spec.kind != "file":
        raise KeySourceError(f"VOUCH_KEY={spec.kind}: is not a key this tool reads directly")
    path = spec.value
    from vouch.keys.keyfile import KeyFileError, read_private_file

    try:
        # Opened first, then checked on the open file: owner-only, a regular
        # file, and a link only when the link is the user's own (or root's).
        raw = read_private_file(path, 1024 * 1024)
        text = raw[: 1024 * 1024].decode("utf-8")
    except KeyFileError as e:
        raise KeySourceError(f"VOUCH_KEY: {e}") from None
    except (OSError, UnicodeDecodeError) as e:
        # Fixed text: the path came from VOUCH_KEY, and a mistyped VOUCH_KEY
        # may be the key itself.
        raise KeySourceError(f"VOUCH_KEY: cannot read the key file ({type(e).__name__})") from None
    return _jwk_and_did(text, "the key file")


def key_place(spec: Optional[KeySpec], option: str = KEY_ENV) -> str:
    """Where a key came from, for a message: ``option`` (``VOUCH_KEY`` or
    ``--key``), or the key file or keyring entry it names."""
    kind = {"file": "key file", "keyring": "keyring entry"}.get(getattr(spec, "kind", ""))
    return f"the {kind} {option} names" if kind else option


def check_private_half(
    private_jwk: str, spec: Optional[KeySpec] = None, option: str = KEY_ENV
) -> None:
    """Raises KeySourceError, saying where the key came from (see
    :func:`key_place`), when the private half (``d``) is not an Ed25519 key."""
    try:
        d = json.loads(private_jwk)["d"]
        if len(base64.b64decode(d + "=" * (-len(d) % 4), b"-_", validate=True)) != 32:
            raise ValueError("not 32 bytes")
    except Exception as e:  # noqa: BLE001 - say what is wrong, never quote the key
        raise KeySourceError(
            f"{key_place(spec, option)} holds a key whose private half (d) is broken "
            f"({type(e).__name__}): it must hold the whole private key, x and d"
        ) from None


def did_key_for(private_jwk: str, spec: Optional[KeySpec] = None, option: str = KEY_ENV) -> str:
    """The did:key of a private Ed25519 JWK's public half. ``spec`` and
    ``option`` say where the key came from (see :func:`key_place`).

    Raises:
      KeySourceError: the public half (``x``) is missing or broken.
    """
    from vouch.did.key import did_key_from_ed25519_public

    try:
        x = json.loads(private_jwk)["x"]
        return did_key_from_ed25519_public(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))
    except Exception as e:  # noqa: BLE001 - say what is wrong, never quote the key
        raise KeySourceError(
            f"{key_place(spec, option)} holds a key whose public half (x) is missing or broken "
            f"({type(e).__name__}): it must hold the whole private key, x and d"
        ) from None


__all__ = [
    "DID_ENV",
    "KEY_ENV",
    "PASSPHRASE_ENV",
    "REMOVED_KEY_ENVS",
    "KeySourceError",
    "KeySpec",
    "key_spec",
    "parse_key_spec",
    "private_jwk_to_multikey",
    "private_multikey_to_jwk",
    "check_private_half",
    "did_key_for",
    "key_place",
    "load_private_key",
    "removed_key_envs",
]
