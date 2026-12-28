"""
Where a minted identity is saved, so it is not lost when the process exits.

A freshly generated identity (DID, private key, public key) lives only in memory
until something persists it. This module gives a small, uniform ``KeyStore``
interface and a few backends, so the SDK can save by default to the most secure
place available rather than leaving the key to vanish:

  - ``MemoryKeyStore``        in-process only (explicitly ephemeral)
  - ``EncryptedFileKeyStore`` encrypted file on disk (~/.vouch/keys), the
                              existing KeyManager, password-protected at rest
  - ``KeyringKeyStore``       the OS keyring/secret service (Keychain, Windows
                              Credential Locker, libsecret), optional dependency

``open_keystore()`` picks the best available backend. The private key
itself is never returned to the end user by these stores unless a caller
explicitly loads it; the intended flow is that signing happens through the stored
identity, not by handing the raw key around.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from typing import List, Optional, Protocol, runtime_checkable

from vouch.keys import KeyManager, KeyPair, passphrase_from_env

logger = logging.getLogger(__name__)

#: The most bytes the Windows Credential Manager holds in one entry. keyring
#: writes the text there as UTF-16, two bytes or more for each character.
WINDOWS_ENTRY_BYTES = 2560

_ON_WINDOWS = sys.platform == "win32"


class KeyringEntryTooLargeError(ValueError):
    """The OS keyring has no room for an identity's keys in one entry."""


def _entry_limit() -> Optional[int]:
    """The most bytes one keyring entry holds, or None when there is no known limit.

    The Windows Credential Manager has one, and keyring does not split an
    entry across several.
    """
    if not _ON_WINDOWS:
        return None
    import keyring

    backend = keyring.get_keyring()
    held = getattr(backend, "backends", None) or [backend]
    if any(type(one).__name__ == "WinVaultKeyring" for one in held):
        return WINDOWS_ENTRY_BYTES
    return None


def check_keyring_entry_fits(did: str, entry: str, instead: str) -> None:
    """Make sure the OS keyring has room for ``entry``, the keys of ``did``.

    Raises:
      KeyringEntryTooLargeError: it has none. The message ends with ``instead``.
    """
    limit = _entry_limit()
    size = len(entry.encode("utf-16-le"))
    if limit is not None and size > limit:
        raise KeyringEntryTooLargeError(
            f"the Windows Credential Manager holds at most {limit} bytes in one entry, "
            f"and the keys of {did} need {size}: {instead}"
        )


@runtime_checkable
class KeyStore(Protocol):
    """A place identities can be saved to and loaded from.

    Example:
      ```python
      from vouch import generate_identity
      from vouch.keys.store import MemoryKeyStore

      store = MemoryKeyStore()  # open_keystore() picks the best store this machine has
      keys = generate_identity(domain="agent.example.com")
      store.save(keys)
      print(store.load(keys.did).did)  # did:web:agent.example.com
      ```
    """

    name: str

    def save(self, identity: KeyPair) -> str:
        """Persist an identity. Returns a human-readable location string."""
        ...

    def load(self, did: str) -> KeyPair:
        """Load a previously saved identity by DID."""
        ...

    def list(self) -> List[str]:
        """List the DIDs this store holds."""
        ...

    def delete(self, did: str) -> None:
        """Remove a stored identity."""
        ...


class MemoryKeyStore:
    """In-process store. Explicitly ephemeral: nothing survives the process."""

    name = "memory"

    def __init__(self) -> None:
        self._items: dict = {}

    def save(self, identity: KeyPair) -> str:
        if not identity.did:
            raise ValueError("Cannot store an identity without a DID")
        self._items[identity.did] = identity
        return "memory (not persisted)"

    def load(self, did: str) -> KeyPair:
        if did not in self._items:
            raise FileNotFoundError(f"Identity {did} not in memory store")
        return self._items[did]

    def list(self) -> List[str]:
        return list(self._items)

    def delete(self, did: str) -> None:
        self._items.pop(did, None)


class EncryptedFileKeyStore:
    """Encrypted-at-rest file store under ~/.vouch/keys (wraps KeyManager).

    Pass a ``password`` to encrypt the private key (strongly recommended). With
    no password the underlying KeyManager writes plaintext and logs a warning.
    """

    name = "encrypted-file"

    def __init__(self, key_dir: Optional[str] = None, password: Optional[str] = None) -> None:
        self._manager = KeyManager(key_dir) if key_dir else KeyManager()
        self._password = password

    def save(self, identity: KeyPair) -> str:
        self._manager.save_identity(identity, password=self._password)
        return f"{self._manager.key_dir} ({'encrypted' if self._password else 'plaintext'})"

    def load(self, did: str) -> KeyPair:
        return self._manager.load_identity(did, password=self._password)

    def list(self) -> List[str]:
        return [entry["did"] for entry in self._manager.list_identities()]

    def delete(self, did: str) -> None:
        path = self._manager._path_named_for(did)
        if os.path.islink(path):  # only the link goes
            os.remove(path)
            return
        path = self._manager._get_filename(did)
        if os.path.exists(path):
            os.remove(path)


class KeyringKeyStore:
    """OS keyring / secret service store (Keychain, Credential Locker, libsecret).

    Requires the optional ``keyring`` package. The OS protects the secret; the
    raw key is not written to a plaintext file. Each identity is saved as a
    Multikey key file (`vouch.keys.keyfile`) under the service "vouch-protocol" and
    its DID, which the sidecar reads with ``--key keyring:<did>``. An entry an
    older release saved (JWK text) is refused; ``vouch keys convert
    --from-keyring <did> --to-keyring`` rewrites it. An index of stored DIDs is
    kept under a single keyring entry so :meth:`list` works.
    """

    name = "os-keyring"
    _SERVICE = "vouch-protocol"
    _INDEX = "__index__"

    def __init__(self, service: Optional[str] = None) -> None:
        try:
            import keyring  # noqa: F401
        except ImportError as e:
            raise RuntimeError(
                "KeyringKeyStore needs the optional 'keyring' package (pip install keyring)"
            ) from e
        self._service = service or self._SERVICE

    def _keyring(self):
        import keyring

        return keyring

    def save(self, identity: KeyPair) -> str:
        from vouch.keys import keyfile

        if not identity.did:
            raise ValueError("Cannot store an identity without a DID")
        kr = self._keyring()
        # The entry is a Multikey key file, the one key format: the sidecar
        # reads it with --key keyring:<did>.
        entry = keyfile.dumps(keyfile.from_key_pair(identity))
        check_keyring_entry_fits(
            identity.did,
            entry,
            "save them in an encrypted key file instead (set VOUCH_KEY_PASSPHRASE)",
        )
        kr.set_password(self._service, identity.did, entry)
        index = set(self.list())
        index.add(identity.did)
        kr.set_password(self._service, self._INDEX, json.dumps(sorted(index)))
        return f"OS keyring (service {self._service!r})"

    def load(self, did: str) -> KeyPair:
        from vouch.keys import keyfile

        blob = self._keyring().get_password(self._service, did)
        if not blob:
            raise FileNotFoundError(f"Identity {did} not in keyring")
        keys = keyfile.loads(blob)
        if keys.did != did:
            raise keyfile.KeyFileError(f"the keyring entry for {did} holds the key of {keys.did}")
        return keyfile.to_key_pair(keys)

    def list(self) -> List[str]:
        raw = self._keyring().get_password(self._service, self._INDEX)
        return json.loads(raw) if raw else []

    def delete(self, did: str) -> None:
        kr = self._keyring()
        try:
            kr.delete_password(self._service, did)
        except Exception:  # pragma: no cover - backend-specific "not found"
            pass
        index = [d for d in self.list() if d != did]
        kr.set_password(self._service, self._INDEX, json.dumps(index))


def open_keystore(password: Optional[str] = None) -> Optional[KeyStore]:
    """Pick the best available store for secure-by-default persistence.

    Order:
      1. What ``VOUCH_KEY`` names: ``keyring:<did>`` the OS keyring,
         ``ephemeral`` memory only.
      2. The OS keyring, if the ``keyring`` package is installed.
      3. The encrypted file store, if a password is available (argument or
         ``VOUCH_KEY_PASSPHRASE``).
      4. ``None`` (no secure persistence available; the caller should keep the
         identity in memory and tell the user).

    Example:
      ```python
      from vouch import open_keystore

      store = open_keystore()  # the best store this machine has, or None
      print(store is None or hasattr(store, "save"))  # True
      ```
    """
    from vouch.keys.source import key_spec

    spec = key_spec()
    password = password or passphrase_from_env()

    if spec is not None and spec.kind == "ephemeral":
        return MemoryKeyStore()
    if spec is not None and spec.kind == "keyring":
        return KeyringKeyStore()

    try:
        return KeyringKeyStore()
    except RuntimeError:
        pass

    if password:
        return EncryptedFileKeyStore(password=password)

    return None


__all__ = [
    "KeyringEntryTooLargeError",
    "check_keyring_entry_fits",
    "KeyStore",
    "MemoryKeyStore",
    "EncryptedFileKeyStore",
    "KeyringKeyStore",
    "open_keystore",
]
