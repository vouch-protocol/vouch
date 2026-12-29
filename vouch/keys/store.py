"""
Where a minted identity is saved, so it is not lost when the process exits.

A freshly generated identity (DID, private key, public key) lives only in memory
until something persists it. This module gives a small, uniform ``KeyStore``
interface and two backends:

  - ``MemoryKeyStore``        in-process only (explicitly ephemeral)
  - ``EncryptedFileKeyStore`` a sealed file in ~/.vouch/keys. Its lock is a
                              passphrase when one is given, else a random lock
                              kept in the OS vault (the macOS Keychain, Windows
                              DPAPI, or the TPM or Secret Service on Linux)

``open_keystore()`` picks the store. The private key itself is never returned
to the end user by these stores unless a caller explicitly loads it; the
intended flow is that signing happens through the stored identity, not by
handing the raw key around.
"""

from __future__ import annotations

import os
from typing import List, Optional, Protocol, runtime_checkable

from vouch.keys import KeyManager, KeyPair, passphrase_from_env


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
    """Sealed files under ~/.vouch/keys (wraps KeyManager).

    With a ``password`` the file is locked with it. Without one, its lock is a
    random key kept in the OS vault, and the file opens on this computer, for
    this user, with no passphrase to type. With no vault either,
    ``VOUCH_KEY_PASSPHRASE`` locks it, and with neither the save is refused
    (:class:`vouch.keys.vault.NoVaultError`). This is the order every SDK
    saves in. A file saved before with a passphrase opens with ``password``,
    else with ``VOUCH_KEY_PASSPHRASE``.
    """

    name = "encrypted-file"

    def __init__(self, key_dir: Optional[str] = None, password: Optional[str] = None) -> None:
        self._manager = KeyManager(key_dir) if key_dir else KeyManager()
        self._password = password

    def save(self, identity: KeyPair) -> str:
        how = self._manager.save_identity(identity, password=self._password)
        return f"{self._manager.key_dir} ({how})"

    def load(self, did: str) -> KeyPair:
        return self._manager.load_identity(
            did, password=self._password or self._passphrase_for(did)
        )

    def _passphrase_for(self, did: str) -> Optional[str]:
        """VOUCH_KEY_PASSPHRASE, when the file of ``did`` is locked with a
        passphrase (one the OS vault locks needs none)."""
        from vouch.keys import vault

        try:
            data = self._manager._read_identity(did)
        except Exception:  # noqa: BLE001 - load_identity says what is wrong
            return None
        if data.get("encrypted") is True and not vault.is_vault_locked(data):
            return passphrase_from_env()
        return None

    def list(self) -> List[str]:
        return [entry["did"] for entry in self._manager.list_identities()]

    def delete(self, did: str) -> None:
        from vouch.keys import vault

        path = self._manager._path_named_for(did)
        if os.path.islink(path):  # only the link goes
            os.remove(path)
            return
        path = self._manager._get_filename(did)
        if os.path.exists(path):
            try:
                data = self._manager._read_identity(did)
            except Exception:  # noqa: BLE001 - the file goes either way
                data = {}
            os.remove(path)
            if vault.is_vault_locked(data):
                vault.forget(data["kdf"].get("params"))


def open_keystore(password: Optional[str] = None) -> Optional[KeyStore]:
    """Pick the store a new identity is saved in.

    Order:
      1. ``VOUCH_KEY=ephemeral`` (or ``ephemeral:<domain>``): memory only.
      2. A sealed file in ~/.vouch/keys, locked with the password argument
         when there is one, else with a lock the OS vault keeps, else with
         ``VOUCH_KEY_PASSPHRASE``: the order every SDK saves in. Saving
         there is refused when there is none of these; the caller then keeps
         the identity in memory and says so.

    Example:
      ```python
      from vouch import open_keystore

      store = open_keystore()  # where a new identity is saved
      print(store is None or hasattr(store, "save"))  # True
      ```
    """
    from vouch.keys.source import key_spec

    spec = key_spec()
    if spec is not None and spec.kind == "ephemeral":
        return MemoryKeyStore()
    return EncryptedFileKeyStore(password=password)


__all__ = [
    "KeyStore",
    "MemoryKeyStore",
    "EncryptedFileKeyStore",
    "open_keystore",
]
