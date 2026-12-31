"""
The OS vault that keeps the lock of a saved identity.

An identity file in ``~/.vouch/keys`` is sealed with ChaCha20-Poly1305. By
default its 32-byte key, the lock, is random, and the operating system's own
vault keeps it: the macOS Keychain, Windows DPAPI, or on Linux the TPM
(``systemd-creds``) or the Secret Service (``secret-tool``). The file stays
where it always was; only the lock moves.

The Rust core talks to the vault, the same code every SDK runs. This module
asks it for a new lock (:func:`put`), for the lock of a saved file
(:func:`get`), and to drop a lock no longer used (:func:`forget`).

``VOUCH_VAULT`` picks one vault (``keychain``, ``dpapi``, ``systemd-creds``,
``secret-service``), or ``none`` for no vault at all.

Example:
  ```python
  from vouch.keys import vault

  try:
      kept = vault.put("did:web:agent.example")
      print(len(kept.key))  # 32
      vault.forget(kept.params)
  except vault.NoVaultError as e:
      print("no vault here:", e)
  ```
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List

#: The ``kdf`` algorithm of an identity file whose lock is in the OS vault.
ALGO = "os-vault"


class VaultError(ValueError):
    """The OS vault did not give the lock of a saved identity back, or did
    not take a new one it was asked for by name."""


class NoVaultError(VaultError):
    """This computer has no OS vault to keep a new identity's lock in, and no
    passphrase was given. The message says how to go on."""

    def __init__(self, message: str, reason: str = "") -> None:
        super().__init__(message)
        #: What each vault of this computer said, such as the Keychain's error.
        self.reason = reason


@dataclass
class Lock:
    """A lock the OS vault keeps."""

    #: The 32-byte key the identity file is sealed with.
    key: bytes = field(repr=False)
    #: What the identity file's ``kdf`` says to find it again.
    params: Dict[str, Any] = field(default_factory=dict)
    #: The vault, in plain words, such as "the macOS Keychain".
    words: str = ""


def _ask(request: Dict[str, Any]) -> Dict[str, Any]:
    from vouch import _core

    return json.loads(_core.call_secret("identity_store", json.dumps(request)))


def put(did: str) -> Lock:
    """A new lock for ``did``, kept in the first vault that takes it.

    Raises:
      NoVaultError: this computer has no vault; the message says how to go on.
      VaultError: VOUCH_VAULT names a vault that refused it, or names none
        the core knows.
    """
    answer = _ask({"fn": "vaultPut", "did": did})
    if "refusal" in answer:
        raise VaultError(answer["refusal"])
    lock = answer.get("lock")
    if lock is None:
        raise NoVaultError(
            answer.get("why") or "this computer has no OS vault", answer.get("reason") or ""
        )
    return Lock(
        key=base64.b64decode(lock["keyB64"]),
        params=lock["params"],
        words=lock["words"],
    )


def get(did: str, params: Any) -> bytes:
    """The lock the vault keeps for ``did``, found by the ``params`` of its
    identity file's ``kdf``.

    Raises:
      VaultError: the vault did not give it back; the message says why.
    """
    answer = _ask({"fn": "vaultGet", "did": did, "params": params})
    if "refusal" in answer:
        raise VaultError(answer["refusal"])
    return base64.b64decode(answer["keyB64"])


def forget(params: Any) -> None:
    """Take a lock that is no longer used out of the vault. Nothing is said
    when that fails."""
    try:
        _ask({"fn": "vaultForget", "params": params})
    except Exception:  # noqa: BLE001 - the lock is no longer used either way
        pass


#: Each vault in plain words, as the core says them.
_WORDS = {
    "keychain": "the macOS Keychain",
    "dpapi": "Windows (DPAPI)",
    "systemd-creds": "the TPM (systemd-creds)",
    "secret-service": "the Secret Service (your desktop keyring)",
}


def words_of(params: Any) -> str:
    """The vault a lock's ``params`` name, in plain words."""
    name = params.get("vault") if isinstance(params, dict) else None
    return _WORDS.get(name, "the OS vault") if isinstance(name, str) else "the OS vault"


def write_owner_only(path: str, text: str) -> None:
    """Put ``text`` at ``path`` through a new file only its owner can read
    or change. On Windows the core sets an access list naming this user
    alone, which a file mode cannot do there.

    Raises:
      OSError: it could not be written.
    """
    answer = _ask(
        {
            "fn": "writeIdentityFile",
            "path": path,
            "textB64": base64.b64encode(text.encode("utf-8")).decode("ascii"),
        }
    )
    if "refusal" in answer:
        raise OSError(answer["refusal"])


def rerun_command(argv: List[str], flag: str = "--no-passphrase") -> str:
    """The ``vouch`` command that was run, with ``flag`` added, ready to
    paste. VOUCH_DIR is put in front when it is set, so the command saves
    into the same folder."""
    import os
    import shlex

    words = list(argv) + ([] if flag in argv else [flag])
    command = "vouch " + " ".join(shlex.quote(word) for word in words)
    folder = os.environ.get("VOUCH_DIR")
    return f"VOUCH_DIR={shlex.quote(folder)} {command}" if folder else command


def no_vault_refusal(rerun: str, reason: str = "") -> str:
    """Why a new identity was not saved on a computer with no OS vault, and
    the exact command or variable that saves it. ``reason`` is what each vault
    of this computer said (:attr:`NoVaultError.reason`)."""
    said = f" that it can use ({reason})" if reason else ""
    return (
        f"no identity was saved: this computer has no OS vault for the key's lock{said}, and "
        f"VOUCH_KEY_PASSPHRASE is not set. To save it with no lock at all, run `{rerun}`. "
        "To lock it with a passphrase, set VOUCH_KEY_PASSPHRASE and run it again"
    )


def is_vault_locked(data: Dict[str, Any]) -> bool:
    """Whether an identity file's data says its lock is in the OS vault."""
    kdf = data.get("kdf")
    return data.get("encrypted") is True and isinstance(kdf, dict) and kdf.get("algo") == ALGO


__all__ = [
    "ALGO",
    "Lock",
    "NoVaultError",
    "VaultError",
    "forget",
    "get",
    "is_vault_locked",
    "no_vault_refusal",
    "put",
    "rerun_command",
    "words_of",
    "write_owner_only",
]
