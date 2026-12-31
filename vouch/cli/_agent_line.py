"""An identity's line on the command line: its DID, ``=`` and its
post-quantum public keys. ``vouch whoami --keys`` prints it, and ``--to``,
``--root``, ``vouch trust`` and ``--mldsa-key`` take it, or a ``.txt`` file
that holds it. The core reads and writes it (``vouch.delegation.grants.read_agent_line``).
"""

from __future__ import annotations

import os
import shlex
from typing import Dict, NamedTuple, Optional

from vouch.keys import MLDSA, SLHDSA128, IdentityError, KeyManager, passphrase_from_env
from vouch.keys.source import KeySourceError, did_key_for, key_spec, load_keys

#: The longest line is under 3 KB. A file that holds more is not one.
_MAX_FILE_BYTES = 64 * 1024

#: The command that makes the file, run where the identity is.
MAKE_FILE = "vouch whoami --keys > {file}"


class Named(NamedTuple):
    """An identity somebody named: its DID, and its post-quantum keys
    (``{"mldsa", "slhdsa128"}``) when they are known here."""

    did: str
    keys: Optional[Dict[str, str]]

    @property
    def needs_key(self) -> bool:
        """A did:key whose ML-DSA key is not known here. Any other DID
        publishes its keys."""
        return self.did.startswith("did:key:") and not (self.keys or {}).get("mldsa")


def is_file_name(given: str) -> bool:
    """Whether ``given`` names a file: it ends in ``.txt`` or holds a slash.
    ``acme.com`` stays the domain it reads as, also in a folder that holds a
    file of that name."""
    if given.startswith("did:") or "://" in given:
        return False
    return given.lower().endswith(".txt") or "/" in given or os.sep in given


def text_of_file(given: str) -> str:
    """The one line in the file ``given``.

    Raises:
      ValueError: there is no such file, or it does not hold one line.
      OSError: it cannot be read.
    """
    path = os.path.expanduser(given)
    make = MAKE_FILE.format(file=shlex.quote(os.path.basename(path)))
    if not os.path.isfile(path):
        raise ValueError(f"there is no file {given}. Make it where that identity is: {make}")
    with open(path, "rb") as f:
        raw = f.read(_MAX_FILE_BYTES + 1)
    # PowerShell writes what a command prints as UTF-16, with a mark in front.
    encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        lines = [line.strip() for line in raw.decode(encoding).splitlines() if line.strip()]
    except UnicodeDecodeError:
        lines = []
    if len(raw) > _MAX_FILE_BYTES or len(lines) != 1 or not lines[0].startswith("did:"):
        raise ValueError(
            f"{given} does not hold one identity's line. Make it where that identity is: {make}"
        )
    return lines[0]


def reads_as_domain(given: str) -> bool:
    """Whether ``given`` ends in ``.txt`` like a file, and there is no such
    file: where a domain may stand, it is one, as before files were taken."""
    text = given.strip()
    return is_file_name(text) and not os.path.isfile(os.path.expanduser(text))


def read_named(given: str) -> Optional[Named]:
    """The identity ``given`` names: a DID, a line, or a file with either
    (:func:`is_file_name`). None when it is none of them (a domain, say). A
    did:key alone is looked up among the identities on this computer.

    Raises:
      ValueError: a line that cannot be read, or a file that holds none.
      OSError: the file cannot be read.
    """
    from vouch.delegation.grants import read_agent_line

    text = given.strip()
    if is_file_name(text):
        text = text_of_file(text)
    if not text.startswith("did:"):
        return None
    if "=" in text:
        did, keys = read_agent_line(text)
        return Named(did, keys)
    did = text.split("#", 1)[0]
    if not did.startswith("did:key:"):
        return Named(did, None)
    try:
        return Named(did, keys_here(did))
    except (IdentityError, KeySourceError, OSError, ValueError):
        return Named(did, None)  # nobody asked for the saved one: it is as if not here


def keys_here(did: str, own: bool = False) -> Optional[Dict[str, str]]:
    """The post-quantum public keys of the identity ``did`` on this computer:
    the one VOUCH_KEY names, or a saved one. None when it is not here or holds
    none. ``own`` says that ``did`` is what the key of VOUCH_KEY signs as.

    Raises:
      IdentityError, KeySourceError, OSError: it is here and cannot be read. A
        locked one opens with VOUCH_KEY_PASSPHRASE alone.
    """
    from vouch.crypto import multikey

    spec = key_spec()
    if spec is not None and spec.kind in ("inline", "file"):
        jwk, file_did, mldsa, slhdsa128 = load_keys(spec, passphrase_from_env())
        if mldsa is not None and (own or did in (file_did, did_key_for(jwk, spec))):
            keys = {"mldsa": multikey.encode_mldsa_public(mldsa[0])}
            if slhdsa128 is not None:
                keys["slhdsa128"] = multikey.encode_slhdsa128_public(slhdsa128[0])
            return keys
    km = KeyManager()
    if km.get_public_key(did) is None:
        return None
    saved = km.load_identity(did, passphrase_from_env() if km.is_locked(did) else None)
    held = {"mldsa": saved.key_for(MLDSA), "slhdsa128": saved.key_for(SLHDSA128)}
    return {name: key.public_key for name, key in held.items() if key} or None
